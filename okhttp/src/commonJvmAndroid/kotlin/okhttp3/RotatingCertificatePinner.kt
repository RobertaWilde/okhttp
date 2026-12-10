/*
 * Copyright (C) 2026 Square, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package okhttp3

import java.security.cert.Certificate
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException
import okhttp3.CertificatePinner.Companion.sha1Hash
import okhttp3.CertificatePinner.Companion.sha256Hash
import okio.ByteString

/**
 * Constrains which certificates are trusted, with first-class support for **pin rotation**.
 *
 * This class is a drop-in companion to [CertificatePinner] for deployments that must rotate
 * pinned keys without bricking clients that still enforce an old pin. Each [Pin] carries a
 * validity window (`notBeforeMillis` until `expiresAtMillis`) and is only enforced inside that
 * window:
 *
 *  * **Single pin**: one active pin per hostname; behaves like [CertificatePinner].
 *  * **Multiple pins**: any active pin matching any certificate in the peer chain accepts the
 *    connection.
 *  * **Rotation transition**: publish the new pin with a `notBeforeMillis` in the future while
 *    the old pin is still active. During the overlap both pins accept, so old and new server
 *    certificates both connect.
 *  * **Pin expiry**: once a pin passes `expiresAtMillis` it stops being enforced. When every
 *    pin for a hostname has expired, the hostname is treated as unpinned. Clients with stale
 *    configurations degrade to the system trust store instead of failing every connection.
 *
 * ## Failure handling
 *
 * Rejections are observable: [RejectionListener] is notified with a structured [RejectionEvent]
 * before [check] throws [SSLPeerUnverifiedException]. Forged chains, man-in-the-middle
 * certificates, and malformed inputs (empty chains, non-X.509 certificates) never crash the
 * component; they are rejected through the same path.
 *
 * ## Resource and concurrency guarantees
 *
 * The number of pins is bounded by a hard limit ([MAX_PINS], or a tighter limit configured with
 * [Builder.maxPins]); both [Builder.add] and [rotateTo] enforce it. Configuration is immutable:
 * [rotateTo] atomically swaps the whole pin set, so concurrent [check] calls on many threads
 * always evaluate a consistent snapshot with no locks and no data races.
 *
 * The decision fast path is a hash map lookup for exact hostnames plus a short scan of wildcard
 * patterns, so per-connection overhead is on par with [CertificatePinner.check].
 */
class RotatingCertificatePinner internal constructor(
  pins: Set<Pin>,
  internal val maxPins: Int,
  private val clockMillis: () -> Long,
  private val rejectionListener: RejectionListener?,
) {
  /** The current configuration snapshot. Written only by [rotateTo]; read without locks. */
  @Volatile
  private var config: Config = Config(pins)

  /** The currently configured pins, including pins that are not yet active or already expired. */
  val pins: Set<Pin>
    get() = config.pins

  /**
   * Atomically replaces the entire pin set. In-flight [check] calls finish against the snapshot
   * they started with; subsequent calls use the new set. Use this to apply a rotated
   * configuration at runtime.
   *
   * @throws IllegalArgumentException if `pins` exceeds the configured hard limit.
   */
  fun rotateTo(pins: Set<Pin>) {
    require(pins.size <= maxPins) {
      "pin set size ${pins.size} exceeds the hard limit of $maxPins pins"
    }
    config = Config(pins)
  }

  /**
   * Returns the pins that match `hostname` and are within their validity window at `nowMillis`.
   * Returns an empty list if the hostname is effectively unpinned at that instant.
   */
  fun findActivePins(
    hostname: String,
    nowMillis: Long = clockMillis(),
  ): List<Pin> = config.findActivePins(hostname, nowMillis)

  /**
   * Confirms that at least one active pin for `hostname` matches a certificate in
   * `peerCertificates`. Does nothing if no pin for `hostname` is active at the current time.
   *
   * @throws SSLPeerUnverifiedException if the chain matches no active pin, or if it contains no
   *     X.509 certificates to evaluate.
   */
  @Throws(SSLPeerUnverifiedException::class)
  fun check(
    hostname: String,
    peerCertificates: List<Certificate>,
  ) {
    // Read the volatile once so the whole check evaluates a single consistent snapshot.
    val config = this.config
    val activePins = config.findActivePins(hostname, clockMillis())
    if (activePins.isEmpty()) return

    // Forged or truncated chains may carry non-X.509 certificates; never crash on them.
    val chain = peerCertificates.filterIsInstance<X509Certificate>()
    if (chain.isEmpty()) {
      reject(hostname, activePins, peerCertificates, RejectionEvent.Reason.NO_X509_CERTIFICATES)
    }

    for (certificate in chain) {
      // Lazily compute the hashes for each certificate.
      var sha1: ByteString? = null
      var sha256: ByteString? = null

      for (pin in activePins) {
        when (pin.hashAlgorithm) {
          "sha256" -> {
            if (sha256 == null) sha256 = certificate.sha256Hash()
            if (pin.hash == sha256) return // Success!
          }

          "sha1" -> {
            if (sha1 == null) sha1 = certificate.sha1Hash()
            if (pin.hash == sha1) return // Success!
          }

          else -> {
            throw AssertionError("unsupported hashAlgorithm: ${pin.hashAlgorithm}")
          }
        }
      }
    }

    reject(hostname, activePins, chain, RejectionEvent.Reason.PIN_MISMATCH)
  }

  @Deprecated(
    "replaced with {@link #check(String, List)}.",
    ReplaceWith("check(hostname, peerCertificates.toList())"),
  )
  @Throws(SSLPeerUnverifiedException::class)
  fun check(
    hostname: String,
    vararg peerCertificates: Certificate,
  ) {
    check(hostname, peerCertificates.toList())
  }

  private fun reject(
    hostname: String,
    activePins: List<Pin>,
    peerCertificates: List<Certificate>,
    reason: RejectionEvent.Reason,
  ): Nothing {
    val event =
      RejectionEvent(
        hostname = hostname,
        reason = reason,
        activePins = activePins,
        peerCertificatePins = peerCertificates.map { it.safePinString() },
      )
    try {
      rejectionListener?.onRejected(event)
    } catch (_: Throwable) {
      // Observability must never destabilize the network path.
    }

    val message =
      buildString {
        append("Certificate pinning failure!")
        append("\n  Reason: ")
        append(reason)
        append("\n  Peer certificate chain:")
        for (element in event.peerCertificatePins) {
          append("\n    ")
          append(element)
        }
        append("\n  Active pinned certificates for ")
        append(hostname)
        append(":")
        for (pin in activePins) {
          append("\n    ")
          append(pin)
        }
      }
    throw SSLPeerUnverifiedException(message)
  }

  private fun Certificate.safePinString(): String =
    if (this is X509Certificate) {
      "sha256/${sha256Hash().base64()}: ${subjectDN.name}"
    } else {
      "non-X.509 certificate: ${this::class.qualifiedName}"
    }

  /** A hostname pattern, certificate hash, and the validity window in which it is enforced. */
  class Pin(
    pattern: String,
    pin: String,
    /** This pin is not enforced before this instant, in milliseconds since the epoch. */
    val notBeforeMillis: Long = 0L,
    /** This pin stops being enforced at this instant, in milliseconds since the epoch. */
    val expiresAtMillis: Long = Long.MAX_VALUE,
  ) {
    private val delegate = CertificatePinner.Pin(pattern, pin)

    /** A hostname like `example.com` or a pattern like `*.example.com` (canonical form). */
    val pattern: String get() = delegate.pattern

    /** Either `sha1` or `sha256`. */
    val hashAlgorithm: String get() = delegate.hashAlgorithm

    /** The hash of the pinned certificate using [hashAlgorithm]. */
    val hash: ByteString get() = delegate.hash

    internal val isWildcard: Boolean = delegate.pattern.startsWith("*")

    init {
      require(notBeforeMillis < expiresAtMillis) {
        "notBeforeMillis ($notBeforeMillis) must be less than expiresAtMillis ($expiresAtMillis)"
      }
    }

    /** Returns true if this pin is enforced at `nowMillis`. */
    fun isActiveAt(nowMillis: Long): Boolean = nowMillis in notBeforeMillis until expiresAtMillis

    fun matchesHostname(hostname: String): Boolean = delegate.matchesHostname(hostname)

    fun matchesCertificate(certificate: X509Certificate): Boolean = delegate.matchesCertificate(certificate)

    override fun toString(): String = "$hashAlgorithm/${hash.base64()} (valid [$notBeforeMillis, $expiresAtMillis))"

    override fun equals(other: Any?): Boolean =
      other is Pin &&
        other.delegate == delegate &&
        other.notBeforeMillis == notBeforeMillis &&
        other.expiresAtMillis == expiresAtMillis

    override fun hashCode(): Int {
      var result = delegate.hashCode()
      result = 31 * result + notBeforeMillis.hashCode()
      result = 31 * result + expiresAtMillis.hashCode()
      return result
    }
  }

  /** A structured, observable record of a rejected connection attempt. */
  class RejectionEvent(
    val hostname: String,
    val reason: Reason,
    /** The pins that were enforced for [hostname] when the rejection happened. */
    val activePins: List<Pin>,
    /** Human-readable identities of the certificates the peer presented. */
    val peerCertificatePins: List<String>,
  ) {
    enum class Reason {
      /** The peer chain contained certificates, but none matched an active pin. */
      PIN_MISMATCH,

      /** The peer chain contained no X.509 certificates to evaluate. */
      NO_X509_CERTIFICATES,
    }
  }

  /** Called synchronously before [check] throws, once per rejected connection attempt. */
  fun interface RejectionListener {
    fun onRejected(event: RejectionEvent)
  }

  /** Immutable, lookup-optimized pin set. Safe to publish via [Volatile] and share across threads. */
  private class Config(
    val pins: Set<Pin>,
  ) {
    /** Exact-hostname pins keyed by canonical pattern, for O(1) lookups on the hot path. */
    private val exactPins: Map<String, List<Pin>>

    /** Wildcard pins, checked only when present. */
    private val wildcardPins: List<Pin>

    init {
      val exact = mutableMapOf<String, MutableList<Pin>>()
      val wildcards = mutableListOf<Pin>()
      for (pin in pins) {
        if (pin.isWildcard) {
          wildcards += pin
        } else {
          exact.getOrPut(pin.pattern) { mutableListOf() }.add(pin)
        }
      }
      exactPins = exact
      wildcardPins = wildcards
    }

    fun findActivePins(
      hostname: String,
      nowMillis: Long,
    ): List<Pin> {
      // Normalize a trailing dot once, mirroring CertificatePinner.Pin.matchesHostname.
      val normalized = if (hostname.endsWith(".")) hostname.dropLast(1) else hostname
      var result: MutableList<Pin>? = null

      val exact = exactPins[normalized]
      if (exact != null) {
        for (pin in exact) {
          if (pin.isActiveAt(nowMillis)) {
            if (result == null) result = mutableListOf()
            result.add(pin)
          }
        }
      }

      for (pin in wildcardPins) {
        if (pin.isActiveAt(nowMillis) && pin.matchesHostname(normalized)) {
          if (result == null) result = mutableListOf()
          result.add(pin)
        }
      }

      return result ?: emptyList()
    }
  }

  /** Builds a configured rotating certificate pinner. */
  class Builder {
    private val pins = mutableListOf<Pin>()
    private var maxPins: Int = MAX_PINS
    private var clockMillis: () -> Long = { System.currentTimeMillis() }
    private var rejectionListener: RejectionListener? = null

    /**
     * Pins certificates for `pattern`.
     *
     * @param pattern lower-case host name or wildcard pattern such as `*.example.com`.
     * @param pin SHA-256 or SHA-1 hash of the certificate's Subject Public Key Info,
     *     base64-encoded and prefixed with either `sha256/` or `sha1/`.
     * @param notBeforeMillis the pin is not enforced before this instant. Set it to the planned
     *     server cutover time to pre-announce a new pin during rotation.
     * @param expiresAtMillis the pin stops being enforced at this instant. Set it so stale
     *     clients degrade gracefully instead of bricking after rotation completes.
     */
    fun add(
      pattern: String,
      pin: String,
      notBeforeMillis: Long = 0L,
      expiresAtMillis: Long = Long.MAX_VALUE,
    ) = add(Pin(pattern, pin, notBeforeMillis, expiresAtMillis))

    fun add(pin: Pin) =
      apply {
        check(pins.size < maxPins) {
          "cannot add more than $maxPins pins (hard limit)"
        }
        pins.add(pin)
      }

    /** Tightens the pin count hard limit. May not exceed [MAX_PINS]. */
    fun maxPins(maxPins: Int) =
      apply {
        require(maxPins in 1..MAX_PINS) { "maxPins must be in 1..$MAX_PINS: $maxPins" }
        require(maxPins >= pins.size) {
          "maxPins ($maxPins) is smaller than the ${pins.size} pins already added"
        }
        this.maxPins = maxPins
      }

    /** Overrides the clock, primarily for testing. Defaults to [System.currentTimeMillis]. */
    fun clockMillis(clockMillis: () -> Long) =
      apply {
        this.clockMillis = clockMillis
      }

    /** Installs a listener that observes every rejection. */
    fun rejectionListener(rejectionListener: RejectionListener?) =
      apply {
        this.rejectionListener = rejectionListener
      }

    fun build(): RotatingCertificatePinner = RotatingCertificatePinner(pins.toSet(), maxPins, clockMillis, rejectionListener)
  }

  companion object {
    /** Absolute upper bound on the number of configured pins, capping configuration size. */
    const val MAX_PINS: Int = 1024
  }
}
