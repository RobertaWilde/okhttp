/*
 * Copyright (C) 2026 Square, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package okhttp3

import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLPeerUnverifiedException
import okhttp3.CertificatePinner.Companion.pin
import okhttp3.CertificatePinner.Pin
import okhttp3.internal.platform.Platform
import okhttp3.internal.tls.CertificateChainCleaner

/**
 * A [CertificatePinner] whose pin configuration can be replaced at runtime from a remote
 * configuration channel, with rotation-aware generations, a controlled degradation policy, and
 * mismatch alerting.
 *
 * ## Rotation-safe pin sets
 *
 * A certificate rotation is interruption-free when the configuration installed before the cutover
 * contains both the current and the next certificate's pins (plus optionally a stable CA/anchor
 * pin). Entries are tagged with a [PinRole] and generation so the rotation window is explicit:
 *
 * ```kotlin
 * val pinner = RotatingCertificatePinner.builder()
 *     .add("api.example.com", oldLeafPin, PinRole.LEGACY, generation = 6)
 *     .add("api.example.com", currentLeafPin, PinRole.ACTIVE, generation = 7)
 *     .add("api.example.com", nextLeafPin, PinRole.NEXT, generation = 8)
 *     .add("**.example.com", caPin, PinRole.ANCHOR, generation = 1)
 *     .alertListener(monitoringListener)
 *     .build()
 *
 * val client = OkHttpClient.Builder()
 *     .certificatePinner(pinner)
 *     .build()
 *
 * // Later, after the remote configuration channel delivers a new snapshot:
 * pinner.update(PinConfiguration.parse(remoteConfigBody))
 * ```
 *
 * Because [OkHttpClient.Builder.certificatePinner] accepts any [CertificatePinner], this class
 * plugs into an existing client without changes. The same pinner instance (and every client
 * derived with [OkHttpClient.newBuilder]) observes updates immediately.
 *
 * ## Concurrency
 *
 * Updates atomically swap an immutable [PinConfiguration] snapshot held in an
 * [AtomicReference]; handshake threads read the snapshot once and then run the unchanged,
 * allocation-light pin matching. There are no locks on the handshake path and no configuration
 * object is mutated after publication, so concurrent handshakes and updates cannot observe a
 * torn or mixed-generation configuration.
 *
 * ## Degradation and alerting
 *
 * With the default [PinFailurePolicy.STRICT] a mismatch behaves exactly like
 * [CertificatePinner]: the handshake fails with [SSLPeerUnverifiedException], after an alert
 * event is emitted. With [PinFailurePolicy.DEGRADE_TO_SYSTEM_TRUST] the connection is allowed to
 * proceed when the platform trust manager and hostname verifier already accepted the chain, and a
 * [PinAlertAction.DEGRADED] event is emitted for monitoring. This is the emergency bridge for
 * stale clients during an unexpected rotation; overlap pins and remote updates are the primary
 * fix.
 *
 * ## Overhead
 *
 * The hot path adds one volatile snapshot read and a delegated [CertificatePinner.check]; pin
 * hashes are computed lazily per presented certificate exactly as in the base implementation.
 * No extra handshake or network round trip is performed.
 */
class RotatingCertificatePinner internal constructor(
  private val rotationState: PinRotationState,
  chainCleaner: CertificateChainCleaner?,
) : CertificatePinner(
    rotationState.snapshot
      .get()
      .configuration.pins
      .map { it.certificatePin }
      .toSet(),
    chainCleaner,
  ) {
  /** The version of the currently installed configuration. */
  val version: Long
    get() =
      rotationState.snapshot
        .get()
        .configuration.version

  /** The active failure policy. */
  val policy: PinFailurePolicy
    get() = rotationState.policy

  /** Number of successful atomic configuration installs since this pinner was created. */
  val updateCount: Long
    get() = rotationState.updateCount.get()

  /** Returns the immutable configuration snapshot currently used by handshakes. */
  fun configuration(): PinConfiguration = rotationState.snapshot.get().configuration

  /**
   * Atomically installs [configuration] as the active pin snapshot.
   *
   * The update is a single atomic reference swap: concurrent handshakes either use the previous
   * complete snapshot or the new complete snapshot. Returns a [PinUpdateResult] describing the
   * version transition and the pin strings added or removed. Invalid configurations should be
   * rejected by the caller/parser before calling this; this method never partially applies a
   * snapshot.
   */
  fun update(configuration: PinConfiguration): PinUpdateResult {
    while (true) {
      val currentSnapshot = rotationState.snapshot.get()
      val previous = currentSnapshot.configuration
      val nextSnapshot = PinRotationState.Snapshot(configuration)
      if (rotationState.snapshot.compareAndSet(currentSnapshot, nextSnapshot)) {
        rotationState.updateCount.incrementAndGet()
        val previousPins = previous.pins.map { it.pin }.toSet()
        val nextPins = configuration.pins.map { it.pin }.toSet()
        return PinUpdateResult(
          previousVersion = previous.version,
          newVersion = configuration.version,
          addedPins = (nextPins - previousPins).toList(),
          removedPins = (previousPins - nextPins).toList(),
        )
      }
    }
  }

  /** Loads a configuration from [source] and atomically installs it. */
  fun updateFrom(source: PinConfigurationSource): PinUpdateResult = update(source.load())

  override fun findMatchingPins(hostname: String): List<Pin> =
    rotationState.snapshot
      .get()
      .delegate
      .findMatchingPins(hostname)

  internal override fun withCertificateChainCleaner(certificateChainCleaner: CertificateChainCleaner): CertificatePinner {
    if (this.certificateChainCleaner === certificateChainCleaner) return this
    // Share the rotation state so cleaner-attached chain copies observe runtime updates.
    return RotatingCertificatePinner(rotationState, certificateChainCleaner)
  }

  internal override fun check(
    hostname: String,
    cleanedPeerCertificatesFn: () -> List<X509Certificate>,
  ) {
    val snapshot = rotationState.snapshot.get()
    try {
      snapshot.delegate.check(hostname, cleanedPeerCertificatesFn)
    } catch (failure: SSLPeerUnverifiedException) {
      // Matching entries are only needed to render the alert, so pay for the filter off the
      // success path: a matching handshake keeps the baseline's single filter and hash cost.
      val matchingEntries = snapshot.configuration.matchingPins(hostname)
      if (matchingEntries.isEmpty()) throw failure
      handleMismatch(hostname, snapshot, matchingEntries, cleanedPeerCertificatesFn, failure)
    }
  }

  private fun handleMismatch(
    hostname: String,
    snapshot: PinRotationState.Snapshot,
    matchingEntries: List<RotationPin>,
    cleanedPeerCertificatesFn: () -> List<X509Certificate>,
    failure: SSLPeerUnverifiedException,
  ) {
    val presentedPins =
      try {
        cleanedPeerCertificatesFn().map { pin(it) }
      } catch (e: Throwable) {
        Platform.get().log("Unable to render presented pin chain for $hostname", Platform.WARN, e)
        emptyList()
      }
    val action =
      when (rotationState.policy) {
        PinFailurePolicy.STRICT -> PinAlertAction.REJECTED
        PinFailurePolicy.DEGRADE_TO_SYSTEM_TRUST -> PinAlertAction.DEGRADED
      }
    val event =
      PinMismatchEvent(
        hostname = hostname,
        configurationVersion = snapshot.configuration.version,
        policy = rotationState.policy,
        action = action,
        expectedPins = matchingEntries.map { it.pin },
        presentedPins = presentedPins,
        occurredAtMillis = System.currentTimeMillis(),
        message = failure.message.orEmpty(),
      )
    try {
      rotationState.alertListener.onPinMismatch(event)
    } catch (listenerFailure: Throwable) {
      // Alerting must never change the security decision or break the handshake.
      Platform.get().log("Pin alert listener failed for $hostname", Platform.WARN, listenerFailure)
    }

    if (rotationState.policy == PinFailurePolicy.STRICT) {
      throw failure
    }
    // DEGRADE_TO_SYSTEM_TRUST: the TLS handshake and hostname verification already succeeded in
    // ConnectPlan before this check ran, so platform trust is sufficient to continue.
  }

  /** Builds [RotatingCertificatePinner] instances. */
  class Builder {
    private var version: Long = 0L
    private val pins = LinkedHashSet<RotationPin>()
    private var policy: PinFailurePolicy = PinFailurePolicy.STRICT
    private var alertListener: PinAlertListener = PinAlertListener.NO_OP

    /** Sets the initial configuration version (defaults to 0). */
    fun version(version: Long): Builder = apply { this.version = version }

    /** Adds a role- and generation-tagged pin to the initial configuration. */
    @JvmOverloads
    fun add(
      pattern: String,
      pin: String,
      role: PinRole = PinRole.ACTIVE,
      generation: Long = version,
    ): Builder =
      apply {
        pins.add(RotationPin(pattern = pattern, pin = pin, role = role, generation = generation))
      }

    /** Adds one or more active pins to the initial configuration. */
    fun add(
      pattern: String,
      vararg pins: String,
    ): Builder =
      apply {
        for (pinValue in pins) {
          add(pattern, pinValue)
        }
      }

    /** Replaces the initial pin set with a complete [PinConfiguration]. */
    fun configuration(configuration: PinConfiguration): Builder =
      apply {
        version = configuration.version
        pins.clear()
        pins.addAll(configuration.pins)
      }

    /** Sets the mismatch policy; defaults to [PinFailurePolicy.STRICT]. */
    fun policy(policy: PinFailurePolicy): Builder =
      apply {
        this.policy = policy
      }

    /** Sets the alert listener invoked on every pin mismatch. */
    fun alertListener(alertListener: PinAlertListener): Builder =
      apply {
        this.alertListener = alertListener
      }

    fun build(): RotatingCertificatePinner {
      val configuration = PinConfiguration(version, pins.toSet())
      val state = PinRotationState(configuration, policy, alertListener)
      return RotatingCertificatePinner(state, chainCleaner = null)
    }
  }

  companion object {
    @JvmStatic
    fun builder(): Builder = Builder()
  }
}

/** Shared, lock-free rotation state for all cleaner-attached copies of one pinner. */
internal class PinRotationState(
  initialConfiguration: PinConfiguration,
  val policy: PinFailurePolicy,
  val alertListener: PinAlertListener,
) {
  val snapshot: AtomicReference<Snapshot> = AtomicReference(Snapshot(initialConfiguration))
  val updateCount: AtomicLong = AtomicLong(0)

  class Snapshot(
    val configuration: PinConfiguration,
  ) {
    /** Immutable base pinner used for the unchanged hash-and-match hot path. */
    val delegate: CertificatePinner =
      CertificatePinner(configuration.pins.map { it.certificatePin }.toSet())
  }
}
