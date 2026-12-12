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

import okhttp3.CertificatePinner.Pin

/**
 * The role of a pin entry in a certificate rotation schedule.
 *
 * A rotation-safe configuration keeps several generations alive at once so that a server
 * certificate swap never leaves a client with no matching pin:
 *
 *  * [ACTIVE] is the pin of the certificate currently served by the backend.
 *  * [LEGACY] is the previous generation's pin, retained through the overlap window for clients
 *    that have not yet received the new configuration.
 *  * [NEXT] is the next generation's pin, provisioned before the cutover so the swap is invisible.
 *  * [ANCHOR] is a long-lived Subject Public Key pin (typically a CA or intermediate) that remains
 *    stable across leaf certificate rotations.
 */
enum class PinRole {
  ACTIVE,
  LEGACY,
  NEXT,
  ANCHOR,
}

/**
 * How a [RotatingCertificatePinner] reacts when none of the configured pins match the presented
 * chain.
 */
enum class PinFailurePolicy {
  /**
   * Preserves OkHttp's secure default: the failed pin check throws
   * [javax.net.ssl.SSLPeerUnverifiedException] and the connection is not established. A
   * [PinMismatchEvent] is still delivered to the alert listener before the exception is thrown.
   */
  STRICT,

  /**
   * Emergency rotation bridge: accept the connection when the TLS handshake itself completed and
   * the platform trust manager and hostname verifier accepted the chain, even though pinning did
   * not match. The mismatch is reported through the alert listener with [PinAlertAction.DEGRADED]
   * so monitoring can drive a prompt configuration update or release.
   *
   * This deliberately trades pinning's MITM defense for availability during a botched rotation.
   * It must be paired with alerting and a fast remote configuration update; prefer overlap pins
   * ([PinRole.LEGACY] and [PinRole.NEXT]) so degradation is never needed.
   */
  DEGRADE_TO_SYSTEM_TRUST,
}

/** The action taken by a [RotatingCertificatePinner] after a pin mismatch. */
enum class PinAlertAction {
  /** The handshake was rejected and the pin failure exception is propagated. */
  REJECTED,

  /** Pinning failed but the connection was allowed to proceed under platform trust. */
  DEGRADED,
}

/**
 * A single versioned pin entry.
 *
 * @param pattern a hostname or wildcard pattern using the same syntax as [CertificatePinner.Builder.add].
 * @param pin a `sha256/` or `sha1/` Subject Public Key hash in the same format accepted by
 *     [CertificatePinner].
 * @param role the entry's role in the rotation schedule.
 * @param generation the certificate generation this pin belongs to. Generations are monotonic for
 *     a backend; the [PinConfiguration.version] of the configuration that introduced the entry is
 *     a convenient default.
 */
class RotationPin(
  val pattern: String,
  val pin: String,
  val role: PinRole = PinRole.ACTIVE,
  val generation: Long = 0L,
) {
  internal val certificatePin: Pin = Pin(pattern, pin)

  /** The canonical hostname pattern (lower-cased and canonicalized). */
  val canonicalPattern: String
    get() = certificatePin.pattern

  internal fun matchesHostname(hostname: String): Boolean = certificatePin.matchesHostname(hostname)

  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is RotationPin) return false
    return pattern == other.pattern &&
      pin == other.pin &&
      role == other.role &&
      generation == other.generation
  }

  override fun hashCode(): Int {
    var result = pattern.hashCode()
    result = 31 * result + pin.hashCode()
    result = 31 * result + role.hashCode()
    result = 31 * result + generation.hashCode()
    return result
  }

  override fun toString(): String = "RotationPin(pattern=$pattern, pin=$pin, role=$role, generation=$generation)"
}

/**
 * An immutable, versioned snapshot of the complete pin configuration for all pinned hostnames.
 *
 * Instances are produced by [PinConfiguration.Builder] or [PinConfiguration.parse] and installed
 * atomically into a [RotatingCertificatePinner] via [RotatingCertificatePinner.update]. A
 * handshake always observes one complete snapshot; concurrent updates never mix pins from
 * different versions.
 */
class PinConfiguration internal constructor(
  /** Monotonic configuration version supplied by the remote configuration source. */
  val version: Long,
  /** All pin entries in this snapshot. */
  val pins: Set<RotationPin>,
) {
  /** Returns the entries whose hostname pattern matches [hostname]. */
  fun matchingPins(hostname: String): List<RotationPin> = pins.filter { it.matchesHostname(hostname) }

  /**
   * Renders the configuration in the line-oriented format understood by [parse]. The rendered
   * text is safe to transport through a remote configuration channel and to inspect in logs.
   */
  fun toText(): String =
    buildString {
      appendLine("# OkHttp certificate pin rotation configuration")
      appendLine("version=$version")
      for (entry in pins) {
        append(entry.pattern)
        append(' ')
        append(entry.pin)
        append(" role=")
        append(entry.role.name)
        append(" generation=")
        appendLine(entry.generation)
      }
    }

  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is PinConfiguration) return false
    return version == other.version && pins == other.pins
  }

  override fun hashCode(): Int {
    var result = version.hashCode()
    result = 31 * result + pins.hashCode()
    return result
  }

  override fun toString(): String = "PinConfiguration(version=$version, pins=$pins)"

  /** Builds [PinConfiguration] instances. */
  class Builder(
    private val version: Long,
  ) {
    private val pins = LinkedHashSet<RotationPin>()

    /** Adds a versioned, role-tagged pin entry. */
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

    /** Adds one or more pins with [PinRole.ACTIVE] and the configuration version as generation. */
    fun add(
      pattern: String,
      vararg pins: String,
    ): Builder =
      apply {
        for (pin in pins) {
          add(pattern, pin)
        }
      }

    fun build(): PinConfiguration = PinConfiguration(version, pins.toSet())
  }

  companion object {
    /** Creates a builder for the given monotonic [version]. */
    @JvmStatic
    fun builder(version: Long): Builder = Builder(version)

    /**
     * Parses the line-oriented remote configuration format:
     *
     * ```text
     * # comment lines start with '#'
     * version=7
     * api.example.com sha256/AAAA... role=ACTIVE generation=7
     * api.example.com sha256/BBBB... role=LEGACY generation=6
     * api.example.com sha256/CCCC... role=NEXT generation=8
     * **.example.com sha256/DDDD... role=ANCHOR generation=1
     * ```
     *
     * Each entry has a hostname pattern and a pin; optional `role=` and `generation=` tokens may
     * appear in any order. Malformed input throws [IllegalArgumentException] and the caller's
     * active configuration is left untouched because parsing completes before installation.
     */
    @JvmStatic
    fun parse(text: String): PinConfiguration = PinConfigurationParser.parse(text)
  }
}

/**
 * Receives structured alerts whenever certificate pinning does not match during a handshake.
 *
 * Implementations must be thread-safe: callbacks may run on multiple connection threads
 * concurrently. They must also be fast and non-blocking (for example hand the event to a metrics
 * queue); a throwing listener does not change the [PinFailurePolicy] decision.
 */
fun interface PinAlertListener {
  fun onPinMismatch(event: PinMismatchEvent)

  companion object {
    /** A listener that discards all events. */
    @JvmField
    val NO_OP: PinAlertListener = PinAlertListener { }
  }
}

/**
 * Details of a pin verification failure.
 *
 * @param hostname the hostname the handshake was performed for.
 * @param configurationVersion the version of the pin snapshot that was active.
 * @param policy the policy configured on the pinner.
 * @param action the action taken for this mismatch.
 * @param expectedPins the configured pin strings that matched the hostname pattern.
 * @param presentedPins the `sha256/` pins of the certificates in the presented (cleaned) chain.
 * @param occurredAtMillis system epoch millis when the mismatch was detected.
 * @param message the underlying pinning failure message, including the full chain dump.
 */
class PinMismatchEvent(
  val hostname: String,
  val configurationVersion: Long,
  val policy: PinFailurePolicy,
  val action: PinAlertAction,
  val expectedPins: List<String>,
  val presentedPins: List<String>,
  val occurredAtMillis: Long,
  val message: String,
) {
  override fun toString(): String =
    "PinMismatchEvent(hostname=$hostname, version=$configurationVersion, policy=$policy, " +
      "action=$action, expectedPins=$expectedPins, presentedPins=$presentedPins, " +
      "occurredAtMillis=$occurredAtMillis)"
}

/** The result of an atomic [RotatingCertificatePinner.update]. */
class PinUpdateResult(
  val previousVersion: Long,
  val newVersion: Long,
  val addedPins: List<String>,
  val removedPins: List<String>,
) {
  /** True when the installed snapshot differed from the previous one. */
  val changed: Boolean
    get() = previousVersion != newVersion || addedPins.isNotEmpty() || removedPins.isNotEmpty()
}

/**
 * Supplies pin configuration from a remote channel (a configuration service, a feature-flag SDK,
 * or an authenticated HTTPS endpoint). Implementations perform whatever I/O and caching the app
 * requires; [RotatingCertificatePinner.updateFrom] calls [load] and atomically installs the result.
 */
fun interface PinConfigurationSource {
  @Throws(Exception::class)
  fun load(): PinConfiguration
}

private object PinConfigurationParser {
  fun parse(text: String): PinConfiguration {
    var version = 0L
    var versionSeen = false
    val entries = mutableListOf<ParsedEntry>()

    text.lineSequence().forEachIndexed { index, rawLine ->
      val lineNumber = index + 1
      val line = rawLine.trim()
      if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed

      val tokens = line.split(WHITESPACE).filter { it.isNotEmpty() }
      val first = tokens[0]
      if (first.startsWith("version=", ignoreCase = true)) {
        require(!versionSeen) { "Duplicate version= at line $lineNumber" }
        version =
          first.substringAfter('=').toLongOrNull()
            ?: throw IllegalArgumentException("Invalid version at line $lineNumber: $first")
        versionSeen = true
        return@forEachIndexed
      }

      require(tokens.size >= 2) {
        "Invalid pin configuration at line $lineNumber: expected '<pattern> <pin> [role=...] [generation=...]'"
      }
      val pattern = tokens[0]
      val pin = tokens[1]
      var role = PinRole.ACTIVE
      var generation: Long? = null
      for (token in tokens.drop(2)) {
        val key = token.substringBefore('=')
        val value = token.substringAfter('=', "")
        when (key.lowercase()) {
          "role" -> {
            role =
              runCatching { PinRole.valueOf(value.uppercase()) }.getOrElse {
                throw IllegalArgumentException("Invalid role '$value' at line $lineNumber")
              }
          }

          "generation" -> {
            generation =
              value.toLongOrNull()
                ?: throw IllegalArgumentException("Invalid generation at line $lineNumber: $value")
          }

          else -> {
            throw IllegalArgumentException("Unknown option '$key' at line $lineNumber")
          }
        }
      }
      entries += ParsedEntry(pattern, pin, role, generation ?: version)
    }

    val builder = PinConfiguration.builder(version)
    for (entry in entries) {
      try {
        builder.add(entry.pattern, entry.pin, entry.role, entry.generation)
      } catch (e: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid pin configuration entry: ${e.message}", e)
      }
    }
    return builder.build()
  }

  private data class ParsedEntry(
    val pattern: String,
    val pin: String,
    val role: PinRole,
    val generation: Long,
  )

  private val WHITESPACE = Regex("\\s+")
}
