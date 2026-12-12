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

import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLPeerUnverifiedException
import kotlin.test.assertFailsWith
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.junit5.StartStop
import okhttp3.CertificatePinner.Companion.pin
import okhttp3.testing.PlatformRule
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.RegisterExtension

/**
 * Acceptance tests for rotation-safe certificate pinning:
 *
 *  1. overlap pin generations keep stale/old clients connected after a certificate rotation;
 *  2. pin mismatches can degrade to platform trust and raise structured alerts;
 *  3. pin configuration is parsed from a remote payload and atomically updated at runtime;
 *  4. concurrent handshakes and configuration updates never observe a torn snapshot;
 *  5. pin verification overhead stays within 1.2x of the baseline [CertificatePinner];
 *  6. ten consecutive rotations with overlap configuration cause zero interruptions.
 */
class CertificatePinRotationTest {
  @RegisterExtension
  val platform = PlatformRule()

  @RegisterExtension
  val clientTestRule = OkHttpClientTestRule()

  @StartStop
  private val server = MockWebServer()

  private val host: String
    get() = server.hostName

  // ---------------------------------------------------------------------------
  // Policy, alerting and configuration model (no network)
  // ---------------------------------------------------------------------------

  @Test
  fun strictPolicyRejectsMismatchAndStillAlerts() {
    val oldCertificate = HeldCertificate.Builder().serialNumber(1L).build()
    val newCertificate = HeldCertificate.Builder().serialNumber(2L).build()
    val oldPin = pin(oldCertificate.certificate)
    val newPin = pin(newCertificate.certificate)
    val events = Collections.synchronizedList(mutableListOf<PinMismatchEvent>())
    val pinner =
      RotatingCertificatePinner
        .builder()
        .version(1L)
        .add("api.example.com", oldPin, PinRole.ACTIVE, 1L)
        .policy(PinFailurePolicy.STRICT)
        .alertListener { events.add(it) }
        .build()

    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("api.example.com", listOf(newCertificate.certificate))
    }

    assertEquals(1, events.size)
    val event = events.single()
    assertEquals("api.example.com", event.hostname)
    assertEquals(1L, event.configurationVersion)
    assertEquals(PinFailurePolicy.STRICT, event.policy)
    assertEquals(PinAlertAction.REJECTED, event.action)
    assertEquals(listOf(oldPin), event.expectedPins)
    assertEquals(listOf(newPin), event.presentedPins)
    assertTrue(event.occurredAtMillis > 0L)
    assertTrue(event.message.contains("Certificate pinning failure"))
  }

  @Test
  fun degradedPolicyConnectsAndAlertsThenRemoteUpdateRestoresStrictMatch() {
    val oldCertificate = HeldCertificate.Builder().serialNumber(1L).build()
    val newCertificate = HeldCertificate.Builder().serialNumber(2L).build()
    val oldPin = pin(oldCertificate.certificate)
    val newPin = pin(newCertificate.certificate)
    val events = Collections.synchronizedList(mutableListOf<PinMismatchEvent>())
    val pinner =
      RotatingCertificatePinner
        .builder()
        .version(0L)
        .add("api.example.com", oldPin, PinRole.ACTIVE, 0L)
        .policy(PinFailurePolicy.DEGRADE_TO_SYSTEM_TRUST)
        .alertListener { events.add(it) }
        .build()

    // The rotated certificate does not match the baked-in pin: degradation accepts it.
    pinner.check("api.example.com", listOf(newCertificate.certificate))

    assertEquals(1, events.size)
    assertEquals(PinAlertAction.DEGRADED, events.single().action)

    // A remote configuration push installs the new generation; subsequent checks match pins.
    val remoteConfiguration =
      PinConfiguration
        .builder(1L)
        .add("api.example.com", oldPin, PinRole.LEGACY, 0L)
        .add("api.example.com", newPin, PinRole.ACTIVE, 1L)
        .build()
    val result = pinner.updateFrom(PinConfigurationSource { remoteConfiguration })

    assertEquals(0L, result.previousVersion)
    assertEquals(1L, result.newVersion)
    assertTrue(result.addedPins.contains(newPin))
    assertTrue(result.removedPins.isEmpty())
    assertEquals(1L, pinner.version)
    assertEquals(1L, pinner.updateCount)

    pinner.check("api.example.com", listOf(newCertificate.certificate))
    assertEquals(1, events.size, "A pin match must not raise another alert")
  }

  @Test
  fun hostWithoutPinsIsUnconstrainedAndRaisesNoAlert() {
    val events = Collections.synchronizedList(mutableListOf<PinMismatchEvent>())
    val pinner =
      RotatingCertificatePinner
        .builder()
        .alertListener { events.add(it) }
        .build()
    val certificate = HeldCertificate.Builder().serialNumber(7L).build()

    pinner.check("unpinned.example.com", listOf(certificate.certificate))

    assertTrue(events.isEmpty())
  }

  @Test
  fun remoteConfigurationParsesRoundTripsAndRejectsMalformedPayloads() {
    val oldLeaf = HeldCertificate.Builder().serialNumber(11L).build()
    val newLeaf = HeldCertificate.Builder().serialNumber(12L).build()
    val anchor = HeldCertificate.Builder().serialNumber(13L).build()
    val oldPin = pin(oldLeaf.certificate)
    val newPin = pin(newLeaf.certificate)
    val anchorPin = pin(anchor.certificate)
    val payload =
      buildString {
        appendLine("# remote pin config from configuration service")
        appendLine("version=42")
        appendLine("api.example.com $oldPin role=LEGACY generation=41")
        appendLine("api.example.com $newPin role=ACTIVE generation=42")
        appendLine("**.example.com $anchorPin role=ANCHOR generation=1")
      }

    val configuration = PinConfiguration.parse(payload)
    assertEquals(42L, configuration.version)
    assertEquals(3, configuration.pins.size)

    val byPin = configuration.pins.associateBy { it.pin }
    assertEquals(PinRole.LEGACY, byPin.getValue(oldPin).role)
    assertEquals(41L, byPin.getValue(oldPin).generation)
    assertEquals(PinRole.ACTIVE, byPin.getValue(newPin).role)
    assertEquals(42L, byPin.getValue(newPin).generation)
    assertEquals(PinRole.ANCHOR, byPin.getValue(anchorPin).role)

    // The rendered text is a valid remote payload and round-trips to the same snapshot.
    assertEquals(configuration, PinConfiguration.parse(configuration.toText()))

    val pinner = RotatingCertificatePinner.builder().version(0L).build()
    assertFailsWith<IllegalArgumentException> {
      PinConfiguration.parse("version=1\napi.example.com md5/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
    }
    assertFailsWith<IllegalArgumentException> {
      PinConfiguration.parse("version=1\napi.example.com $newPin role=WATCHING\n")
    }
    assertFailsWith<IllegalArgumentException> {
      PinConfiguration.parse("version=1\napi.example.com $newPin generation=not-a-number\n")
    }
    assertFailsWith<IllegalArgumentException> {
      PinConfiguration.parse("version=1\napi.example.com\n")
    }
    assertFailsWith<IllegalArgumentException> {
      PinConfiguration.parse("version=bad\napi.example.com $newPin\n")
    }
    // Parsing/validation happens before installation: the active snapshot is untouched.
    assertEquals(0L, pinner.version)
  }

  @Test
  fun concurrentSnapshotReadsAndUpdatesNeverSeeTornConfiguration() {
    val certificateA = HeldCertificate.Builder().serialNumber(21L).build()
    val certificateB = HeldCertificate.Builder().serialNumber(22L).build()
    val pinA = pin(certificateA.certificate)
    val pinB = pin(certificateB.certificate)
    val chain = listOf(certificateA.certificate, certificateB.certificate)
    val pinner =
      RotatingCertificatePinner
        .builder()
        .version(0L)
        .add("race.example.com", pinA)
        .build()
    val errors = Collections.synchronizedList(mutableListOf<Throwable>())
    val observedVersions = Collections.synchronizedSet(mutableSetOf<Long>())
    val readerCount = 8
    val readsPerReader = 500
    val updateCount = 100
    val executor = Executors.newFixedThreadPool(readerCount + 1)
    val start = CountDownLatch(1)

    val readers =
      (0 until readerCount).map {
        executor.submit {
          start.await()
          repeat(readsPerReader) {
            try {
              observedVersions += pinner.configuration().version
              // Every published snapshot contains one of the two chain pins, so this always matches.
              pinner.check("race.example.com", chain)
            } catch (throwable: Throwable) {
              errors.add(throwable)
            }
          }
        }
      }
    val writer =
      executor.submit {
        start.await()
        repeat(updateCount) { iteration ->
          val configuration =
            PinConfiguration
              .builder((iteration + 1L))
              .add("race.example.com", if (iteration % 2 == 0) pinA else pinB, PinRole.ACTIVE, iteration + 1L)
              .build()
          pinner.update(configuration)
        }
      }

    start.countDown()
    (readers + writer).forEach { future -> future.get(30, TimeUnit.SECONDS) }
    executor.shutdown()
    assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))

    assertTrue(errors.isEmpty(), "concurrent config/check failures: ${errors.take(3)}")
    assertEquals(updateCount.toLong(), pinner.version)
    assertTrue(observedVersions.contains(updateCount.toLong()))
  }

  @Test
  fun pinVerificationOverheadIsWithinBaselineBudget() {
    val certificates = (0 until 10).map { HeldCertificate.Builder().serialNumber(100L + it).build() }
    val pins = certificates.map { pin(it.certificate) }
    // The matching pin is last and the presented chain has one certificate: worst-case pin scan.
    val chain = listOf(certificates.last().certificate)
    val hostname = "overhead.example.com"

    val baseline = CertificatePinner.Builder().add(hostname, *pins.toTypedArray()).build()
    val rotatingBuilder = RotatingCertificatePinner.builder()
    pins.forEach { rotatingBuilder.add(hostname, it, PinRole.ACTIVE) }
    val rotating = rotatingBuilder.build()

    repeat(10_000) {
      baseline.check(hostname, chain)
      rotating.check(hostname, chain)
    }

    // Paired, interleaved blocks keep GC and scheduling noise comparable between the two paths.
    val measurementRounds = 7
    val blocksPerRound = 24
    val blockIterations = 1_000
    val ratios = mutableListOf<Double>()

    fun runRound(): Double {
      var baselineNanos = 0L
      var rotatingNanos = 0L
      repeat(blocksPerRound) { block ->
        if (block % 2 == 0) {
          baselineNanos += measureNanos { repeat(blockIterations) { baseline.check(hostname, chain) } }
          rotatingNanos += measureNanos { repeat(blockIterations) { rotating.check(hostname, chain) } }
        } else {
          rotatingNanos += measureNanos { repeat(blockIterations) { rotating.check(hostname, chain) } }
          baselineNanos += measureNanos { repeat(blockIterations) { baseline.check(hostname, chain) } }
        }
      }
      return rotatingNanos.toDouble() / baselineNanos.toDouble()
    }
    // Discard calibration rounds so C2 compilation and GC ramp-up do not bias the budget check.
    repeat(3) { runRound() }
    repeat(measurementRounds) { round ->
      val ratio = runRound()
      ratios += ratio
      println("PIN_OVERHEAD round=$round ratio=$ratio")
    }

    val medianRatio = ratios.sorted().let { it[it.size / 2] }
    println("PIN_OVERHEAD median_ratio=$medianRatio budget=1.2")
    assertTrue(
      medianRatio <= 1.2,
      "Rotating pin check overhead ratio $medianRatio exceeds the 1.2x baseline budget",
    )
  }

  // ---------------------------------------------------------------------------
  // Real TLS through MockWebServer and OkHttpClient
  // ---------------------------------------------------------------------------

  @Test
  fun tenConsecutiveRotationsWithOverlapPinsHaveNoInterruption() {
    platform.assumeNotBouncyCastle()
    val hostname = host
    val rootCa =
      HeldCertificate
        .Builder()
        .serialNumber(1L)
        .certificateAuthority(1)
        .commonName("pin-rotation-root")
        .build()
    val leaves = (0..10).map { rotationLeaf(rootCa, it, hostname) }
    val pins = leaves.map { pin(it.certificate) }

    val events = Collections.synchronizedList(mutableListOf<PinMismatchEvent>())
    val handshakeRecorder = PinRecordingEventListener()
    val pinner =
      RotatingCertificatePinner
        .builder()
        .version(0L)
        .add(hostname, pins[0], PinRole.ACTIVE, 0L)
        .add(hostname, pins[1], PinRole.NEXT, 1L)
        .alertListener { events.add(it) }
        .build()
    val client = newPinnedClient(rootCa, pinner, handshakeRecorder)

    server.useHttps(serverSslFactory(leaves[0]))
    repeat(11) {
      server.enqueue(
        MockResponse
          .Builder()
          .code(200)
          .body("rotation-response")
          .build(),
      )
    }

    client.get("generation-0")

    for (generation in 1..10) {
      // Remote configuration is installed BEFORE the backend cuts over, with overlap entries.
      val configuration = PinConfiguration.builder(generation.toLong())
      configuration.add(hostname, pins[generation - 1], PinRole.LEGACY, (generation - 1).toLong())
      configuration.add(hostname, pins[generation], PinRole.ACTIVE, generation.toLong())
      if (generation + 1 <= 10) {
        configuration.add(hostname, pins[generation + 1], PinRole.NEXT, (generation + 1).toLong())
      }
      val update = pinner.update(configuration.build())
      assertTrue(update.changed)

      server.useHttps(serverSslFactory(leaves[generation]))
      client.connectionPool.evictAll() // Force a fresh TLS handshake against the new certificate.
      client.get("generation-$generation")
    }

    assertEquals(10L, pinner.version)
    assertEquals(10L, pinner.updateCount)
    assertTrue(events.isEmpty(), "Overlap rotation produced pin alerts: $events")
    for (generation in 1..10) {
      assertTrue(
        handshakeRecorder.presentedPins.contains(pins[generation]),
        "Rotation $generation did not handshake with ${pins[generation]}; " +
          "observed=${handshakeRecorder.presentedPins}",
      )
    }

    // Clients derived with newBuilder() share the atomically updated rotation state.
    val derivedClient = client.newBuilder().build()
    assertTrue(derivedClient.certificatePinner is RotatingCertificatePinner)
    assertEquals(10L, (derivedClient.certificatePinner as RotatingCertificatePinner).version)

    client.connectionPool.evictAll()
  }

  @Test
  fun stalePinnedClientDegradesOverRealTlsThenRemoteUpdateRestoresPinning() {
    platform.assumeNotBouncyCastle()
    val hostname = host
    val rootCa =
      HeldCertificate
        .Builder()
        .serialNumber(1L)
        .certificateAuthority(1)
        .commonName("pin-degrade-root")
        .build()
    val oldLeaf = rotationLeaf(rootCa, 0, hostname)
    val newLeaf = rotationLeaf(rootCa, 1, hostname)
    val oldPin = pin(oldLeaf.certificate)
    val newPin = pin(newLeaf.certificate)

    val events = Collections.synchronizedList(mutableListOf<PinMismatchEvent>())
    val pinner =
      RotatingCertificatePinner
        .builder()
        .version(0L)
        .add(hostname, oldPin, PinRole.ACTIVE, 0L) // The fixed pin baked into an old release.
        .policy(PinFailurePolicy.DEGRADE_TO_SYSTEM_TRUST)
        .alertListener { events.add(it) }
        .build()
    val client = newPinnedClient(rootCa, pinner, PinRecordingEventListener())

    server.useHttps(serverSslFactory(oldLeaf))
    server.enqueue(
      MockResponse
        .Builder()
        .code(200)
        .body("old-certificate")
        .build(),
    )
    server.enqueue(
      MockResponse
        .Builder()
        .code(200)
        .body("degraded")
        .build(),
    )
    server.enqueue(
      MockResponse
        .Builder()
        .code(200)
        .body("remotely-fixed")
        .build(),
    )

    assertEquals("old-certificate", client.get("old"))
    assertTrue(events.isEmpty())

    // Backend rotates to a new key without an overlap window for the stale client.
    server.useHttps(serverSslFactory(newLeaf))
    client.connectionPool.evictAll()
    assertEquals("degraded", client.get("rotated"))

    assertEquals(1, events.size)
    val event = events.single()
    assertEquals(hostname, event.hostname)
    assertEquals(0L, event.configurationVersion)
    assertEquals(PinFailurePolicy.DEGRADE_TO_SYSTEM_TRUST, event.policy)
    assertEquals(PinAlertAction.DEGRADED, event.action)
    assertEquals(listOf(oldPin), event.expectedPins)
    assertTrue(event.presentedPins.contains(newPin))

    // The remote configuration channel pushes the new pin; the next connection pins strictly.
    val remoteConfiguration =
      PinConfiguration
        .builder(1L)
        .add(hostname, oldPin, PinRole.LEGACY, 0L)
        .add(hostname, newPin, PinRole.ACTIVE, 1L)
        .build()
    pinner.updateFrom(PinConfigurationSource { remoteConfiguration })
    client.connectionPool.evictAll()
    assertEquals("remotely-fixed", client.get("fixed"))
    assertEquals(1, events.size, "The remote update should restore a matching pin without alerts")

    client.connectionPool.evictAll()
  }

  @Test
  fun concurrentRequestsDuringRemoteUpdatesAreRaceFree() {
    platform.assumeNotBouncyCastle()
    val hostname = host
    val rootCa =
      HeldCertificate
        .Builder()
        .serialNumber(1L)
        .certificateAuthority(1)
        .commonName("pin-race-root")
        .build()
    val leaf = rotationLeaf(rootCa, 0, hostname)
    val currentPin = pin(leaf.certificate)
    val extraPins =
      (1..4).map { pin(rotationLeaf(rootCa, 100 + it, hostname).certificate) }

    val events = Collections.synchronizedList(mutableListOf<PinMismatchEvent>())
    val pinner =
      RotatingCertificatePinner
        .builder()
        .version(0L)
        .add(hostname, currentPin, PinRole.ACTIVE, 0L)
        .alertListener { events.add(it) }
        .build()
    val client = newPinnedClient(rootCa, pinner, PinRecordingEventListener())
    server.useHttps(serverSslFactory(leaf))

    val threadCount = 16
    val requestsPerThread = 20
    val totalRequests = threadCount * requestsPerThread
    repeat(totalRequests) {
      server.enqueue(
        MockResponse
          .Builder()
          .code(200)
          .body("ok")
          .build(),
      )
    }

    val errors = Collections.synchronizedList(mutableListOf<Throwable>())
    val successes = AtomicInteger(0)
    val executor = Executors.newFixedThreadPool(threadCount + 1)
    val start = CountDownLatch(1)

    val workers =
      (0 until threadCount).map { thread ->
        executor.submit {
          start.await()
          repeat(requestsPerThread) { requestIndex ->
            val path = "/concurrent/$thread/$requestIndex"
            try {
              client
                .newCall(Request.Builder().url(server.url(path)).build())
                .execute()
                .use { response ->
                  if (response.code != 200) {
                    errors.add(AssertionError("Unexpected response code ${response.code}"))
                  } else {
                    response.body.string()
                    successes.incrementAndGet()
                  }
                }
            } catch (throwable: Throwable) {
              errors.add(throwable)
            }
          }
        }
      }
    val updater =
      executor.submit {
        start.await()
        repeat(64) { iteration ->
          val configuration =
            PinConfiguration
              .builder(1_000L + iteration)
              .add(hostname, currentPin, PinRole.ACTIVE, 1_000L + iteration)
              .add(hostname, extraPins[iteration % extraPins.size], PinRole.NEXT, 1_001L + iteration)
              .build()
          pinner.update(configuration)
        }
      }

    start.countDown()
    (workers + updater).forEach { future -> future.get(60, TimeUnit.SECONDS) }
    executor.shutdown()
    assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))

    assertTrue(errors.isEmpty(), "Concurrent request failures: ${errors.take(5)}")
    assertEquals(totalRequests, successes.get())
    assertTrue(events.isEmpty(), "Concurrent rotations produced pin alerts: $events")
    assertEquals(64L, pinner.updateCount)

    client.connectionPool.evictAll()
  }

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------

  private fun rotationLeaf(
    rootCa: HeldCertificate,
    index: Int,
    hostname: String,
  ): HeldCertificate =
    HeldCertificate
      .Builder()
      .signedBy(rootCa)
      .serialNumber(2_000L + index)
      .commonName(hostname)
      .addSubjectAlternativeName(hostname)
      .build()

  private fun serverSslFactory(certificate: HeldCertificate) =
    HandshakeCertificates
      .Builder()
      .heldCertificate(certificate)
      .build()
      .sslSocketFactory()

  private fun newPinnedClient(
    rootCa: HeldCertificate,
    pinner: RotatingCertificatePinner,
    eventListener: EventListener,
  ): OkHttpClient {
    val trustCertificates =
      HandshakeCertificates
        .Builder()
        .addTrustedCertificate(rootCa.certificate)
        .build()
    return clientTestRule
      .newClientBuilder()
      .sslSocketFactory(trustCertificates.sslSocketFactory(), trustCertificates.trustManager)
      .certificatePinner(pinner)
      .eventListenerFactory(clientTestRule.wrap(eventListener))
      .build()
  }

  private fun OkHttpClient.get(path: String): String =
    newCall(Request.Builder().url(server.url(path)).build())
      .execute()
      .use { response ->
        assertTrue(response.isSuccessful, "GET $path returned code ${response.code}")
        response.body.string()
      }

  private inline fun measureNanos(block: () -> Unit): Long {
    val start = System.nanoTime()
    block()
    return System.nanoTime() - start
  }

  /** Records the leaf SPKI pin presented by every completed TLS handshake. */
  private class PinRecordingEventListener : EventListener() {
    val presentedPins: MutableList<String> = Collections.synchronizedList(mutableListOf())

    override fun secureConnectEnd(
      call: Call,
      handshake: Handshake?,
    ) {
      handshake?.peerCertificates?.firstOrNull()?.let { certificate ->
        presentedPins.add(pin(certificate))
      }
    }
  }
}
