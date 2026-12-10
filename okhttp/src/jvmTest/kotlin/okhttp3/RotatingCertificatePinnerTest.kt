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

import assertk.assertThat
import assertk.assertions.contains
import assertk.assertions.hasSize
import assertk.assertions.isEmpty
import assertk.assertions.isEqualTo
import assertk.assertions.isLessThanOrEqualTo
import assertk.assertions.isTrue
import java.security.PublicKey
import java.security.cert.Certificate
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLPeerUnverifiedException
import kotlin.test.assertFailsWith
import okhttp3.CertificatePinner.Companion.pin
import okhttp3.RotatingCertificatePinner.RejectionEvent
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.Test

class RotatingCertificatePinnerTest {
  private var nowMillis: Long = 1_000_000L
  private val rejections = ConcurrentLinkedQueue<RejectionEvent>()

  private fun newBuilder() =
    RotatingCertificatePinner
      .Builder()
      .clockMillis { nowMillis }
      .rejectionListener { event -> rejections += event }

  // ---------------------------------------------------------------------------------------------
  // Single pin, multiple pins, rotation transition, pin expiry.
  // ---------------------------------------------------------------------------------------------

  @Test
  fun singlePinAcceptsMatchingCertificate() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    pinner.check("example.com", listOf(certA.certificate))
    assertThat(rejections).isEmpty()
  }

  @Test
  fun singlePinRejectsOtherCertificate() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(certB.certificate))
    }
    assertThat(rejections).hasSize(1)
    assertThat(rejections.single().reason).isEqualTo(RejectionEvent.Reason.PIN_MISMATCH)
  }

  @Test
  fun multiplePinsAcceptAnyMatch() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .add("example.com", certBSha256Pin)
        .build()
    pinner.check("example.com", listOf(certA.certificate))
    pinner.check("example.com", listOf(certB.certificate))
    assertThat(rejections).isEmpty()
  }

  @Test
  fun rotationTransitionWindow() {
    // Old pin enforced until T2; new pin enforced from T1. Overlap is the transition window.
    val t1 = 2_000_000L
    val t2 = 3_000_000L
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin, expiresAtMillis = t2)
        .add("example.com", certBSha256Pin, notBeforeMillis = t1)
        .build()

    // Before T1: only the old pin is enforced.
    nowMillis = t1 - 1
    pinner.check("example.com", listOf(certA.certificate))
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(certB.certificate))
    }

    // Transition window [T1, T2): both certificates connect, old clients keep working.
    nowMillis = t1
    pinner.check("example.com", listOf(certA.certificate))
    pinner.check("example.com", listOf(certB.certificate))

    // After T2: only the new pin is enforced.
    nowMillis = t2
    pinner.check("example.com", listOf(certB.certificate))
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(certA.certificate))
    }
  }

  @Test
  fun expiredPinsStopBeingEnforced() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin, expiresAtMillis = 2_000_000L)
        .build()

    nowMillis = 1_999_999L
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(certB.certificate))
    }

    // Once every pin for the host expired, the host degrades to unpinned instead of bricking.
    nowMillis = 2_000_000L
    pinner.check("example.com", listOf(certB.certificate))
    assertThat(pinner.findActivePins("example.com")).isEmpty()
  }

  @Test
  fun unpinnedHostnameIsNotChecked() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    pinner.check("other.com", listOf(certB.certificate))
    assertThat(rejections).isEmpty()
  }

  @Test
  fun wildcardPinsAreEnforced() {
    val pinner =
      newBuilder()
        .add("*.example.com", certASha256Pin)
        .build()
    pinner.check("a.example.com", listOf(certA.certificate))
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("a.example.com", listOf(certB.certificate))
    }
    // The wildcard does not pin the apex or other hosts.
    pinner.check("example.com", listOf(certB.certificate))
  }

  // ---------------------------------------------------------------------------------------------
  // Forged chains, expired pins, man-in-the-middle certificates: no crash, observable rejection.
  // ---------------------------------------------------------------------------------------------

  @Test
  fun forgedChainIsRejectedAndObserved() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    // Attacker-controlled chain presenting a lookalike certificate.
    val forged = HeldCertificate.Builder().commonName("example.com").build()
    val failure =
      assertFailsWith<SSLPeerUnverifiedException> {
        pinner.check("example.com", listOf(forged.certificate))
      }
    assertThat(failure.message!!).contains("Certificate pinning failure!")
    assertThat(rejections).hasSize(1)
    val event = rejections.single()
    assertThat(event.hostname).isEqualTo("example.com")
    assertThat(event.reason).isEqualTo(RejectionEvent.Reason.PIN_MISMATCH)
    assertThat(event.activePins).hasSize(1)
    assertThat(event.peerCertificatePins).hasSize(1)
  }

  @Test
  fun manInTheMiddleChainIsRejectedAndObserved() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    // A MITM presents its own CA + leaf; neither matches the pin.
    val mitmCa = HeldCertificate.Builder().certificateAuthority(0).build()
    val mitmLeaf =
      HeldCertificate
        .Builder()
        .commonName("example.com")
        .signedBy(mitmCa)
        .build()
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(mitmLeaf.certificate, mitmCa.certificate))
    }
    assertThat(rejections).hasSize(1)
    assertThat(rejections.single().reason).isEqualTo(RejectionEvent.Reason.PIN_MISMATCH)
  }

  @Test
  fun nonX509CertificatesDoNotCrashAndAreRejectedObservably() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    val bogus = FakeCertificate("not-a-real-certificate")
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(bogus))
    }
    assertThat(rejections).hasSize(1)
    assertThat(rejections.single().reason).isEqualTo(RejectionEvent.Reason.NO_X509_CERTIFICATES)
  }

  @Test
  fun emptyChainIsRejectedWhenPinned() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", emptyList())
    }
    assertThat(rejections.single().reason).isEqualTo(RejectionEvent.Reason.NO_X509_CERTIFICATES)
  }

  @Test
  fun mixedChainWithNonX509EntryStillEvaluatesX509Certificates() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    pinner.check("example.com", listOf(FakeCertificate("junk"), certA.certificate))
    assertThat(rejections).isEmpty()
  }

  @Test
  fun throwingRejectionListenerDoesNotMaskTheRejection() {
    val pinner =
      RotatingCertificatePinner
        .Builder()
        .clockMillis { nowMillis }
        .rejectionListener { throw RuntimeException("listener bug") }
        .add("example.com", certASha256Pin)
        .build()
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(certB.certificate))
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Hard limit on configuration size.
  // ---------------------------------------------------------------------------------------------

  @Test
  fun pinCountHardLimitIsEnforcedAtBuildTime() {
    val builder = newBuilder().maxPins(2)
    builder.add("a.com", certASha256Pin)
    builder.add("b.com", certASha256Pin)
    assertFailsWith<IllegalStateException> {
      builder.add("c.com", certASha256Pin)
    }
  }

  @Test
  fun maxPinsCannotExceedAbsoluteLimit() {
    assertFailsWith<IllegalArgumentException> {
      newBuilder().maxPins(RotatingCertificatePinner.MAX_PINS + 1)
    }
  }

  @Test
  fun rotateToEnforcesHardLimit() {
    val pinner =
      newBuilder()
        .maxPins(1)
        .add("a.com", certASha256Pin)
        .build()
    assertFailsWith<IllegalArgumentException> {
      pinner.rotateTo(
        setOf(
          RotatingCertificatePinner.Pin("a.com", certASha256Pin),
          RotatingCertificatePinner.Pin("b.com", certBSha256Pin),
        ),
      )
    }
  }

  @Test
  fun rotateToAtomicallySwapsConfiguration() {
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()
    pinner.check("example.com", listOf(certA.certificate))

    pinner.rotateTo(setOf(RotatingCertificatePinner.Pin("example.com", certBSha256Pin)))
    pinner.check("example.com", listOf(certB.certificate))
    assertFailsWith<SSLPeerUnverifiedException> {
      pinner.check("example.com", listOf(certA.certificate))
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Decision overhead vs. the existing CertificatePinner implementation.
  // ---------------------------------------------------------------------------------------------

  @Test
  fun checkOverheadIsWithinBudgetOfExistingImplementation() {
    val hostname = "example.com"
    val chain = listOf(certA.certificate)
    val baseline = CertificatePinner.Builder().add(hostname, certASha256Pin).build()
    val rotating = newBuilder().add(hostname, certASha256Pin).build()

    val baselineNanos = measureBestOf { baseline.check(hostname, chain) }
    val rotatingNanos = measureBestOf { rotating.check(hostname, chain) }

    val ratio = rotatingNanos.toDouble() / baselineNanos.toDouble()
    assertThat(ratio, "rotating check overhead ratio vs CertificatePinner")
      .isLessThanOrEqualTo(1.05)
  }

  private fun measureBestOf(
    warmupIterations: Int = 20_000,
    measuredRounds: Int = 7,
    iterationsPerRound: Int = 20_000,
    block: () -> Unit,
  ): Long {
    repeat(warmupIterations) { block() }
    var best = Long.MAX_VALUE
    repeat(measuredRounds) {
      val start = System.nanoTime()
      repeat(iterationsPerRound) { block() }
      val elapsed = System.nanoTime() - start
      if (elapsed < best) best = elapsed
    }
    return best
  }

  // ---------------------------------------------------------------------------------------------
  // Concurrency: no data races while checks and rotations overlap.
  // ---------------------------------------------------------------------------------------------

  @Test
  fun concurrentChecksAndRotationsHaveNoDataRaces() {
    val transitionPins =
      setOf(
        RotatingCertificatePinner.Pin("example.com", certASha256Pin),
        RotatingCertificatePinner.Pin("example.com", certBSha256Pin),
      )
    val pinner =
      newBuilder()
        .add("example.com", certASha256Pin)
        .build()

    val threadCount = 8
    val iterationsPerThread = 2_000
    val executor = Executors.newFixedThreadPool(threadCount)
    val startLatch = CountDownLatch(1)
    val failures = ConcurrentLinkedQueue<Throwable>()
    val completedChecks = AtomicInteger()

    // Both configurations accept certA, so every check must succeed regardless of interleaving.
    repeat(threadCount) {
      executor.execute {
        startLatch.await()
        repeat(iterationsPerThread) {
          try {
            pinner.check("example.com", listOf(certA.certificate))
            completedChecks.incrementAndGet()
          } catch (t: Throwable) {
            failures += t
          }
        }
      }
    }

    startLatch.countDown()
    // Rotate constantly while checks are in flight.
    repeat(500) {
      pinner.rotateTo(transitionPins)
      pinner.rotateTo(setOf(RotatingCertificatePinner.Pin("example.com", certASha256Pin)))
    }

    executor.shutdown()
    assertThat(executor.awaitTermination(60, TimeUnit.SECONDS)).isTrue()
    assertThat(completedChecks.get()).isEqualTo(threadCount * iterationsPerThread)
    assertThat(failures).isEmpty()
  }

  private class FakeCertificate(
    private val description: String,
  ) : Certificate("fake") {
    override fun getEncoded(): ByteArray = description.toByteArray()

    override fun verify(key: PublicKey) = Unit

    override fun verify(
      key: PublicKey,
      sigProvider: String,
    ) = Unit

    override fun toString(): String = description

    override fun getPublicKey(): PublicKey = throw UnsupportedOperationException()
  }

  companion object {
    private val certA = HeldCertificate.Builder().serialNumber(100L).build()
    private val certASha256Pin = pin(certA.certificate)
    private val certB = HeldCertificate.Builder().serialNumber(200L).build()
    private val certBSha256Pin = pin(certB.certificate)
  }
}
