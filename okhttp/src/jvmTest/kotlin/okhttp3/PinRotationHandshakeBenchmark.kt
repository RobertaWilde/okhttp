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

import java.util.concurrent.TimeUnit
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.junit5.StartStop
import okhttp3.CertificatePinner.Companion.pin
import okhttp3.testing.PlatformRule
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.RegisterExtension

/**
 * Compares full TLS handshake latency with the stock [CertificatePinner] baseline against
 * [RotatingCertificatePinner]. The rotation machinery must stay within the 1.2x overhead budget
 * because its hot path is one atomic snapshot read plus the unchanged pin match.
 */
@Tag("Slowish")
class PinRotationHandshakeBenchmark {
  @RegisterExtension
  val platform = PlatformRule()

  @RegisterExtension
  val clientTestRule = OkHttpClientTestRule()

  @StartStop
  private val server = MockWebServer()

  private lateinit var url: HttpUrl
  private lateinit var pinValues: List<String>
  private lateinit var trustCertificates: HandshakeCertificates

  @BeforeEach
  fun setUp() {
    platform.assumeNotBouncyCastle()
    val hostname = server.hostName
    val rootCa =
      HeldCertificate
        .Builder()
        .serialNumber(1L)
        .certificateAuthority(1)
        .commonName("pin-benchmark-root")
        .build()
    val serverCertificate =
      HeldCertificate
        .Builder()
        .signedBy(rootCa)
        .serialNumber(2L)
        .commonName(hostname)
        .addSubjectAlternativeName(hostname)
        .build()
    // A rotation-sized pin set: current leaf plus several prior/next generations.
    val otherCertificates = (0 until 7).map { HeldCertificate.Builder().serialNumber(200L + it).build() }
    pinValues = (listOf(serverCertificate) + otherCertificates).map { pin(it.certificate) }
    trustCertificates =
      HandshakeCertificates
        .Builder()
        .addTrustedCertificate(rootCa.certificate)
        .build()
    server.useHttps(
      HandshakeCertificates
        .Builder()
        .heldCertificate(serverCertificate)
        .build()
        .sslSocketFactory(),
    )
    url = server.url("/")
  }

  @Test
  fun handshakeOverheadWithinBaselineBudget() {
    val baselinePinner = CertificatePinner.Builder().add(server.hostName, *pinValues.toTypedArray()).build()
    val rotatingBuilder = RotatingCertificatePinner.builder().version(7L)
    pinValues.forEachIndexed { index, value ->
      val role = if (index == 0) PinRole.ACTIVE else PinRole.LEGACY
      rotatingBuilder.add(server.hostName, value, role, index.toLong())
    }
    val rotatingPinner = rotatingBuilder.build()

    val baselineClient = newBenchmarkClient(baselinePinner)
    val rotatingClient = newBenchmarkClient(rotatingPinner)

    val warmup = 10
    val measurementRounds = 5
    val blocksPerRound = 12
    val blockIterations = 10
    val measuredRequests = measurementRounds * blocksPerRound * blockIterations * 2
    val totalRequests = 2 * warmup + measuredRequests
    repeat(totalRequests) {
      server.enqueue(
        MockResponse
          .Builder()
          .code(200)
          .body("ok")
          .build(),
      )
    }

    // Warm up both clients and the JIT with fresh handshakes.
    repeat(warmup) {
      oneFreshRequest(baselineClient)
      oneFreshRequest(rotatingClient)
    }

    val ratios = mutableListOf<Double>()
    for (round in 1..measurementRounds) {
      var baselineNanos = 0L
      var rotatingNanos = 0L
      repeat(blocksPerRound) { block ->
        if (block % 2 == 0) {
          baselineNanos += timeFreshHandshakes(baselineClient, blockIterations)
          rotatingNanos += timeFreshHandshakes(rotatingClient, blockIterations)
        } else {
          rotatingNanos += timeFreshHandshakes(rotatingClient, blockIterations)
          baselineNanos += timeFreshHandshakes(baselineClient, blockIterations)
        }
      }
      val ratio = rotatingNanos.toDouble() / baselineNanos.toDouble()
      ratios += ratio
      println(
        "HANDSHAKE_BENCHMARK round=$round baseline_total_ms=${baselineNanos / 1_000_000.0} " +
          "rotating_total_ms=${rotatingNanos / 1_000_000.0} ratio=$ratio",
      )
    }

    val medianRatio = ratios.sorted().let { it[it.size / 2] }
    println("HANDSHAKE_BENCHMARK median_ratio=$medianRatio budget=1.2")
    assertTrue(
      medianRatio <= 1.2,
      "Rotating pinner handshake overhead ratio $medianRatio exceeds the 1.2x baseline budget",
    )

    baselineClient.connectionPool.evictAll()
    rotatingClient.connectionPool.evictAll()
  }

  private fun newBenchmarkClient(pinner: CertificatePinner): OkHttpClient =
    clientTestRule
      .newClientBuilder()
      .connectionPool(ConnectionPool(0, 1, TimeUnit.MINUTES))
      .sslSocketFactory(trustCertificates.sslSocketFactory(), trustCertificates.trustManager)
      .certificatePinner(pinner)
      .build()

  private fun timeFreshHandshakes(
    client: OkHttpClient,
    iterations: Int,
  ): Long {
    val start = System.nanoTime()
    repeat(iterations) { oneFreshRequest(client) }
    return System.nanoTime() - start
  }

  private fun oneFreshRequest(client: OkHttpClient) {
    client.connectionPool.evictAll()
    client.newCall(Request.Builder().url(url).build()).execute().use { response ->
      check(response.code == 200) { "unexpected response code ${response.code}" }
      response.body.string()
    }
  }
}
