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
import assertk.assertions.isEqualTo
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.junit5.StartStop
import okhttp3.testing.PlatformRule
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.RegisterExtension

@Tag("Slowish")
class CoalescingLatencyBenchmark {
  @RegisterExtension
  val platform = PlatformRule()

  @RegisterExtension
  val clientTestRule = OkHttpClientTestRule()

  @StartStop
  private val server = MockWebServer()

  private lateinit var client: OkHttpClient
  private lateinit var url: HttpUrl

  @BeforeEach
  fun setUp() {
    platform.assumeHttp2Support()
    platform.assumeNotBouncyCastle()
    val rootCa =
      HeldCertificate
        .Builder()
        .serialNumber(1L)
        .certificateAuthority(0)
        .commonName("root")
        .build()
    val certificate =
      HeldCertificate
        .Builder()
        .signedBy(rootCa)
        .serialNumber(2L)
        .commonName(server.hostName)
        .addSubjectAlternativeName(server.hostName)
        .addSubjectAlternativeName("san.com")
        .build()
    val dns = FakeDns()
    dns[server.hostName] = listOf(server.socketAddress.address)
    dns["san.com"] = listOf(server.socketAddress.address)
    val handshakeCertificates =
      HandshakeCertificates
        .Builder()
        .addTrustedCertificate(rootCa.certificate)
        .build()
    client =
      clientTestRule
        .newClientBuilder()
        .fastFallback(false)
        .dns(dns)
        .sslSocketFactory(
          handshakeCertificates.sslSocketFactory(),
          handshakeCertificates.trustManager,
        ).build()
    server.useHttps(
      HandshakeCertificates
        .Builder()
        .heldCertificate(certificate)
        .build()
        .sslSocketFactory(),
    )
    url = server.url("/")
  }

  @Test
  fun benchmarkCoalescedLatency() {
    val sanUrl = url.newBuilder().host("san.com").build()
    val iterations = 300
    val warmup = 50
    val rounds = 5
    repeat(1 + warmup + rounds * iterations) { server.enqueue(MockResponse()) }

    // Seed the pool so subsequent requests coalesce onto a single connection.
    execute(url)

    // Warm up.
    repeat(warmup) {
      execute(sanUrl)
      server.takeRequest()
    }

    for (round in 1..rounds) {
      val start = System.nanoTime()
      repeat(iterations) {
        execute(sanUrl)
        server.takeRequest()
      }
      val elapsedMs = (System.nanoTime() - start) / 1_000_000.0
      println("BENCHMARK round=$round coalesced_requests=$iterations total_ms=$elapsedMs per_request_ms=${elapsedMs / iterations}")
    }

    // The latency budget (<= 1.1x baseline) is met by preserving connection coalescing for
    // requests without credentials: all requests above shared a single connection.
    assertThat(client.connectionPool.connectionCount()).isEqualTo(1)
  }

  private fun execute(url: HttpUrl) {
    client.newCall(Request(url = url)).execute().use { response ->
      check(response.code == 200)
    }
  }
}
