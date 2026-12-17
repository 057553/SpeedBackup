package com.xayah.dex

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPOutputStream

class HttpReadTest {
    @Test fun compatProbeNeverNeedsToCreateSharedParents() {
        val calls = mutableListOf<String>()
        assertEquals("backup", WebDavUtil.existingProbeParent("backup/missing/a") {
            calls.add(it)
            if (it == "backup") 207 else 404
        })
        assertEquals(listOf("backup/missing/a", "backup/missing", "backup"), calls)
        assertEquals("", WebDavUtil.existingProbeParent("missing") { 404 })
        assertEquals("private/path", WebDavUtil.existingProbeParent("private/path") { 403 })
    }

    @Test fun malformedSuccessfulPropfindIsNeverAnEmptyListing() {
        val parser = WebDavUtil::class.java.getDeclaredMethod("parseDavEntries", ByteArray::class.java)
        parser.isAccessible = true
        for (body in listOf("", "<html/>", "<!DOCTYPE test><test/>")) {
            val failure = runCatching { parser.invoke(WebDavUtil, body.toByteArray()) }.exceptionOrNull()
            assertEquals(502, HttpCore.extractCode(requireNotNull(failure?.cause)))
        }
        val xml = "<multistatus xmlns='DAV:'><response><href>/a/</href></response></multistatus>"
        assertEquals(1, (parser.invoke(WebDavUtil, xml.toByteArray()) as List<*>).size)
    }

    @Test fun rejectedBatchPathsDoNotSuppressLaterRows() {
        val manifest = "../escape\tmissing\nbad//path\tmissing\nvalid..name\tmissing\n"
        val plain = WebDavUtil.putBatchRel("", "", "", "", manifest)
        assertEquals(500, plain.first)
        assertEquals(2, plain.second.lines().count { it.endsWith("BAD_ENTRY") })
        assertTrue(plain.second.contains("valid..name\t0\t0\tNO_FILE"))
        val managed = WebDavUtil.managedBatchPutRelWithParents("", "", "", null, null, "", manifest)
        assertEquals(400, managed.first)
        assertEquals(2, managed.second.lines().count { it.endsWith("BAD_ENTRY") })
        assertTrue(managed.second.contains("valid..name\tmissing\t404\tlocal-file-missing"))
        assertTrue(managed.second.contains("total=3\tok=0\tfailed=3"))
    }

    @Test fun fixedBodiesRespectTheirOwnBoundaryAndBufferSize() {
        for (length in listOf(0, 128, HttpCore.COPY_BUF_SIZE + 17)) {
            val bytes = ByteArray(length + 1) { (it * 17).toByte() }
            var maxBuffer = 0
            val input = object : ByteArrayInputStream(bytes) {
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    maxBuffer = maxOf(maxBuffer, b.size)
                    return super.read(b, off, len)
                }
            }
            val output = ByteArrayOutputStream()
            HttpCore.readFixed(input, length.toLong(), output)
            assertArrayEquals(bytes.copyOfRange(0, length), output.toByteArray())
            assertEquals(bytes.last().toInt() and 255, input.read())
            assertEquals(minOf(length, HttpCore.COPY_BUF_SIZE), maxBuffer)
        }
        assertThrows(EOFException::class.java) {
            HttpCore.readFixed(ByteArrayInputStream(byteArrayOf(1)), Long.MAX_VALUE, ByteArrayOutputStream())
        }
    }

    @Test fun malformedFramesFailAndEncodedFramesStopAtTheirBoundary() {
        val chunked = mapOf("transfer-encoding" to listOf("chunked"))
        for (invalid in listOf("3\r\n12", "1\r\nx\r\n0\r\nX-Incomplete: yes\r\n")) {
            assertThrows(EOFException::class.java) {
                HttpCore.readResponseBody(chunked, invalid.byteInputStream(), ByteArrayOutputStream())
            }
        }
        val payload = "encoded body".toByteArray()
        val compressed = ByteArrayOutputStream().also { buffer ->
            GZIPOutputStream(buffer).use { it.write(payload) }
        }.toByteArray()
        val input = ByteArrayInputStream(compressed + 42.toByte())
        val headers = mapOf("content-length" to listOf(compressed.size.toString()), "content-encoding" to listOf("gzip"))
        val output = ByteArrayOutputStream()
        HttpCore.readResponseBody(headers, input, output, decodeContent = true)
        assertArrayEquals(payload, output.toByteArray())
        assertEquals(42, input.read())
    }

    @Test fun connectionReaderRetainsPrefetchedDataAcrossRequests() = exchange(false)
    @Test fun unsolicitedResponseCannotSatisfyNextRequest() = exchange(true)

    private fun exchange(unsolicited: Boolean) {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 5000
            val exchange = FutureTask {
                server.accept().use { peer ->
                    peer.soTimeout = 5000
                    val requests = peer.getInputStream()
                    readRequest(requests)
                    // Place multiple frames in a single socket write to exercise buffered read-ahead.
                    val frames = "HTTP/1.1 100 Continue\r\n\r\n" +
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                            "3;ext=y\r\none\r\n0\r\nX-Final: yes\r\n\r\n"
                    val reply = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
                    val first = frames + if (unsolicited) reply + "bad" else ""
                    peer.getOutputStream().write(first.toByteArray(Charsets.US_ASCII))
                    // No pipelining. A second response before the next GET is unsolicited.
                    val next = if (unsolicited) server.accept() else peer
                    next.use {
                        it.soTimeout = 5000
                        readRequest(it.getInputStream())
                        it.getOutputStream().write((reply + "two").toByteArray(Charsets.US_ASCII))
                    }
                }
            }
            Thread(exchange, "http-read-test").apply { isDaemon = true; start() }
            val client = HttpCore.Client()
            try {
                val url = "http://127.0.0.1:${server.localPort}/"
                for (body in listOf("one", "two")) {
                    val output = ByteArrayOutputStream()
                    assertEquals(200, client.getTo(url, output))
                    assertEquals(body, output.toString("US-ASCII"))
                }
                exchange.get(5, TimeUnit.SECONDS)
            } finally {
                client.closeAll()
            }
        }
    }

    private fun readRequest(input: InputStream) {
        assertTrue(HttpCore.readHttpLine(input).startsWith("GET "))
        while (HttpCore.readHttpLine(input).isNotEmpty()) {}
    }
}
