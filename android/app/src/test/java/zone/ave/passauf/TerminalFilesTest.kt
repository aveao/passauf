package zone.ave.passauf

import java.io.ByteArrayInputStream
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull

class TerminalFilesTest {
    private val certificate = PickedFile("is.cvcert", byteArrayOf(0x7F, 0x21, 0x00))
    private val key = PickedFile("is.key", byteArrayOf(0x30, 0xFF.toByte()))
    private val accepted = TerminalCheck(
        certificates = listOf(
            TerminalCertificate("UTDV00001", "Document Verifier", "UTCVCA00001"),
            TerminalCertificate("UTIS00001", "terminal", "UTDV00001"),
        ),
    )

    @Test
    fun `nothing is used until it is all there and checked`() {
        assertNull(TerminalFiles().toOptions())
        assertNull(TerminalFiles(listOf(certificate)).toOptions())
        assertNull(TerminalFiles(key = key).toOptions())
        assertNull(TerminalFiles(listOf(certificate), key).forReading())

        val refused = TerminalFiles(listOf(certificate), key, TerminalCheck("it is malformed"))
        assertNull(refused.forReading())
        assertNull(refused.holder)
    }

    @Test
    fun `usable files are sent the way Rust reads them`() {
        val files = TerminalFiles(listOf(certificate), key, accepted)
        assertEquals("UTIS00001", files.holder)
        val options = ReadOptions(AccessKey.Can("123456"), terminal = files.forReading())
        val json = passaufJson.encodeToString(options)
        assertEquals(
            """{"certificates":["7f2100"],"key":"30ff"}""",
            json.substringAfter("\"terminal\":").dropLast(1),
        )
        assertFalse(options.toString().contains("30ff"))
    }

    @Test
    fun `a read without them does not mention them`() {
        val json = passaufJson.encodeToString(ReadOptions(AccessKey.Can("123456")))
        assertFalse(json.contains("terminal"), json)
    }

    private fun zip(vararg files: Pair<String, ByteArray>): ByteArrayInputStream {
        val bytes = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(bytes).use { zip ->
            for ((name, contents) in files) {
                zip.putNextEntry(java.util.zip.ZipEntry(name))
                zip.write(contents)
                zip.closeEntry()
            }
        }
        return ByteArrayInputStream(bytes.toByteArray())
    }

    @Test
    fun `a zip gives up everything that could be of use`() {
        val junk = zip(
            "folder/" to byteArrayOf(),
            "folder/is.cvcert" to certificate.bytes,
            "video.mp4" to ByteArray(200_000) { 1 },
            "a/b/is.key" to key.bytes,
        )
        val files = TerminalFiles.unzip(junk)
        assertEquals(listOf("is.cvcert", "is.key"), files.map { it.name })
        assertContentEquals(certificate.bytes, files[0].bytes)
        assertContentEquals(key.bytes, files[1].bytes)
    }

    @Test
    fun `a zip that is not one or holds too much is refused`() {
        val two = { zip("a" to ByteArray(100), "b" to ByteArray(100)) }
        assertEquals(2, TerminalFiles.unzip(two()).size)
        assertFailsWith<IOException> { TerminalFiles.unzip(two(), maxFiles = 1) }
        assertFailsWith<IOException> { TerminalFiles.unzip(two(), maxKept = 199) }
        assertFailsWith<IOException> { TerminalFiles.unzip(two(), maxBytes = 199) }
        assertFailsWith<IOException> { TerminalFiles.unzip(ByteArrayInputStream(key.bytes)) }
    }

    @Test
    fun `the key that fits is taken out of several`() {
        val other = PickedFile("other.key", byteArrayOf(0x30, 0x00))
        val found = listOf(other, PickedFile("notes.txt", byteArrayOf(1)), key, certificate)
        val kinds = listOf(
            TerminalFileKind.PrivateKey, TerminalFileKind.Other,
            TerminalFileKind.PrivateKey, TerminalFileKind.Certificates,
        )
        val check = { options: TerminalOptions ->
            if (options.key == "30ff") accepted else TerminalCheck("the key does not belong")
        }
        val files = TerminalFiles().withAll(found, kinds, check)
        assertEquals("is.key", files.key?.name)
        assertEquals(listOf("is.cvcert"), files.certificates.map { it.name })
        assertEquals("UTIS00001", files.holder)

        // With none that fits, one stays, so that the page can say what is wrong with it.
        val wrong = TerminalFiles().withAll(found.take(1) + certificate, kinds.take(1) + kinds.last(), check)
        assertEquals("other.key", wrong.key?.name)
        assertEquals("the key does not belong", wrong.check?.problem)

        // A key picked before still counts when the zip only brings certificates.
        val added = TerminalFiles(key = key).withAll(listOf(certificate), kinds.takeLast(1), check)
        assertEquals("UTIS00001", added.holder)

        assertEquals("Found 1 certificate file and 2 private keys.", foundInZip(kinds))
        assertEquals("Found no certificate files and no private keys.", foundInZip(emptyList()))
    }

    @Test
    fun `files too large to be certificates are refused`() {
        val bytes = ByteArray(10) { it.toByte() }
        assertContentEquals(bytes, TerminalFiles.readAtMost(ByteArrayInputStream(bytes), 10))
        assertFailsWith<IOException> { TerminalFiles.readAtMost(ByteArrayInputStream(bytes), 9) }
    }
}
