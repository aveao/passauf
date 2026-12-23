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

    @Test
    fun `files too large to be certificates are refused`() {
        val bytes = ByteArray(10) { it.toByte() }
        assertContentEquals(bytes, TerminalFiles.readAtMost(ByteArrayInputStream(bytes), 10))
        assertFailsWith<IOException> { TerminalFiles.readAtMost(ByteArrayInputStream(bytes), 9) }
    }
}
