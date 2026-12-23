package zone.ave.passauf

import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TagLinkTest {
    private val answer = byteArrayOf(0x90.toByte(), 0)

    @Test
    fun a_command_too_long_for_the_phone_is_not_a_lost_document() {
        var sent = 0
        val link = TagLink(longest = 261) { sent++; answer }
        assertNull(link.exchange(ByteArray(262)))
        assertEquals(0, sent)
        assertTrue(link.commandTooLong)
        assertFalse(link.lost)
        assertContentEquals(answer, link.exchange(ByteArray(261)))
    }

    @Test
    fun a_lost_document_is_not_asked_again() {
        var sent = 0
        val link = TagLink(longest = 261) { sent++; throw IOException("gone") }
        assertNull(link.exchange(ByteArray(5)))
        assertNull(link.exchange(ByteArray(5)))
        assertEquals(1, sent)
        assertTrue(link.lost)
        assertFalse(link.commandTooLong)
    }
}
