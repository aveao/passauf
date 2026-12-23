package zone.ave.passauf

import zone.ave.passauf.ui.sizeInWords
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals

class SizeTest {
    @Test
    fun sizes_are_short_and_follow_the_locale() {
        assertEquals("93 bytes", sizeInWords(93, Locale.ENGLISH))
        assertEquals("15.7 KB", sizeInWords(15687, Locale.ENGLISH))
        assertEquals("15,7 KB", sizeInWords(15687, Locale.GERMANY))
    }
}
