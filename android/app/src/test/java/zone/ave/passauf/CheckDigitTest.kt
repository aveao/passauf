package zone.ave.passauf

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class CheckDigitTest {
    /** The specimen from ICAO 9303 part 4. */
    @Test
    fun the_digits_are_the_ones_on_the_specimen() {
        assertEquals('6', checkDigit("L898902C3"))
        assertEquals('2', checkDigit("740812"))
        assertEquals('9', checkDigit("120415"))
    }

    @Test
    fun filler_makes_no_difference() {
        assertEquals(checkDigit("D23145"), checkDigit("D23145<<<"))
    }

    @Test
    fun there_is_none_for_what_a_zone_cannot_hold() {
        assertNull(checkDigit(""))
        assertNull(checkDigit("AB-12"))
        assertNull(checkDigit("ÄB12"))
    }
}
