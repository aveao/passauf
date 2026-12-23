package zone.ave.passauf

import java.time.LocalDate
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MrzDateTest {

    private val today = LocalDate.of(2026, 8, 5)

    private fun birth(value: String) = MrzDate.parse(value, isBirth = true, today)
    private fun expiry(value: String) = MrzDate.parse(value, isBirth = false, today)

    @Test
    fun nobody_was_born_after_today() {
        assertEquals(LocalDate.of(2026, 8, 5), birth("260805")?.toLocalDate())
        assertEquals(LocalDate.of(1926, 8, 6), birth("260806")?.toLocalDate())
        assertEquals(LocalDate.of(1974, 8, 12), birth("740812")?.toLocalDate())
    }

    @Test
    fun an_expiry_is_at_most_twenty_years_ahead() {
        assertEquals(LocalDate.of(2031, 4, 15), expiry("310415")?.toLocalDate())
        assertEquals(2046, expiry("461231")?.year)
        assertEquals(1999, expiry("990101")?.year)
    }

    @Test
    fun dates_that_do_not_exist_are_refused() {
        for (value in listOf("991332", "990230", "9908", "", "99AB01")) {
            assertNull(birth(value), value)
        }
        assertNull(expiry("270229"))
        assertEquals(LocalDate.of(2028, 2, 29), expiry("280229")?.toLocalDate())
    }

    /** These are on real documents, and refusing them would lock their holders out. */
    @Test
    fun unknown_months_and_days_are_dates() {
        assertEquals(MrzDate(1950, null, null), birth("500000"))
        assertEquals(MrzDate(1950, null, null), birth("50<<<<"))
        assertEquals("1950, month and day unknown", birth("500000")?.inWords(Locale.ENGLISH))
        assertEquals("June 1950, day unknown", birth("500600")?.inWords(Locale.ENGLISH))
        assertNull(birth("500012"))
    }

    @Test
    fun the_form_waits_for_real_dates() {
        val form = AccessForm(
            documentNumber = "L898902C",
            dateOfBirth = "740812",
            dateOfExpiry = "310415",
        )
        assertTrue(form.isComplete)
        assertFalse(form.copy(dateOfExpiry = "311332").isComplete)
        assertTrue(form.copy(dateOfBirth = "740000").isComplete)
    }
}
