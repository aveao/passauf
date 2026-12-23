package zone.ave.passauf

import java.time.DateTimeException
import java.time.LocalDate
import java.time.Month
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.time.format.TextStyle
import java.util.Locale

/**
 * What the six characters of a YYMMDD field say, for showing back to whoever typed them.
 *
 * Only for showing. The chip's key is made from the characters as they are, so nothing
 * here feeds into it.
 *
 * A document can leave parts of a birth date unknown, or all of it, which is printed as
 * `<<`. A date without them is a date and not a mistake.
 */
data class MrzDate(val year: Int?, val month: Int?, val day: Int?) {

    /** The whole date, when all of it is known. */
    fun toLocalDate(): LocalDate? =
        if (year == null || month == null || day == null) null else LocalDate.of(year, month, day)

    /** Written with the month as a word, so that a day and a month cannot be confused. */
    fun inWords(locale: Locale = Locale.getDefault()): String {
        val whole = toLocalDate()
        if (whole != null) {
            return whole.format(
                DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG).withLocale(locale)
            )
        }
        return if (year == null) {
            "Date not known"
        } else if (month == null) {
            "$year, month and day unknown"
        } else {
            val name = Month.of(month).getDisplayName(TextStyle.FULL_STANDALONE, locale)
            "$name $year, day unknown"
        }
    }

    companion object {
        /** The same as the library's, so the form and the result name the same year. */
        const val EXPIRY_HORIZON_YEARS = 20

        /** Null for anything that is not a date, including one that is only half typed. */
        fun parse(value: String, isBirth: Boolean, today: LocalDate = LocalDate.now()): MrzDate? {
            if (value.length != 6) {
                return null
            }
            if (isBirth && '<' in value) {
                return withFillers(value, today)
            }
            val shortYear = value.substring(0, 2).toIntOrNull() ?: return null
            val month = value.substring(2, 4).toIntOrNull() ?: return null
            val day = value.substring(4, 6).toIntOrNull() ?: return null
            // A known day in an unknown month is not something a document says.
            if (month == 0 && day != 0) {
                return null
            }

            // Two digits do not say which century, so this is the library's guess: the
            // latest that puts a birth in the past, and an expiry not too far ahead.
            val latest = if (isBirth) today.year else today.year + EXPIRY_HORIZON_YEARS
            val recent = dateIn(2000 + shortYear, month, day)
            val tooLate = 2000 + shortYear > latest ||
                (isBirth && recent?.toLocalDate()?.isAfter(today) == true)
            return if (tooLate) dateIn(1900 + shortYear, month, day) else recent
        }

        /**
         * A date with fillers in it. Any part that has one counts as unknown, and so does
         * whatever is smaller than that part, since it would say little on its own.
         *
         * The scanner takes any mix of digits and fillers from the document, so nothing
         * of the kind can be refused here, or it could not be read at all.
         */
        private fun withFillers(value: String, today: LocalDate): MrzDate? {
            if (value.any { it != '<' && it !in '0'..'9' }) {
                return null
            }
            val known = value.chunked(2).takeWhile { '<' !in it }.joinToString("")
            if (known.isEmpty()) {
                return MrzDate(null, null, null)
            }
            return parse(known.padEnd(6, '0'), isBirth = true, today)
        }

        private fun dateIn(year: Int, month: Int, day: Int): MrzDate? {
            try {
                LocalDate.of(year, if (month == 0) 1 else month, if (day == 0) 1 else day)
            } catch (_: DateTimeException) {
                return null
            }
            return MrzDate(year, month.takeIf { it != 0 }, day.takeIf { it != 0 })
        }
    }
}
