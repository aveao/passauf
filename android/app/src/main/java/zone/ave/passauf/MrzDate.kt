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
        /**
         * The years an expiry can be in. The same as the library's, so the form and the
         * result name the same one: the first documents with a chip are from 2004, and a
         * hundred years from there leave one for every two digits.
         */
        val EXPIRY_YEARS = 2004..2103

        /** Null for anything that is not a date, including one that is only half typed. */
        fun parseExpiry(value: String): MrzDate? {
            val (shortYear, month, day) = numbers(value) ?: return null
            val year = 2000 + shortYear
            return dateIn(if (year in EXPIRY_YEARS) year else year + 100, month, day)
        }

        /**
         * Likewise. The latest year that puts it in the past, and not after [expiry], which
         * is as printed too: somebody born in 20 whose document expired in 2010 was born in
         * 1920. An expiry that is not a date yet is ignored.
         */
        fun parseBirth(
            value: String,
            expiry: String = "",
            today: LocalDate = LocalDate.now(),
        ): MrzDate? {
            if (value.length == 6 && '<' in value) {
                return withFillers(value, expiry, today)
            }
            val (shortYear, month, day) = numbers(value) ?: return null
            val latest = listOfNotNull(today, parseExpiry(expiry)?.toLocalDate()).min()
            val recent = dateIn(2000 + shortYear, month, day)
            val tooLate = 2000 + shortYear > latest.year ||
                recent?.toLocalDate()?.isAfter(latest) == true
            return if (tooLate) dateIn(1900 + shortYear, month, day) else recent
        }

        /** Year, month and day as two digits each. */
        private fun numbers(value: String): Triple<Int, Int, Int>? {
            if (value.length != 6) {
                return null
            }
            val shortYear = value.substring(0, 2).toIntOrNull() ?: return null
            val month = value.substring(2, 4).toIntOrNull() ?: return null
            val day = value.substring(4, 6).toIntOrNull() ?: return null
            // A known day in an unknown month is not something a document says.
            if (month == 0 && day != 0) {
                return null
            }

            return Triple(shortYear, month, day)
        }

        /**
         * A date with fillers in it. Any part that has one counts as unknown, and so does
         * whatever is smaller than that part, since it would say little on its own.
         *
         * The scanner takes any mix of digits and fillers from the document, so nothing
         * of the kind can be refused here, or it could not be read at all.
         */
        private fun withFillers(value: String, expiry: String, today: LocalDate): MrzDate? {
            if (value.any { it != '<' && it !in '0'..'9' }) {
                return null
            }
            val known = value.chunked(2).takeWhile { '<' !in it }.joinToString("")
            if (known.isEmpty()) {
                return MrzDate(null, null, null)
            }
            return parseBirth(known.padEnd(6, '0'), expiry, today)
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
