package zone.ave.passauf

/**
 * The digit a document prints after [field], for comparing with the document, or null
 * while there is nothing in it or something no machine readable zone can hold.
 *
 * Only for showing. The library works out its own when it makes the key.
 */
fun checkDigit(field: String): Char? {
    if (field.isEmpty()) {
        return null
    }
    val weights = intArrayOf(7, 3, 1)
    var sum = 0
    field.forEachIndexed { index, char ->
        val value = when (char) {
            in '0'..'9' -> char - '0'
            in 'A'..'Z' -> char - 'A' + 10
            '<' -> 0
            else -> return null
        }
        sum += value * weights[index % 3]
    }
    return '0' + sum % 10
}
