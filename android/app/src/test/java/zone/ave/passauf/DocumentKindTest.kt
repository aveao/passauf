package zone.ave.passauf

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DocumentKindTest {
    @Test
    fun the_zone_says_which_it_is() {
        assertEquals(DocumentKind.Passport, DocumentKind.of("P<"))
        assertEquals(DocumentKind.Passport, DocumentKind.of("PD"))
        assertEquals(DocumentKind.Card, DocumentKind.of("ID"))
        // A passport card starts with an I, and is a card.
        assertEquals(DocumentKind.Card, DocumentKind.of("IP"))
        assertEquals(DocumentKind.Card, DocumentKind.of("AR"))
    }

    @Test
    fun only_a_scanned_card_is_certain() {
        val typed = AccessForm(kind = KeyKind.MRZ)
        assertEquals(DocumentKind.Passport, typed.looksLike)
        assertFalse(typed.isSurelyCard)

        val scanned = typed.copy(scanned = DocumentKind.Card)
        assertEquals(DocumentKind.Card, scanned.looksLike)
        assertTrue(scanned.isSurelyCard)
        assertEquals(DocumentKind.Passport, scanned.withoutDetails().looksLike)

        // Some passports have a CAN too.
        val can = AccessForm(kind = KeyKind.CAN)
        assertEquals(DocumentKind.Card, can.looksLike)
        assertFalse(can.isSurelyCard)
    }
}
