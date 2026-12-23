package zone.ave.passauf

import zone.ave.passauf.ui.integrityProblem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class IntegrityProblemTest {

    private val fine = IntegrityReport(securityObjectRead = true, checked = listOf(1, 2))

    @Test
    fun nothing_is_said_when_nothing_is_wrong() {
        assertNull(integrityProblem(null))
        assertNull(integrityProblem(fine))
        assertNull(integrityProblem(fine.copy(unchecked = listOf(3))))
        assertNull(integrityProblem(IntegrityReport(securityObjectRead = false)))
    }

    @Test
    fun the_files_in_question_are_named() {
        assertEquals("DG1 does not match EF.SOD", integrityProblem(fine.copy(mismatched = listOf(1))))
        assertEquals(
            "DG1, DG2 do not match EF.SOD; DG11 not covered by EF.SOD",
            integrityProblem(fine.copy(mismatched = listOf(1, 2), uncovered = listOf(11))),
        )
    }
}
