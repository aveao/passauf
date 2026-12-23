package zone.ave.passauf

import zone.ave.passauf.ui.Outcome
import zone.ave.passauf.ui.Topic
import zone.ave.passauf.ui.checks
import zone.ave.passauf.ui.summary
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ChecksTest {
    private val fine = DocumentReport(
        ok = true,
        authentication = AuthenticationReport("BAC"),
        chipAuthentication = ChipAuthenticationReport("passed", "standalone", source = "DG14"),
        activeAuthentication = ActiveAuthenticationReport("passed"),
        integrity = IntegrityReport(securityObjectRead = true, checked = listOf(1, 2, 11)),
    )

    private fun failed(report: DocumentReport) =
        checks(report).filter { it.outcome == Outcome.Failed }

    private fun DocumentReport.withFiles(change: (IntegrityReport) -> IntegrityReport) =
        copy(integrity = change(integrity!!))

    @Test
    fun a_document_with_nothing_wrong() {
        assertEquals(
            listOf(
                "The files match their hashes" to "3 of 3 match EF.SOD",
                "The chip proved it has its keys" to "Chip and Active Authentication passed",
                "Who issued it was not checked" to "passauf cannot do this yet",
            ),
            summary(fine).map { it.title to it.note },
        )
        assertTrue(failed(fine).isEmpty())
        assertEquals(Topic.Issuer, checks(fine).first().topic)
    }

    /** Whatever else is there to say, this is said each time. */
    @Test
    fun the_issuer_is_never_said_to_have_been_checked() {
        val reports = listOf(
            fine,
            DocumentReport(ok = true),
            fine.copy(authentication = null),
            fine.withFiles { it.copy(mismatched = listOf(1)) },
        )
        for (report in reports) {
            for (list in listOf(summary(report), checks(report))) {
                assertEquals(Outcome.Unknown, list.single { it.topic == Topic.Issuer }.outcome)
            }
        }
    }

    @Test
    fun the_files_in_question_are_named() {
        val one = failed(fine.withFiles { it.copy(mismatched = listOf(1)) }).single()
        assertEquals("One file does not match its hash", one.title)
        assertEquals("DG1 differs from EF.SOD", one.note)
        assertTrue("The other 2 data groups match." in one.detail)

        val both = failed(
            fine.withFiles { it.copy(mismatched = listOf(1, 2), uncovered = listOf(12)) },
        ).single()
        assertEquals("2 files do not match their hashes", both.title)
        assertEquals("DG1, DG2 differ from EF.SOD; DG12 not covered by it", both.note)

        val extra = failed(fine.withFiles { it.copy(uncovered = listOf(12)) }).single()
        assertEquals("EF.SOD does not cover DG12", extra.note)
    }

    @Test
    fun files_that_were_not_read_are_not_a_failure() {
        assertTrue(failed(fine.withFiles { it.copy(unchecked = listOf(3)) }).isEmpty())
        val without = fine.copy(integrity = null)
        assertTrue(failed(without).isEmpty())
        assertEquals(Outcome.Unknown, summary(without).first { it.topic == Topic.Files }.outcome)
    }

    /** One key that checks out does not make up for one that does not. */
    @Test
    fun a_failed_key_wins_over_a_passed_one() {
        val report = fine.copy(chipAuthentication = ChipAuthenticationReport("failed", "mapping"))
        val line = summary(report).single { it.topic == Topic.ChipKey }
        assertEquals(Outcome.Failed, line.outcome)
        assertEquals("Chip Authentication failed", line.note)
        assertEquals("Chip Authentication (CAM) failed", failed(report).single().note)
        assertEquals(Outcome.Failed, checks(report).first().outcome)
    }

    @Test
    fun every_failure_reaches_the_summary() {
        val report = fine.copy(
            document = DocumentDetails(mrzChecksumsValid = false),
            cardAccessCheck = CardAccessCheckReport("differs", sources = listOf("DG14")),
        )
        val topics = summary(report).filter { it.outcome == Outcome.Failed }.map { it.topic }
        assertEquals(listOf(Topic.MrzDigits, Topic.CardAccess), topics)
    }

    @Test
    fun a_chip_without_keys_is_neither_passed_nor_failed() {
        val report = fine.copy(chipAuthentication = null, activeAuthentication = null)
        assertEquals(
            Outcome.Unknown,
            summary(report).single { it.topic == Topic.ChipKey }.outcome,
        )
    }

    @Test
    fun a_saved_read_says_so_and_nothing_about_the_chip() {
        val saved = fine.copy(
            authentication = null, chipAuthentication = null, activeAuthentication = null,
        )
        assertEquals(
            listOf(Topic.Saved, Topic.Files, Topic.Issuer),
            summary(saved).map { it.topic },
        )
        assertTrue(checks(saved).none { it.topic == Topic.ChipKey || it.topic == Topic.SignIn })
    }

    @Test
    fun terminal_authentication_is_only_mentioned_when_it_ran() {
        fun of(report: DocumentReport) = checks(report).find { it.topic == Topic.Terminal }?.outcome

        assertEquals(null, of(fine))
        val passed = TerminalAuthenticationReport("passed", "UTIS00001")
        assertEquals(Outcome.Passed, of(fine.copy(terminalAuthentication = passed)))
        val refused = fine.copy(terminalAuthentication = TerminalAuthenticationReport("incomplete"))
        assertEquals(Outcome.Unknown, of(refused))
        // It says nothing about the document, so the overview leaves it out.
        assertEquals(summary(fine), summary(refused))
    }
}
