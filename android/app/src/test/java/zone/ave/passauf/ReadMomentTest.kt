package zone.ave.passauf

import zone.ave.passauf.ui.ReadMoment
import zone.ave.passauf.ui.readMoment
import kotlin.test.Test
import kotlin.test.assertEquals

class ReadMomentTest {

    private fun finished(ok: Boolean, tagLost: Boolean = false, imported: Boolean = false) =
        ReadState.Finished(
            DocumentReport(ok = ok),
            directory = null,
            keyKind = KeyKind.MRZ,
            tagLost = tagLost,
            imported = imported,
        )

    @Test
    fun a_read_off_a_chip_is_announced() {
        assertEquals(ReadMoment.Quiet, readMoment(ReadState.WaitingForTag))
        assertEquals(ReadMoment.Found, readMoment(ReadState.Reading("connecting", "")))
        assertEquals(ReadMoment.Succeeded, readMoment(finished(ok = true)))
        assertEquals(ReadMoment.Failed, readMoment(finished(ok = false)))
        assertEquals(ReadMoment.Failed, readMoment(finished(ok = true, tagLost = true)))
    }

    /** The bar never steps back between one file's last piece and the next one's start. */
    @Test
    fun the_bar_fills_within_each_file() {
        fun at(file: Int, read: Int, length: Int) =
            ReadState.Reading("readingFile", "", file, 4, read, length).fraction

        assertEquals(0f, ReadState.Reading("authenticating", "").fraction)
        assertEquals(0f, at(1, 0, 0))
        assertEquals(0.375f, at(2, 500, 1000))
        assertEquals(at(3, 0, 0), at(2, 1000, 1000))
        assertEquals(1f, at(4, 1000, 1000))
    }

    /** Files read before there is a session are part of setting one up. */
    @Test
    fun the_steps_follow_the_session() {
        fun step(stage: String, method: String? = null) =
            ReadState.Reading(stage, "", method = method).step

        assertEquals(ReadStep.Connecting, step("connecting"))
        assertEquals(ReadStep.SigningIn, step("readingFile"))
        assertEquals(ReadStep.SigningIn, step("authenticating"))
        assertEquals(ReadStep.ReadingFiles, step("authenticated", "BAC"))
        assertEquals(ReadStep.ReadingFiles, step("readingFile", "BAC"))
        assertEquals(ReadStep.Checking, step("checkingChip", "BAC"))
        assertEquals("PACE", authenticationMethod("Authenticated with PACE (ECDH, AES-128)"))
        assertEquals("BAC", authenticationMethod("Authenticated with BAC"))
    }

    /** Fingerprints can come after a check of the chip, and the bar and steps go on. */
    @Test
    fun a_check_between_files_does_not_start_over() {
        val check = ReadState.Reading("checkingChip", "", 4, 5, method = "PACE")
        assertEquals(ReadStep.ReadingFiles, check.step)
        assertEquals(0.8f, check.fraction)
        val next = ReadState.Reading("readingFile", "", 5, 5, method = "PACE", reached = check.step)
        assertEquals(ReadStep.ReadingFiles, next.step)
        assertEquals(0.8f, next.fraction)
        // LDS2 files come after everything else, and are not counted.
        val late = ReadState.Reading("readingFile", "", method = "PACE", reached = ReadStep.Checking)
        assertEquals(ReadStep.Checking, late.step)
    }

    @Test
    fun a_saved_read_is_not() {
        assertEquals(ReadMoment.Quiet, readMoment(ReadState.Reading("opening", "")))
        assertEquals(ReadMoment.Quiet, readMoment(finished(ok = true, imported = true)))
        assertEquals(ReadMoment.Quiet, readMoment(finished(ok = false, imported = true)))
    }
}
