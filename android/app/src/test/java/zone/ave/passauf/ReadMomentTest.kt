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

    @Test
    fun a_saved_read_is_not() {
        assertEquals(ReadMoment.Quiet, readMoment(ReadState.Reading("opening", "")))
        assertEquals(ReadMoment.Quiet, readMoment(finished(ok = true, imported = true)))
        assertEquals(ReadMoment.Quiet, readMoment(finished(ok = false, imported = true)))
    }
}
