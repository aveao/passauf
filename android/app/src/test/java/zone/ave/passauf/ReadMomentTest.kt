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

    @Test
    fun a_saved_read_is_not() {
        assertEquals(ReadMoment.Quiet, readMoment(ReadState.Reading("opening", "")))
        assertEquals(ReadMoment.Quiet, readMoment(finished(ok = true, imported = true)))
        assertEquals(ReadMoment.Quiet, readMoment(finished(ok = false, imported = true)))
    }
}
