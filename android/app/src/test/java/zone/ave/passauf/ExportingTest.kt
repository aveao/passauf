package zone.ave.passauf

import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * What an exported read is called.
 *
 * Nothing here touches Android, which is the point of keeping the naming out of the
 * screen that uses it: a filename is the last thing anyone reads before attaching
 * something to a message, so it is worth being sure about.
 */
class ExportingTest {

    private val day = LocalDate.of(2026, 8, 5)

    @Test
    fun names_carry_the_date_and_the_warning() {
        val name = Exporting.exportName("L898902C", day)
        assertEquals("passauf-export-L898-2026-08-05-NEVER-SHARE.zip", name)
    }

    /**
     * Four characters is enough to tell two exports apart and to recognise which
     * document one came off. The rest of the number stays inside the file: a name shows
     * up in the file manager, in whatever syncs that folder, and in any screenshot of a
     * listing.
     */
    @Test
    fun only_the_first_four_characters_of_the_number_appear() {
        val name = Exporting.exportName("L898902C", day)
        assertContains(name, "L898")
        assertFalse(name.contains("902C"), "the whole document number is in the filename")
    }

    /** A read that never got as far as DG1 still has to be called something. */
    @Test
    fun a_missing_document_number_just_leaves_it_out() {
        assertEquals("passauf-export-2026-08-05-NEVER-SHARE.zip", Exporting.exportName(null, day))
        assertEquals("passauf-export-2026-08-05-NEVER-SHARE.zip", Exporting.exportName("", day))
    }

    /**
     * Document numbers are printed with filler and the odd separator, and none of that
     * belongs in a filename.
     */
    @Test
    fun punctuation_and_filler_are_dropped() {
        assertEquals("passauf-export-AB12-2026-08-05-NEVER-SHARE.zip",
            Exporting.exportName("AB<12<<<", day))
        assertEquals("passauf-export-2026-08-05-NEVER-SHARE.zip",
            Exporting.exportName("<<<<", day))
        assertEquals("passauf-export-L898-2026-08-05-NEVER-SHARE.zip",
            Exporting.exportName("l898902c", day))
    }

    @Test
    fun a_log_is_named_the_same_way() {
        val name = Exporting.logName(day)
        assertEquals("passauf-log-2026-08-05-NEVER-SHARE.txt", name)
        // No document number at all: a log can come from a read that failed before it
        // learned one, and it is not worth the special case.
        assertFalse(name.contains("export"))
    }

    /** ISO order, so a folder of these sorts into the order they were made. */
    @Test
    fun dates_sort() {
        val earlier = Exporting.exportName("AAAA", LocalDate.of(2026, 8, 5))
        val later = Exporting.exportName("AAAA", LocalDate.of(2026, 12, 1))
        assert(earlier < later)
    }

    /** A single file is named the same way, never after the whole document number. */
    @Test
    fun a_single_file_keeps_what_it_is_but_not_the_number() {
        val file = java.io.File("/cache/documents/1-L898902C3/L898902C3-EF_DG2-pic1.jpeg")
        val name = Exporting.singleFileName(file, "L898902C3", day)
        assertEquals("passauf-L898-2026-08-05-EF_DG2-pic1-NEVER-SHARE.jpeg", name)
        assertFalse(name.contains("902C"), "the whole document number is in the filename")
    }

    /** An archive with files left out must not be reported as saved. */
    @Test
    fun a_file_that_is_gone_fails_the_export() {
        val present = java.io.File.createTempFile("passauf", ".bin")
        try {
            Exporting.requireAllPresent(listOf(present))
            val error = assertFailsWith<java.io.IOException> {
                Exporting.requireAllPresent(listOf(present, java.io.File("/nowhere/EF_DG2.bin")))
            }
            assertEquals("1 of 2 files are no longer on this phone.", error.message)
        } finally {
            present.delete()
        }
    }

    private fun zipOf(vararg entries: Pair<String, ByteArray>): java.io.InputStream {
        val bytes = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(bytes).use { zip ->
            for ((name, content) in entries) {
                zip.putNextEntry(java.util.zip.ZipEntry(name))
                zip.write(content)
                zip.closeEntry()
            }
        }
        return bytes.toByteArray().inputStream()
    }

    private fun inScratchDirectory(block: (java.io.File) -> Unit) {
        val directory = kotlin.io.path.createTempDirectory("passauf").toFile()
        try {
            block(directory)
        } finally {
            directory.deleteRecursively()
        }
    }

    /** Entries land in the directory given, whatever path they claim. */
    @Test
    fun a_saved_read_unpacks_into_its_own_directory() = inScratchDirectory { directory ->
        val archive = zipOf("a-EF_DG1.bin" to byteArrayOf(1, 2), "../../b-EF_COM.bin" to byteArrayOf(3))
        val files = Exporting.unpack(archive, directory)
        assertEquals(listOf("a-EF_DG1.bin", "b-EF_COM.bin"), files.map { it.name })
        assertEquals(listOf(directory, directory), files.map { it.parentFile })
        assertEquals(listOf<Byte>(1, 2), files.first().readBytes().toList())
    }

    @Test
    fun an_archive_too_large_to_be_a_read_is_refused() = inScratchDirectory { directory ->
        // The limit is on everything together, not on each file.
        val entries = arrayOf("a" to ByteArray(600), "b" to ByteArray(600))
        assertEquals(2, Exporting.unpack(zipOf(*entries), directory, maxBytes = 1200).size)
        assertFailsWith<java.io.IOException> {
            Exporting.unpack(zipOf(*entries), directory, maxBytes = 1199)
        }
        assertFailsWith<java.io.IOException> {
            Exporting.unpack(zipOf(*entries), directory, maxEntries = 1)
        }
    }

    @Test
    fun a_file_without_a_data_group_name_is_called_by_its_extension() {
        val file = java.io.File("/cache/documents/1-x/L898902C3.bin")
        assertEquals(
            "passauf-L898-2026-08-05-file-NEVER-SHARE.bin",
            Exporting.singleFileName(file, "L898902C3", day),
        )
    }

    /** Nothing but the extension tells the two apart, and the number stays out of both. */
    @Test
    fun a_picture_few_apps_open_is_also_offered_as_a_png() {
        val print = java.io.File("/x/L898902C-EF_DG3-pic1.wsq")
        assertEquals(
            "passauf-L898-2026-08-05-EF_DG3-pic1-NEVER-SHARE.png",
            Exporting.pngName(print, "L898902C", day),
        )
        assertEquals(true, Exporting.offersPng(print))
        assertEquals(true, Exporting.offersPng(java.io.File("/x/L898902C-EF_DG2-pic1.jp2")))
        assertFalse(Exporting.offersPng(java.io.File("/x/L898902C-EF_DG2-pic1.jpeg")))
        assertFalse(Exporting.offersPng(java.io.File("/x/L898902C-EF_DG2-pic1.png")))
    }

    /** Every picture but one that is a PNG already, which would be in there twice. */
    @Test
    fun a_zip_has_every_picture_as_a_png() {
        val names = listOf(
            "A-EF_DG2.bin", "A-EF_DG2-pic1.jp2", "A-EF_DG3-pic1.wsq", "A-EF_DG3-pic2.wsq",
            "A-EF_DG4-pic1.png", "A-EF_DG7-pic1.jpeg",
        )
        val files = names.map { java.io.File("/x/$it") }
        val pngs = Exporting.pngsFor(files, files.drop(1))
        assertEquals(
            listOf(
                "A-EF_DG2-pic1.png", "A-EF_DG3-pic1.png", "A-EF_DG3-pic2.png",
                "A-EF_DG7-pic1.png",
            ),
            pngs.keys.toList(),
        )
        assertEquals("A-EF_DG3-pic2.wsq", pngs["A-EF_DG3-pic2.png"]?.name)
    }
}
