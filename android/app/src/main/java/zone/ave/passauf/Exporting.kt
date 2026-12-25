package zone.ave.passauf

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.time.LocalDate
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Writing a read out to a file the user picks.
 *
 * Deliberately a save rather than a share. Handing this to a share sheet frames it as
 * something to send somewhere, which is the opposite of what it is: the contents of a
 * passport belong on the holder's own disk, if anywhere. A save also asks for nothing —
 * no storage permission, no directory handed over — because the system returns a single
 * URI for the one file the user named, and it is gone again afterwards.
 *
 * That is also why it is not ACTION_OPEN_DOCUMENT_TREE. A tree grants write access to
 * an entire directory for as long as the app cares to keep it.
 */
/** Something the user has asked to save, waiting for them to name the file. */
sealed interface PendingExport {
    /** Some of [files] are [pictures], which are saved as PNG too. */
    data class Everything(
        val name: String,
        val files: List<HeldFile>,
        val pictures: List<HeldFile>,
    ) : PendingExport
    data class Log(val name: String, val text: String) : PendingExport
    /** Named when it is saved; see [Exporting.singleFileName]. */
    data class One(val file: HeldFile) : PendingExport
    /** A picture as a PNG, for one in a format that hardly anything opens. */
    data class AsPng(val picture: HeldFile) : PendingExport
}

object Exporting {

    /** Write a pending export into the file the user named. Throws if it could not. */
    fun write(context: Context, target: Uri, export: PendingExport) {
        when (export) {
            is PendingExport.Everything -> zipInto(context, target, export.files, export.pictures)
            is PendingExport.Log -> textInto(context, target, export.text)
            is PendingExport.One -> fileInto(context, target, export.file)
            is PendingExport.AsPng -> pngInto(context, target, export.picture)
        }
    }

    private fun open(context: Context, target: Uri): OutputStream =
        context.contentResolver.openOutputStream(target)
            ?: throw IOException("That file could not be opened for writing.")

    /**
     * Whether a picture is also offered as a PNG by itself: anything but the two formats
     * that everything opens. Mostly JPEG 2000, and WSQ for fingerprints.
     */
    fun offersPng(picture: HeldFile): Boolean =
        picture.extension.lowercase() !in setOf("jpeg", "jpg", "png")

    /**
     * The pictures to add to a zip as PNG, by the name each gets there. All of them, also
     * those that would open as they are, so that a folder of them is all of one kind.
     */
    internal fun pngsFor(files: List<HeldFile>, pictures: List<HeldFile>): Map<String, HeldFile> {
        val taken = files.map { it.name }.toSet()
        return pictures.associateBy { "${it.nameWithoutExtension}.png" } - taken
    }

    /** Converted only now, so that no second copy of a picture waits in memory. */
    private fun pngInto(context: Context, target: Uri, picture: HeldFile) {
        val bitmap = PassaufNative.decodePicture(picture)
            ?: throw IOException("The picture could not be converted.")
        open(context, target).use { sink ->
            if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, sink)) {
                throw IOException("The picture could not be converted.")
            }
        }
    }

    /**
     * What a read is saved as.
     *
     * The marker in the middle is doing real work. The zip holds a face, a name, a date
     * of birth and a document number, which together are the key to the chip it came
     * off; a filename is the last thing anyone reads before attaching something to a
     * message.
     *
     * Only the first four characters of the document number, and only so two exports can
     * be told apart and matched to their document. A filename shows up in the file
     * manager, in whatever syncs the folder, and in any screenshot of a listing. The
     * whole number is inside the zip, where it is already among worse.
     */
    fun exportName(documentNumber: String?, today: LocalDate): String =
        "passauf-export-${numberPrefix(documentNumber)}$today-NEVER-SHARE.zip"

    /**
     * What one file out of a read is saved as.
     *
     * The same scheme as [exportName]. The file in memory is named after the whole document
     * number, because that is how the library names its dumps, and offering that name
     * would put the number in Downloads in full and without the marker.
     *
     * What comes after the number there says which file this is (`EF_DG2-pic1.jpeg`),
     * and is kept. Anything without that shape is called by its extension alone.
     */
    fun singleFileName(name: String, documentNumber: String?, today: LocalDate): String {
        val described = name.indexOf("EF_").takeIf { it >= 0 }?.let { name.substring(it) }
        val stem = described?.substringBeforeLast('.') ?: "file"
        val extension = name.substringAfterLast('.', "").filter { it.isLetterOrDigit() || it == '_' }
        val suffix = if (extension.isEmpty()) "" else ".$extension"
        return "passauf-${numberPrefix(documentNumber)}$today-$stem-NEVER-SHARE$suffix"
    }

    /** What [picture] is saved as once it is a PNG. */
    fun pngName(picture: HeldFile, documentNumber: String?, today: LocalDate): String =
        singleFileName("${picture.nameWithoutExtension}.png", documentNumber, today)

    /** The first four characters of the number and a dash, or nothing. */
    private fun numberPrefix(documentNumber: String?): String {
        val cleaned = documentNumber
            ?.filter { it.isLetterOrDigit() }
            ?.take(4)
            ?.uppercase()
            ?.takeIf { it.isNotEmpty() }
        return if (cleaned != null) "$cleaned-" else ""
    }

    /** What a log is saved as. Same reasoning, and a log can hold more than the files do. */
    fun logName(today: LocalDate): String = "passauf-log-$today-NEVER-SHARE.txt"

    /**
     * Stream a read's files into the URI the user named, as a zip.
     *
     * Streamed rather than assembled first: a read with images in it runs to megabytes,
     * and there is no reason for a second copy of a passport to exist in memory while
     * this happens.
     *
     * A picture that cannot be decoded only goes in as it is. The app says so where it
     * would have shown it.
     */
    private fun zipInto(
        context: Context,
        target: Uri,
        files: List<HeldFile>,
        pictures: List<HeldFile>,
    ) {
        open(context, target).use { sink ->
            ZipOutputStream(sink.buffered()).use { zip ->
                for (file in files) {
                    zip.putNextEntry(ZipEntry(file.name))
                    zip.write(file.data)
                    zip.closeEntry()
                }
                for ((name, picture) in pngsFor(files, pictures)) {
                    val bitmap = PassaufNative.decodePicture(picture) ?: continue
                    zip.putNextEntry(ZipEntry(name))
                    if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, zip)) {
                        throw IOException("A picture could not be converted.")
                    }
                    zip.closeEntry()
                }
            }
        }
    }

    /**
     * Unpack a zip this app wrote earlier, into memory.
     *
     * Entry names are reduced to bare filenames, which is what they are saved as again. A
     * zip is an untrusted archive even when this app wrote the last one.
     *
     * Nothing is interpreted here. What the files amount to is the library's question,
     * and it answers it by parsing them rather than by being told.
     */
    fun importFrom(context: Context, source: Uri): List<HeldFile> {
        return context.contentResolver.openInputStream(source)?.use { unpack(it) }
            ?: emptyList()
    }

    /**
     * The part of [importFrom] that does not need Android.
     *
     * Limited in how much it will take, since a zip can hold far more than its own size.
     * A document has under thirty files, and its chip holds well under a megabyte in
     * nearly every case, so no real read comes near either limit.
     */
    internal fun unpack(
        stream: InputStream,
        maxEntries: Int = 256,
        maxBytes: Long = 32L * 1024 * 1024,
    ): List<HeldFile> {
        val unpacked = mutableListOf<HeldFile>()
        var entries = 0
        var total = 0L
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)

        ZipInputStream(stream.buffered()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                entries += 1
                if (entries > maxEntries) {
                    throw IOException("That file holds too many files to be a saved read.")
                }
                val name = File(entry.name).name
                if (entry.isDirectory || name.isEmpty()) {
                    continue
                }
                val contents = ByteArrayOutputStream()
                while (true) {
                    val read = zip.read(buffer)
                    if (read < 0) {
                        break
                    }
                    // Counted as it unpacks: the sizes an archive states about itself
                    // are only claims.
                    total += read
                    if (total > maxBytes) {
                        throw IOException("That file is too large to be a saved read.")
                    }
                    contents.write(buffer, 0, read)
                }
                unpacked.add(HeldFile(name, contents.toByteArray()))
            }
        }

        return unpacked
    }

    /** Write text out to the URI the user named. */
    fun textInto(context: Context, target: Uri, text: String) {
        open(context, target).use { sink ->
            sink.write(text.toByteArray())
        }
    }

    /** Copy one file out to the URI the user named. */
    fun fileInto(context: Context, target: Uri, file: HeldFile) {
        open(context, target).use { sink ->
            sink.write(file.data)
        }
    }
}
