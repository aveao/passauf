package zone.ave.passauf

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.IOException
import java.util.zip.ZipInputStream

/** A file the user picked, held in memory. */
class PickedFile(val name: String, val bytes: ByteArray)

/**
 * What to run Terminal Authentication with, as far as it has been picked.
 *
 * Only ever in memory: one of these is a private key, so none of it is written down
 * anywhere, and closing the app forgets it.
 */
class TerminalFiles(
    val certificates: List<PickedFile> = emptyList(),
    val key: PickedFile? = null,
    /** What the library made of them, once there are both certificates and a key. */
    val check: TerminalCheck? = null,
) {
    val isEmpty: Boolean
        get() = certificates.isEmpty() && key == null

    /** All of it the way the library takes it, or null while something is missing. */
    fun toOptions(): TerminalOptions? =
        if (certificates.isEmpty() || key == null) {
            null
        } else {
            TerminalOptions(certificates.map { it.bytes.toHexString() }, key.bytes.toHexString())
        }

    /** The same, but only if the library can use it. */
    fun forReading(): TerminalOptions? = if (holder == null) null else toOptions()

    /** The name in the terminal's own certificate, if these can be used. */
    val holder: String?
        get() = check?.takeIf { it.problem == null }
            ?.certificates?.find { it.role == TerminalCheck.TERMINAL }?.holder

    /**
     * These and the certificates out of [found], with the key that fits them.
     *
     * A zip can hold keys for several terminals, so each is tried until one works. The key
     * there was before gets its turn after those.
     */
    fun withAll(
        found: List<PickedFile>,
        kinds: List<TerminalFileKind>,
        check: (TerminalOptions) -> TerminalCheck,
    ): TerminalFiles {
        fun all(kind: TerminalFileKind) = found.zip(kinds).filter { it.second == kind }.map { it.first }
        val certificates = certificates + all(TerminalFileKind.Certificates)
        val candidates = (all(TerminalFileKind.PrivateKey) + listOfNotNull(key))
            .map { TerminalFiles(certificates, it) }
            .map { files -> TerminalFiles(certificates, files.key, files.toOptions()?.let(check)) }
        return candidates.firstOrNull { it.check != null && it.check.problem == null }
            ?: candidates.firstOrNull()
            ?: TerminalFiles(certificates)
    }

    companion object {
        /** Far more than any certificate or key takes. */
        private const val MAX_SIZE = 64 * 1024

        /** Every file in a zip that is small enough to be a certificate or a key. */
        fun openZip(context: Context, source: Uri): List<PickedFile> =
            context.contentResolver.openInputStream(source)?.use { unzip(it) }
                ?: throw IOException("it could not be opened")

        /**
         * The part of [openZip] that does not need Android.
         *
         * Whatever else is in there is passed over, but only up to a point: a zip can hold
         * far more than its own size.
         */
        internal fun unzip(
            stream: java.io.InputStream,
            maxFiles: Int = 2_000,
            maxKept: Int = 8 * 1024 * 1024,
            maxBytes: Long = 256L * 1024 * 1024,
        ): List<PickedFile> {
            val files = mutableListOf<PickedFile>()
            val buffer = ByteArray(MAX_SIZE + 1)
            var entries = 0
            var kept = 0
            var total = 0L
            ZipInputStream(stream.buffered()).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    entries += 1
                    var length = 0
                    while (true) {
                        // Past the end of the buffer it is only counted.
                        val offset = if (length < buffer.size) length else 0
                        val read = zip.read(buffer, offset, buffer.size - offset)
                        if (read < 0) {
                            break
                        }
                        length = minOf(length + read, buffer.size)
                        total += read
                        if (total > maxBytes) {
                            throw IOException("there is too much in it")
                        }
                    }
                    if (length in 1..MAX_SIZE) {
                        kept += length
                        files.add(PickedFile(File(entry.name).name, buffer.copyOf(length)))
                    }
                    if (entries > maxFiles || kept > maxKept) {
                        throw IOException("there is too much in it")
                    }
                }
            }
            if (entries == 0) {
                throw IOException("it is not a zip file, or there is nothing in it")
            }
            return files
        }

        /** @throws IOException when it cannot be read, or is too large to be one of these. */
        fun pick(context: Context, source: Uri): PickedFile {
            val name = context.contentResolver
                .query(source, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null }
            val bytes = context.contentResolver.openInputStream(source)
                ?.use { readAtMost(it, MAX_SIZE) }
                ?: throw IOException("it could not be opened")
            return PickedFile(name ?: "Unnamed file", bytes)
        }

        internal fun readAtMost(input: java.io.InputStream, limit: Int): ByteArray {
            val buffer = ByteArray(limit + 1)
            var length = 0
            while (length < buffer.size) {
                val read = input.read(buffer, length, buffer.size - length)
                if (read < 0) {
                    return buffer.copyOf(length)
                }
                length += read
            }
            throw IOException("it is too large")
        }
    }
}
