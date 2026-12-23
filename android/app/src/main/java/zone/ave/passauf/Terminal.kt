package zone.ave.passauf

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.IOException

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

    companion object {
        /** Far more than any certificate or key takes. */
        private const val MAX_SIZE = 64 * 1024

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
