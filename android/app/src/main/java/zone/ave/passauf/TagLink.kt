package zone.ave.passauf

import java.io.IOException

/**
 * The way to one document, which remembers why it stopped working.
 *
 * The library is only told that no answer came, which it takes for a document that is
 * gone. This side knows better.
 */
class TagLink(
    /** The longest command the phone can send, in bytes. */
    private val longest: Int,
    private val send: (ByteArray) -> ByteArray,
) {
    /** Whether the document stopped answering. */
    @Volatile
    var lost = false
        private set

    /** Whether a command was too long for the phone, which says nothing about the document. */
    @Volatile
    var commandTooLong = false
        private set

    /** The answer to a command, or null when there is none to be had. */
    fun exchange(command: ByteArray): ByteArray? {
        // Once it is gone it is gone. Trying the next exchange anyway just waits out
        // another timeout before failing the same way.
        if (lost) {
            return null
        }
        // Sending it would throw the same exception as a document that has moved.
        if (command.size > longest) {
            commandTooLong = true
            return null
        }
        return try {
            send(command)
        } catch (_: IOException) {
            lost = true
            null
        }
    }
}
