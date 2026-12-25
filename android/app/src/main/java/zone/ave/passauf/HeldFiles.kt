package zone.ave.passauf

/**
 * One of a document's files, or a picture out of one, in memory.
 *
 * Not a data class: two of these are the same only if they are the same object, so that
 * looking one up does not compare a whole picture.
 */
class HeldFile(val name: String, val data: ByteArray) {
    val extension: String get() = name.substringAfterLast('.', "")
    val nameWithoutExtension: String get() = name.substringBeforeLast('.')
}

/**
 * The files of one read.
 *
 * They hold the holder's name, date of birth and face, so they are never written to the
 * phone's storage unless the user saves them. They last as long as the result on screen.
 */
class HeldFiles(val all: List<HeldFile> = emptyList()) {
    private val byName = all.associateBy { it.name }

    /** The files a report calls by these names, in that order. */
    fun named(names: List<String>): List<HeldFile> = names.mapNotNull(byName::get)
}

/** What a read came to: what is in the document, and its files. */
class DocumentRead(val report: DocumentReport, val files: HeldFiles = HeldFiles())
