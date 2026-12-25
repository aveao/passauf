package zone.ave.passauf

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Log
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * How both sides of the JNI boundary agree to spell things.
 *
 * Top level rather than inside [PassaufNative] so a test can use it without
 * loading the native library.
 */
internal val passaufJson = Json {
    ignoreUnknownKeys = true
    // A null is this side saying "you decide", and the Rust side reads an
    // absent field as its own default. Sending the null would say something
    // else.
    explicitNulls = false
    // Without this, kotlinx leaves out any property still equal to its declared
    // default, and Rust reads that absence as *its* default. That silently
    // turned readBinaryFiles = true into false, so the image data groups were
    // never read at all.
    encodeDefaults = true
}

/**
 * The passauf Rust library.
 *
 * There is one call: hand it what unlocks the document and something to talk to
 * the chip through, get back everything it read. The transport stays on this
 * side, because Android owns the NFC connection.
 */
object PassaufNative {

    private const val TAG = "passauf"

    init {
        System.loadLibrary("passauf")
    }

    /** Sends one command APDU to the chip and returns its response. */
    fun interface Transceiver {
        /**
         * @return the response APDU with its two status bytes, or null if the
         *   exchange failed. Returning null rather than throwing keeps the read
         *   from unwinding through the native frames.
         */
        fun transceive(apdu: ByteArray): ByteArray?
    }

    /** Called as the read moves along, from the thread doing the reading. */
    fun interface ProgressListener {
        /**
         * @param stage one of readingCardAccess, authenticating, authenticated,
         *   readingFile, checkingChip, checking, done.
         * @param message the same thing in words, ready to show.
         * @param file which of the document's data groups is being read, from one, or
         *   zero when the read is not on one of them. While checkingChip, the last one
         *   that was read if there are more to come, or zero.
         * @param files how many there are to read, or zero likewise.
         * @param bytesRead how much of that data group has arrived. Called again for the
         *   same one each time more of it does.
         * @param fileLength how much there is of it, or zero while that is not known.
         */
        fun onProgress(
            stage: String,
            message: String,
            file: Int,
            files: Int,
            bytesRead: Int,
            fileLength: Int,
        )
    }

    /**
     * What to put in logcat about JSON that would not decode.
     *
     * Not the JSON, and not the exception either: kotlinx.serialization quotes the
     * input it stopped at in its message, and that input is a document's contents or
     * a machine readable zone. Logcat is the system's log, read by adb and by bug
     * reports, and nothing the app does takes a line back out of it. The kind of
     * failure is as much as belongs there.
     */
    private fun withoutInput(error: Exception): String =
        error.javaClass.simpleName ?: "an exception"

    /** Takes a document's files, once a read is through and before it returns. */
    fun interface FileReceiver {
        fun onFile(name: String, data: ByteArray)
    }

    private external fun nativeReadDocument(
        optionsJson: String,
        transceiver: Transceiver,
        progress: ProgressListener?,
        receiver: FileReceiver,
    ): String?

    private external fun nativeDecodeImage(data: ByteArray): IntArray?

    private external fun nativeParseMrz(text: String): String?

    private external fun nativeCheckTerminal(terminalJson: String): String?

    /** Whether these can be used for Terminal Authentication, and what they say. */
    fun checkTerminal(terminal: TerminalOptions): TerminalCheck {
        val json = nativeCheckTerminal(passaufJson.encodeToString(terminal))
        return try {
            passaufJson.decodeFromString<TerminalCheck>(json.orEmpty())
        } catch (error: Exception) {
            Log.e(TAG, "Could not read the terminal's check: ${withoutInput(error)}")
            TerminalCheck(problem = "passauf could not make sense of them")
        }
    }

    private external fun nativeTerminalFileKinds(filesJson: String): String?

    /** What each of these files is to Terminal Authentication, in the same order. */
    fun terminalFileKinds(files: List<ByteArray>): List<TerminalFileKind> {
        val json = nativeTerminalFileKinds(
            passaufJson.encodeToString(files.map { it.toHexString() }),
        )
        return try {
            passaufJson.decodeFromString<List<TerminalFileKind>>(json.orEmpty())
        } catch (error: Exception) {
            Log.e(TAG, "Could not read what the files are: ${withoutInput(error)}")
            emptyList()
        }
    }

    private external fun nativeReadFiles(
        names: Array<String>,
        contents: Array<ByteArray>,
        receiver: FileReceiver,
    ): String?

    /**
     * Work out what a set of data groups amounts to.
     *
     * For opening a read that was saved earlier. Files are matched to data groups by
     * name, and what comes back has no session in it, because there was none: how a chip
     * was authenticated when these were written says nothing about the files now.
     *
     * The hash check still runs and still means what it always did — the data groups
     * held against the EF.SOD beside them — because that is a property of the files
     * themselves.
     */
    fun readFiles(files: List<HeldFile>): DocumentRead {
        val received = mutableListOf<HeldFile>()
        val json = nativeReadFiles(
            files.map { it.name }.toTypedArray(),
            files.map { it.data }.toTypedArray(),
        ) { name, data -> received.add(HeldFile(name, data)) }
            ?: return DocumentRead(
                DocumentReport(ok = false, error = "The passauf library returned nothing."),
            )
        return try {
            DocumentRead(passaufJson.decodeFromString<DocumentReport>(json), HeldFiles(received))
        } catch (error: Exception) {
            Log.e(TAG, "Could not read what passauf made of those files: ${withoutInput(error)}")
            DocumentRead(
                DocumentReport(ok = false, error = "Could not read what passauf returned."),
            )
        }
    }

    /**
     * What a machine readable zone says, once one has been found.
     *
     * [documentCode] and [issuingState] name the document itself, which is how a
     * scan can tell what is about to be read before its chip has been touched. The
     * other three are what unlock it.
     */
    @Serializable
    data class ScannedMrz(
        val documentCode: String,
        val issuingState: String,
        val documentNumber: String,
        val dateOfBirth: String,
        val dateOfExpiry: String,
    )

    /**
     * A frame's worth of recognised text, and what became of it.
     *
     * Exactly one of these is set. [problem] says how far the lines got before
     * something refused them, which is the difference between a camera that cannot
     * resolve the print and one that is a single character away.
     */
    @Serializable
    data class MrzScanResult(
        val mrz: ScannedMrz? = null,
        val problem: String? = null,
    )

    /**
     * Find a machine readable zone in text recognised from an image.
     *
     * Hand over every line the recogniser produced, in reading order, and the
     * library sorts out which of them are the MRZ: lines are normalised, kept only
     * if they hold MRZ characters and are as long as some layout expects, and then
     * parsed and checked. Fields come back only once every check digit passes, so
     * what is returned can be trusted.
     *
     * Cheap enough to call per frame, and touches no card.
     */
    fun parseMrz(lines: List<String>): MrzScanResult {
        val json = nativeParseMrz(lines.joinToString("\n"))
            ?: return MrzScanResult(problem = "The passauf library returned nothing at all.")
        return try {
            passaufJson.decodeFromString<MrzScanResult>(json)
        } catch (error: Exception) {
            Log.e(TAG, "Could not read the parsed MRZ: ${withoutInput(error)}")
            MrzScanResult(problem = "Could not read what passauf returned.")
        }
    }

    /**
     * Decode an image a document carried, whatever it was encoded as.
     *
     * BitmapFactory first, since it handles JPEG and is hardware-accelerated;
     * passauf's decoders second, for what Android has no support for: the JPEG 2000 that a
     * great many issuers use for DG2, and the WSQ that fingerprints usually are.
     */
    fun decodePicture(picture: HeldFile): Bitmap? =
        BitmapFactory.decodeByteArray(picture.data, 0, picture.data.size)
            ?: decodeImage(picture.data)

    /**
     * Decode a JPEG 2000 or WSQ image, which Android cannot do on its own.
     *
     * A good many issuers encode the face in DG2 as JPEG 2000, and fingerprints are
     * usually WSQ. BitmapFactory has no decoder for either, so this borrows the ones
     * in the passauf library. Try BitmapFactory first: it is hardware-accelerated and
     * handles the JPEG case, which is the other half of the documents.
     *
     * @return the image, or null if it is neither or will not decode.
     */
    fun decodeImage(data: ByteArray): Bitmap? {
        // [width, height, then one packed ARGB_8888 pixel each].
        val decoded = nativeDecodeImage(data) ?: return null
        if (decoded.size < 2) {
            return null
        }
        val width = decoded[0]
        val height = decoded[1]
        if (width <= 0 || height <= 0 || decoded.size - 2 != width * height) {
            Log.e(TAG, "The decoded image does not describe $width x $height pixels.")
            return null
        }

        return Bitmap.createBitmap(
            decoded.copyOfRange(2, decoded.size),
            width,
            height,
            Bitmap.Config.ARGB_8888,
        )
    }

    /**
     * Read a document. Blocking, and long enough (seconds) that it must not run
     * on the main thread.
     */
    fun readDocument(
        options: ReadOptions,
        transceiver: Transceiver,
        progress: ProgressListener? = null,
    ): DocumentRead {
        val received = mutableListOf<HeldFile>()
        val reportJson = nativeReadDocument(
            passaufJson.encodeToString(options),
            transceiver,
            progress,
        ) { name, data -> received.add(HeldFile(name, data)) }
            ?: return DocumentRead(
                DocumentReport(
                    ok = false,
                    error = "The passauf library returned nothing at all.",
                ),
            )

        return try {
            DocumentRead(
                passaufJson.decodeFromString<DocumentReport>(reportJson),
                HeldFiles(received),
            )
        } catch (error: Exception) {
            // A report we cannot read is still worth surfacing, since the raw
            // JSON usually says what went wrong.
            DocumentRead(
                DocumentReport(
                    ok = false,
                    error = "Could not read the report passauf returned: ${error.message}",
                    log = listOf(reportJson),
                ),
            )
        }
    }
}

@Serializable
data class ReadOptions(
    val accessKey: AccessKey,
    /** Read DG2 and friends too. They hold the images, and are much larger. */
    val readBinaryFiles: Boolean = true,
    val filePrefix: String? = null,
    /**
     * One of info, debug, warn, error, off.
     *
     * `trace` is not on that list and asking for it yields info: that level prints
     * session keys, the MRZ-derived seed and the decrypted contents of every file, and
     * a log this app holds can be handed to a share sheet. The Rust side refuses it
     * rather than trusting this side to not ask.
     */
    val logLevel: String = "info",
    /** What to run Terminal Authentication with, if anything. */
    val terminal: TerminalOptions? = null,
)

/**
 * The contents of certificate files and of a private key's, in hex.
 *
 * Not a data class, so that printing one cannot show the key.
 */
@Serializable
class TerminalOptions(val certificates: List<String>, val key: String)

@Serializable
enum class TerminalFileKind {
    @SerialName("certificates") Certificates,
    @SerialName("privateKey") PrivateKey,
    @SerialName("other") Other,
}

@Serializable
data class TerminalCheck(
    /** Finishes the sentence "These cannot be used, because ...". */
    val problem: String? = null,
    val certificates: List<TerminalCertificate> = emptyList(),
) {
    companion object {
        /** The [TerminalCertificate.role] of the reader's own certificate. */
        const val TERMINAL = "terminal"
    }
}

@Serializable
data class TerminalCertificate(
    val holder: String,
    /** CVCA, Document Verifier or terminal. */
    val role: String,
    val authority: String,
    /** YYYY-MM-DD */
    val validFrom: String? = null,
    /** YYYY-MM-DD */
    val validUntil: String? = null,
)

@Serializable
sealed interface AccessKey {
    /** The three fields from the machine readable zone. Works with BAC and PACE. */
    @Serializable
    @SerialName("mrz")
    data class Mrz(
        val documentNumber: String,
        /** YYMMDD */
        val dateOfBirth: String,
        /** YYMMDD */
        val dateOfExpiry: String,
    ) : AccessKey

    /** The Card Access Number printed on the document. PACE only. */
    @Serializable
    @SerialName("can")
    data class Can(val value: String) : AccessKey
}

@Serializable
data class DocumentReport(
    val ok: Boolean = false,
    val error: String? = null,
    /**
     * A short, stable name for why a read failed: authentication, canNeedsPace,
     * paceUnavailable, invalidCan, noFileList, cardLost, unexpectedStatus, paceFailed,
     * bacFailed, secureMessaging. Absent when it failed some other way.
     *
     * The sentence in [error] is for reading. This is for deciding what to offer, and
     * the two answers differ: wrong details and a document that slipped both read as
     * "could not read it", but only one of them is worth trying again unchanged.
     */
    val errorKind: String? = null,
    val authentication: AuthenticationReport? = null,
    val chipAuthentication: ChipAuthenticationReport? = null,
    val activeAuthentication: ActiveAuthenticationReport? = null,
    /** Absent unless there were certificates to run it with. */
    val terminalAuthentication: TerminalAuthenticationReport? = null,
    val integrity: IntegrityReport? = null,
    /**
     * The cryptography the document uses, with algorithm and key size, gathered
     * from across its files. As the document describes itself; nothing is verified.
     */
    val cryptography: List<CryptographyEntry> = emptyList(),
    /** Absent when the document had no EF.CardAccess. */
    val cardAccessCheck: CardAccessCheckReport? = null,
    val document: DocumentDetails? = null,
    val files: List<FileReport> = emptyList(),
    /** Names of the portraits that were extracted, best first; see [HeldFiles]. */
    val portraits: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val log: List<String> = emptyList(),
)

@Serializable
data class AuthenticationReport(
    /** "PACE" or "BAC". */
    val method: String,
    /** Whether the document offers PACE, whichever of the two was used in the end. */
    val paceOffered: Boolean = false,
    val algorithm: String? = null,
)

@Serializable
data class TerminalAuthenticationReport(
    /** passed or incomplete. */
    val status: String,
    /** For a pass: the name in the certificate the chip accepted. */
    val terminal: String? = null,
)

@Serializable
data class ActiveAuthenticationReport(
    /** notAttempted, passed, failed or incomplete. */
    val status: String,
    /** For a pass: the DG15 key, as in "RSA, 1024-bit". */
    val key: String? = null,
    val hash: String? = null,
)

@Serializable
data class ChipAuthenticationReport(
    /** notAttempted, passed, failed, noKeyAvailable or incomplete. */
    val status: String,
    /**
     * mapping when it was part of PACE, standalone when it ran on its own. Absent only
     * for notAttempted.
     */
    val method: String? = null,
    /** Whether the document offers PACE with Chip Authentication Mapping. */
    val offered: Boolean = false,
    val source: String? = null,
    /** The curve the key is on, or for DH the size of its group. */
    val curve: String? = null,
)

@Serializable
data class IntegrityReport(
    val securityObjectRead: Boolean = false,
    val hashAlgorithm: String? = null,
    /**
     * Every data group read matched EF.SOD. Internal consistency only: EF.SOD's
     * own signature is not checked, so this does not say the document is
     * genuine. See the note in the app's validation card.
     */
    val consistent: Boolean = false,
    val checked: List<Long> = emptyList(),
    val mismatched: List<Long> = emptyList(),
    val unchecked: List<Long> = emptyList(),
    /**
     * Read, but EF.SOD has no hash for them. EF.SOD is meant to cover every data group,
     * so nothing vouches for these.
     */
    val uncovered: List<Long> = emptyList(),
    val missingFromEfCom: List<Long> = emptyList(),
)

@Serializable
data class CryptographyEntry(
    /** E.g. "PACE", "Chip Authentication key", "Country Signing CA key". */
    val mechanism: String,
    /** Algorithm and size. */
    val description: String,
    /** The file it was read from. */
    val source: String,
)

/**
 * Whether EF.CardAccess, which nothing signs, agrees with the signed files that
 * repeat it (DG14 and EF.CardSecurity). PACE is chosen from EF.CardAccess, so an
 * option removed from it is one the reader is never offered.
 */
@Serializable
data class CardAccessCheckReport(
    /** noSignedCopy, matches or differs. */
    val status: String,
    val sources: List<String> = emptyList(),
    /**
     * Entries left out of the check because the standard keeps their signed copy
     * where only privileged terminals can read it (PrivilegedTerminalInfo).
     */
    val exempt: List<String> = emptyList(),
    /** Entries EF.CardAccess has that no signed file repeats. */
    val unconfirmed: List<String> = emptyList(),
    /** PACE entries a signed file has that EF.CardAccess leaves out. */
    val missingFromCardAccess: List<String> = emptyList(),
)

@Serializable
data class DocumentDetails(
    val mrzFormat: String? = null,
    val mrzRaw: String? = null,
    val mrzChecksumsValid: Boolean? = null,
    val documentCode: String? = null,
    val documentType: String? = null,
    val documentNumber: String? = null,
    val issuingState: String? = null,
    val nationality: String? = null,
    val surname: String? = null,
    val givenNames: String? = null,
    /**
     * The holder's name as EF.DG11 spells it out, when the document carries one,
     * with anything in its other-names group in brackets after it.
     *
     * The brackets are not decoration: some issuers file the family name in that
     * group rather than in the name field, and nothing in the document says which
     * of the two they meant, so neither part is labelled and neither is left out.
     */
    val fullName: String? = null,
    val sex: String? = null,
    /** YYYY-MM-DD */
    val dateOfBirth: String? = null,
    /** YYYY-MM-DD */
    val dateOfExpiry: String? = null,
    val optionalData: String? = null,
    val personalDetails: List<Detail> = emptyList(),
    val documentDetails: List<Detail> = emptyList(),
) {
    /**
     * The name to put in front of someone, DG11's where the document has one.
     *
     * The MRZ is the abbreviated copy: it truncates a name that will not fit its rows
     * and cannot write anything outside its own character set, so a holder whose name
     * is long or is not spelled in A-Z reads wrong there. DG11 is where the issuer put
     * the name in full. Most documents have no DG11 at all, hence the fallback.
     */
    val displayName: String?
        get() = fullName?.ifBlank { null } ?: mrzName

    /**
     * What to head the result with, name or not.
     *
     * A zone that parsed and holds no name is a card that does not carry one, such as
     * Germany's eID card for EU citizens. Anything else is a name passauf did not get.
     */
    val heading: String
        get() = displayName
            ?: if (mrzFormat != null) "No holder name on chip" else "Unknown holder"

    /** The holder's name as the machine readable zone spells it, given names first. */
    val mrzName: String?
        get() = listOfNotNull(givenNames, surname)
            .filter { it.isNotBlank() }
            .joinToString(" ")
            .ifBlank { null }
}

@Serializable
data class FileReport(
    val name: String,
    val description: String,
    val fileId: String,
    val present: Boolean,
    val size: Int,
    /**
     * notApplicable, noSecurityObject, notCovered, matches or mismatch.
     *
     * notApplicable is a file EF.SOD could never cover — it hashes the LDS1 data
     * groups and nothing else — as opposed to notCovered, which is a data group it
     * could have recorded a hash for and did not.
     */
    val hashStatus: String,
    val expectedHash: String? = null,
    val actualHash: String? = null,
    /** Names of what there is to keep of this file; see [HeldFiles]. */
    val dumped: List<String> = emptyList(),
    /** Of [dumped], the ones that are pictures the library pulled out. */
    val images: List<String> = emptyList(),
    val details: List<Detail> = emptyList(),
)

@Serializable
data class Detail(
    val label: String,
    val value: String,
)
