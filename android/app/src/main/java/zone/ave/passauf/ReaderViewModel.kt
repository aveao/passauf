package zone.ave.passauf

import android.app.Application
import android.net.Uri
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.provider.DocumentsContract
import android.widget.Toast
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.isActive
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

private const val TAG = "passauf"

/** Which of the two things printed on the document we are going to use. */
enum class KeyKind { MRZ, CAN }

/** The two kinds of document the app has a picture of. */
enum class DocumentKind {
    Passport,
    Card;

    companion object {
        /** From the code a machine readable zone starts with, which is P for a passport. */
        fun of(documentCode: String): DocumentKind =
            if (documentCode.startsWith("P")) Passport else Card
    }
}

/**
 * What the user typed in.
 *
 * Kept as text rather than dates because that is what the chip wants: the MRZ
 * fields are six characters, check digits and all, and reformatting them would
 * only invite mistakes.
 */
data class AccessForm(
    val kind: KeyKind = KeyKind.MRZ,
    val documentNumber: String = "",
    /** YYMMDD */
    val dateOfBirth: String = "",
    /** YYMMDD */
    val dateOfExpiry: String = "",
    val cardAccessNumber: String = "",
    val readImages: Boolean = true,
    /**
     * Records far more about the read: the messages exchanged with the chip, though not
     * the contents of the files.
     *
     * Deliberately not persisted anywhere: it lives in this form, so it is back off
     * again next time the app starts. Someone who turned it on to chase one problem
     * should not still be recording everything a month later.
     */
    val detailedLog: Boolean = false,
    /** What the camera saw, if the details came from there. */
    val scanned: DocumentKind? = null,
) {
    /**
     * Which picture to show while waiting for the document.
     *
     * Only sure of itself when [scanned] is set. Otherwise a guess: most documents with a
     * CAN on them are cards, and the details of an MRZ look the same on either.
     */
    val looksLike: DocumentKind
        get() = when (kind) {
            KeyKind.MRZ -> scanned ?: DocumentKind.Passport
            KeyKind.CAN -> DocumentKind.Card
        }

    /** Whether it is known to be a card, rather than only likely. */
    val isSurelyCard: Boolean
        get() = kind == KeyKind.MRZ && scanned == DocumentKind.Card

    val isComplete: Boolean
        get() = when (kind) {
            KeyKind.MRZ ->
                documentNumber.isNotBlank() &&
                    MrzDate.parse(dateOfBirth, isBirth = true) != null &&
                    MrzDate.parse(dateOfExpiry, isBirth = false) != null
            KeyKind.CAN -> cardAccessNumber.length >= 4
        }

    /** Whether there is anything of a document's in here to clear. */
    val hasDetails: Boolean
        get() = documentNumber.isNotEmpty() || dateOfBirth.isNotEmpty() ||
            dateOfExpiry.isNotEmpty() || cardAccessNumber.isNotEmpty()

    /** The same choices, with nothing left of the last document. */
    fun withoutDetails(): AccessForm =
        copy(
            documentNumber = "",
            dateOfBirth = "",
            dateOfExpiry = "",
            cardAccessNumber = "",
            scanned = null,
        )

    fun toAccessKey(): AccessKey = when (kind) {
        KeyKind.MRZ -> AccessKey.Mrz(
            documentNumber = documentNumber.trim().uppercase(),
            dateOfBirth = dateOfBirth,
            dateOfExpiry = dateOfExpiry,
        )
        KeyKind.CAN -> AccessKey.Can(cardAccessNumber.trim())
    }

    /** Something to name this document's dump directory after. */
    fun dumpName(): String = when (kind) {
        KeyKind.MRZ -> documentNumber.trim().uppercase().ifBlank { "document" }
        // A CAN is a shared secret rather than an identifier, so it does not go
        // anywhere near a filename.
        KeyKind.CAN -> "document"
    }.replace(Regex("[^A-Za-z0-9_-]"), "_")
}

/** What a read goes through, in order. */
enum class ReadStep { Connecting, SigningIn, ReadingFiles, Checking }

sealed interface ReadState {
    /** Waiting for the user to fill the form in. */
    data object Editing : ReadState

    /** Form is filled in, waiting for a document to come into range. */
    data object WaitingForTag : ReadState

    data class Reading(
        val stage: String,
        val message: String,
        /** Which data group this is, from one, or zero when it is not one. */
        val file: Int = 0,
        val files: Int = 0,
        val bytesRead: Int = 0,
        /** Zero while it is not known. */
        val fileLength: Int = 0,
        /** How the session was set up, PACE or BAC, or null until it has been. */
        val method: String? = null,
        /** The step the read had got to before this, which it does not go back from. */
        val reached: ReadStep = ReadStep.Connecting,
    ) : ReadState {
        val step: ReadStep
            get() = maxOf(
                reached,
                when (stage) {
                    "connecting" -> ReadStep.Connecting
                    // Some files are only handed over after a check of the chip.
                    "checkingChip" ->
                        if (files > 0) ReadStep.ReadingFiles else ReadStep.Checking
                    "checking", "done" -> ReadStep.Checking
                    // Some files are read before there is a session, to find out how to
                    // set one up.
                    else -> if (method == null) ReadStep.SigningIn else ReadStep.ReadingFiles
                },
            )

        /**
         * How far along the data groups are, from nothing to one.
         *
         * Every file gets the same share, whatever its size: how long one is only comes
         * out once it has been opened, so there is no total to measure against.
         */
        val fraction: Float
            get() {
                if (files == 0) {
                    return 0f
                }
                if (stage == "checkingChip") {
                    return file.toFloat() / files
                }
                val ofThisFile = if (fileLength == 0) 0f else bytesRead.toFloat() / fileLength
                return (file - 1 + ofThisFile) / files
            }
    }

    data class Finished(
        val report: DocumentReport,
        val directory: File?,
        /** What this read was unlocked with, so a failure can name the right fields. */
        val keyKind: KeyKind,
        /**
         * Whether the document stopped answering part way through.
         *
         * Known here rather than inferred from the report, because this is the side that
         * lost it: the tag threw, and nothing downstream can tell that apart from a
         * document that simply refused.
         */
        val tagLost: Boolean = false,
        /**
         * Whether it needed a command longer than this phone can send.
         *
         * The library reports that as a document that stopped answering, because an
         * answer is all it was denied.
         */
        val commandTooLong: Boolean = false,
        /** False once the read's files have been deleted, by us or by the user. */
        val filesOnDisk: Boolean = true,
        /** Whether this came out of a saved file rather than off a chip. */
        val imported: Boolean = false,
    ) : ReadState
}

/** What came out of a zip of certificates and keys. */
internal fun foundInZip(kinds: List<TerminalFileKind>): String {
    fun counted(kind: TerminalFileKind, one: String): String {
        val count = kinds.count { it == kind }
        return if (count == 1) "1 $one" else "${if (count == 0) "no" else count} ${one}s"
    }
    return "Found ${counted(TerminalFileKind.Certificates, "certificate file")} and " +
        "${counted(TerminalFileKind.PrivateKey, "private key")}."
}

/** Just the scheme from "Authenticated with PACE (ECDH …)", which is too long for a row. */
internal fun authenticationMethod(message: String): String =
    message.removePrefix("Authenticated with ").substringBefore(' ')

class ReaderViewModel(application: Application) : AndroidViewModel(application) {

    private val preferences = Preferences(application)

    private val _form = MutableStateFlow(AccessForm())
    val form: StateFlow<AccessForm> = _form.asStateFlow()

    private val _blockScreenshots = MutableStateFlow(preferences.blockScreenshots)
    val blockScreenshots: StateFlow<Boolean> = _blockScreenshots.asStateFlow()

    fun setBlockScreenshots(block: Boolean) {
        preferences.blockScreenshots = block
        _blockScreenshots.value = block
    }

    private val _allowSaving = MutableStateFlow(preferences.allowSaving)
    val allowSaving: StateFlow<Boolean> = _allowSaving.asStateFlow()

    fun setAllowSaving(allow: Boolean) {
        preferences.allowSaving = allow
        _allowSaving.value = allow
    }

    private val _terminal = MutableStateFlow(TerminalFiles())
    val terminal: StateFlow<TerminalFiles> = _terminal.asStateFlow()

    fun addTerminalCertificates(sources: List<Uri>) = pickForTerminal(sources) { files, picked ->
        TerminalFiles(files.certificates + picked, files.key)
    }

    fun setTerminalKey(source: Uri) = pickForTerminal(listOf(source)) { files, picked ->
        TerminalFiles(files.certificates, picked.single())
    }

    /** Take every certificate and the key out of a zip, whatever else is in it. */
    fun addTerminalZip(source: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val message = try {
                val found = TerminalFiles.openZip(getApplication(), source)
                val kinds = PassaufNative.terminalFileKinds(found.map { it.bytes })
                _terminal.update { it.withAll(found, kinds, PassaufNative::checkTerminal) }
                foundInZip(kinds)
            } catch (error: Exception) {
                Log.w(TAG, "Could not open a zip for the terminal.", error)
                "Could not open that file: ${error.message ?: "it could not be read"}"
            }
            withContext(Dispatchers.Main) { toast(message) }
        }
    }

    fun forgetTerminal() {
        _terminal.value = TerminalFiles()
    }

    private fun pickForTerminal(
        sources: List<Uri>,
        add: (TerminalFiles, List<PickedFile>) -> TerminalFiles,
    ) {
        if (sources.isEmpty()) {
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val picked = try {
                sources.map { TerminalFiles.pick(getApplication(), it) }
            } catch (error: Exception) {
                Log.w(TAG, "Could not open a file for the terminal.", error)
                withContext(Dispatchers.Main) {
                    toast("Could not open that file: ${error.message ?: "it could not be read"}")
                }
                return@launch
            }
            _terminal.update { files ->
                val all = add(files, picked)
                val check = all.toOptions()?.let(PassaufNative::checkTerminal)
                TerminalFiles(all.certificates, all.key, check)
            }
        }
    }

    private val _state = MutableStateFlow<ReadState>(ReadState.Editing)
    val state: StateFlow<ReadState> = _state.asStateFlow()

    /**
     * The read currently in flight, if there is one.
     *
     * Kept because a read cannot simply be forgotten about. It holds the tag connection
     * open, it is sitting inside a blocking native call, and when it eventually returns
     * it will write its result over whatever the user has moved on to. Without a handle
     * on it there is no way to say "stop", and a read that has hung takes the app with
     * it until the process is restarted.
     */
    private var readJob: Job? = null

    /**
     * What the user asked to save, while the system's file picker is open.
     *
     * Here rather than in the screen: the picker is another activity, and rotating the
     * phone or switching theme behind it recreates this one. Held by the screen, the
     * export was gone by the time the user named the file, which left an empty file
     * behind. In memory only; it is the contents of a passport.
     */
    private var pendingExport: PendingExport? = null

    /** A save being written, which the files it reads from must outlast. */
    private var exportJob: Job? = null

    /**
     * A discard still waiting to sweep. A read waits for it before taking its own
     * directory, or the late sweep would delete the new read's files mid-dump.
     */
    private var discardJob: Job? = null

    fun beginExport(export: PendingExport) {
        pendingExport = export
    }

    /**
     * Write what was asked for into the file the user named, or clear up if they did
     * not name one.
     *
     * The picker creates the file before it returns, so a save that cannot go ahead
     * deletes it again rather than leaving an empty one with a convincing name.
     */
    fun finishExport(target: Uri?) {
        val export = pendingExport
        pendingExport = null
        if (target == null) {
            return
        }
        val context = getApplication<Application>()
        if (export == null) {
            // The process was restarted while the picker was open, and the read with it.
            deleteQuietly(target)
            toast("Nothing was saved: the read was no longer open.")
            return
        }
        exportJob = viewModelScope.launch(Dispatchers.IO) {
            val message = try {
                Exporting.write(context, target, export)
                "Saved."
            } catch (error: Exception) {
                Log.e(TAG, "Could not write the export.", error)
                deleteQuietly(target)
                "Could not save it: ${error.message ?: error.javaClass.simpleName}"
            }
            withContext(Dispatchers.Main) { toast(message) }
        }
    }

    private fun deleteQuietly(target: Uri) {
        runCatching {
            DocumentsContract.deleteDocument(getApplication<Application>().contentResolver, target)
        }.onFailure { Log.w(TAG, "Could not delete the unwritten export.", it) }
    }

    private fun toast(message: String) {
        Toast.makeText(getApplication(), message, Toast.LENGTH_SHORT).show()
    }

    init {
        // Anything still here belongs to a previous run of the app, which by
        // now has either been exported or is not wanted. A crash mid-read is
        // the usual reason for finding something.
        sweepDocuments(keep = null)
    }

    fun updateForm(update: (AccessForm) -> AccessForm) {
        _form.update(update)
    }

    /** Move to the scanning screen, so a tap on the document starts a read. */
    fun armScanner() {
        if (_form.value.isComplete) {
            _state.value = ReadState.WaitingForTag
        }
    }

    /**
     * Take the fields off a scanned machine readable zone and go straight to the chip.
     *
     * No stop at the form on the way. The camera only reports a zone once every check
     * digit in it has passed, so there is nothing here for the user to check that has
     * not already been checked more thoroughly than they could; showing them the three
     * fields to confirm would be asking them to approve arithmetic.
     *
     * Filling the form and arming together rather than leaving the caller to do both:
     * the two have to happen in that order and with nothing in between, which is a rule
     * about this state machine and belongs next to it.
     */
    fun useScannedMrz(scanned: PassaufNative.ScannedMrz) {
        _form.update { form ->
            form.copy(
                kind = KeyKind.MRZ,
                documentNumber = scanned.documentNumber,
                dateOfBirth = scanned.dateOfBirth,
                dateOfExpiry = scanned.dateOfExpiry,
                scanned = DocumentKind.of(scanned.documentCode),
            )
        }
        armScanner()
    }

    fun backToForm() {
        abandonRead()
        _state.value = ReadState.Editing
    }

    /**
     * Open a read that was saved earlier.
     *
     * The archive holds the document's files and nothing else, so this parses them
     * again rather than replaying anything: what is shown is what those bytes say now.
     * Nothing about a session is reported, because a session is not a property of a
     * file — the chip that answered is long out of the picture.
     */
    fun openSavedRead(source: Uri) {
        val previous = abandonRead()
        _state.value = ReadState.Reading("opening", "Opening the saved read")

        readJob = viewModelScope.launch(Dispatchers.IO) {
            // See onTagDiscovered: the directory below sweeps the old one away.
            previous?.join()
            exportJob?.join()
            discardJob?.join()
            val directory = documentDirectory(name = "imported")
            val report = try {
                val files = Exporting.importFrom(getApplication(), source, directory)
                if (files.isEmpty()) {
                    DocumentReport(ok = false, error = "There was nothing in that file.")
                } else {
                    PassaufNative.readFiles(files.map { it.absolutePath })
                }
            } catch (error: Throwable) {
                Log.e(TAG, "Could not open the saved read", error)
                DocumentReport(
                    ok = false,
                    error = error.message ?: error.javaClass.simpleName,
                )
            }
            if (!report.ok || !isActive) {
                deleteFilesOf(directory)
            }
            if (isActive) {
                _state.value = ReadState.Finished(
                    report = report,
                    directory = directory,
                    keyKind = _form.value.kind,
                    imported = true,
                )
            }
        }
    }

    /**
     * Give up on the read in flight, if any.
     *
     * Cancelling the coroutine is only half of it: the read is blocked inside a native
     * call that knows nothing about coroutines, and will stay there until the chip
     * answers or the timeout runs out — twenty seconds per exchange, and there are
     * hundreds. The other half is the transceiver, which starts returning nothing once
     * the job is no longer active, so the read unwinds at the next APDU instead.
     *
     * Returns the job, which may still be inside that native call. Whatever starts next
     * waits for it: it holds the tag and is writing into its own directory, and the next
     * read would otherwise start talking to the same chip and sweep that directory away.
     */
    private fun abandonRead(): Job? {
        val job = readJob
        job?.cancel()
        return job
    }

    /** Whether a tag arriving now should be read. */
    fun wantsTag(): Boolean = _state.value is ReadState.WaitingForTag

    /**
     * Read a document that has just come into range.
     *
     * Called from NFC's own thread; the work moves onto the IO dispatcher so
     * the read cannot block anything the system needs back.
     */
    fun onTagDiscovered(tag: Tag) {
        if (!wantsTag()) {
            return
        }
        // One at a time. A read still running owns the tag connection, and starting a
        // second would have two of them talking to one chip. Only a live one is
        // refused here; an abandoned one is waited out below.
        if (readJob?.isActive == true) {
            Log.w(TAG, "A read is already running; ignoring this tag.")
            return
        }
        // Cancelled is not finished: an abandoned read can still be inside a blocking
        // native call for one more exchange.
        val previous = readJob
        _state.value = ReadState.Reading("connecting", "Connecting to the document")

        readJob = viewModelScope.launch(Dispatchers.IO) {
            previous?.join()
            // Likewise a save still reading the last read's files, and a discard
            // waiting on that save to sweep them.
            exportJob?.join()
            discardJob?.join()
            val form = _form.value
            val isoDep = IsoDep.get(tag)
            if (isoDep == null) {
                _state.value = ReadState.Finished(
                    DocumentReport(
                        ok = false,
                        error = "That tag does not speak ISO-DEP, so it is not an eMRTD.",
                    ),
                    null,
                    form.kind,
                )
                return@launch
            }

            var directory: File? = null
            var method: String? = null
            // Whether this read's files are ones the user has been shown.
            var shown = false
            var link: TagLink? = null
            try {
                isoDep.connect()
                // Reading DG2 off a slow chip takes a while per APDU, and the
                // default timeout is short enough to give up part way through.
                isoDep.timeout = 20_000
                val chip = TagLink(isoDep.maxTransceiveLength) { apdu ->
                    try {
                        isoDep.transceive(apdu)
                    } catch (error: IOException) {
                        Log.w(TAG, "Lost the tag mid-exchange", error)
                        throw error
                    }
                }
                link = chip

                directory = documentDirectory(form)
                val report = PassaufNative.readDocument(
                    options = ReadOptions(
                        accessKey = form.toAccessKey(),
                        readBinaryFiles = form.readImages,
                        dumpPath = directory.absolutePath,
                        filePrefix = form.dumpName(),
                        logLevel = if (form.detailedLog) "debug" else "info",
                        terminal = _terminal.value.forReading(),
                    ),
                    transceiver = { apdu ->
                        when {
                            // The only way out of a blocking native call: passauf treats
                            // nothing-back as a lost tag and unwinds, which it already
                            // knows how to do.
                            !isActive -> {
                                Log.i(TAG, "Read abandoned; answering no further APDUs.")
                                null
                            }
                            else -> chip.exchange(apdu)
                        }
                    },
                    progress = { stage, message, file, files, bytesRead, fileLength ->
                        // An abandoned read still reports progress until it unwinds,
                        // and would put a spinner back over the form.
                        if (stage == "authenticated") {
                            method = authenticationMethod(message)
                        }
                        if (isActive) {
                            val before = _state.value as? ReadState.Reading
                            _state.value = ReadState.Reading(
                                stage, message, file, files, bytesRead, fileLength, method,
                                before?.step ?: ReadStep.Connecting,
                            )
                        }
                    },
                )
                // A read the user walked away from must not write itself over whatever
                // they are looking at now.
                if (isActive) {
                    _state.value =
                        ReadState.Finished(
                            report,
                            directory,
                            form.kind,
                            tagLost = chip.lost,
                            commandTooLong = chip.commandTooLong,
                        )
                    shown = report.ok
                }
            } catch (abandoned: CancellationException) {
                Log.i(TAG, "Read abandoned.")
                throw abandoned
            } catch (error: Throwable) {
                // Throwable, not Exception. An OutOfMemoryError or a link error is not
                // an Exception, and letting one past here leaves the state on Reading
                // for good: nothing else moves it, so every later tap is ignored and
                // only restarting the app helps. That is the failure this catch exists
                // for, far more than the ordinary ones.
                Log.e(TAG, "Read failed", error)
                // Same rule as a report: nothing over what the user has moved on to.
                if (isActive) {
                    _state.value = ReadState.Finished(
                        DocumentReport(
                            ok = false,
                            error = error.message ?: error.javaClass.simpleName,
                        ),
                        directory,
                        form.kind,
                        link?.lost == true,
                    )
                }
            } finally {
                runCatching { isoDep.close() }
                // A read that failed, or that the user walked away from, has already
                // written whatever it got to. Its report lists none of that, so nothing
                // on screen would say the files are there or offer to delete them.
                if (!shown) {
                    directory?.let(::deleteFilesOf)
                }
                Log.i(TAG, "Read finished, tag released.")
            }
        }
    }

    /**
     * Delete the files of the read currently on screen.
     *
     * A document's data groups hold the holder's name, date of birth and face.
     * The face is biometric data, so the less time it spends on disk the
     * better; this is for a user who has looked at a read and wants it gone
     * without waiting for the next one to clear it.
     */
    fun discardFiles() {
        val finished = _state.value as? ReadState.Finished ?: return
        _state.value = finished.copy(filesOnDisk = false)
        // After any save in progress, which is reading them.
        val export = exportJob
        discardJob = viewModelScope.launch(Dispatchers.IO) {
            export?.join()
            sweepDocuments(keep = null)
        }
    }

    /**
     * A fresh directory for this read's files.
     *
     * Under the cache rather than the app's data directory: these files are
     * disposable, the system may reclaim them under storage pressure, and they
     * are never backed up or carried to a new device. Each read gets its own
     * directory, and taking a new one deletes the last, so at most one
     * document's files are ever on disk.
     */
    private fun documentDirectory(form: AccessForm): File = documentDirectory(form.dumpName())

    private fun documentDirectory(name: String): File {
        val root = File(getApplication<Application>().cacheDir, "documents")
        val directory = File(root, "${System.currentTimeMillis()}-$name")
        sweepDocuments(keep = directory)
        directory.mkdirs()
        return directory
    }

    /**
     * Delete every read's files except, optionally, one.
     *
     * Deliberately not called when the user merely navigates back: a share
     * hands the receiving app a content URI it may not have finished reading,
     * and pulling the file out from under it would fail the export the user
     * just asked for. Clearing on the next read and on the next start bounds
     * this to one document, and [discardFiles] is there for right now.
     */
    private fun sweepDocuments(keep: File?) {
        val root = File(getApplication<Application>().cacheDir, "documents")
        val previous = root.listFiles() ?: return
        for (directory in previous) {
            if (directory != keep) {
                deleteFilesOf(directory)
            }
        }
    }

    /** Delete one read's directory. */
    private fun deleteFilesOf(directory: File) {
        if (!directory.deleteRecursively()) {
            // Not by name: a read's directory is named after its document number.
            Log.w(TAG, "Could not delete a read's files.")
        }
    }
}
