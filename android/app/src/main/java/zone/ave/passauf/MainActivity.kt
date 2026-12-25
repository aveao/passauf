package zone.ave.passauf

import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.nfc.NfcAdapter
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.Contactless
import androidx.compose.material.icons.outlined.FileDownload
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import java.time.LocalDate
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import zone.ave.passauf.ui.BarTitle
import zone.ave.passauf.ui.DecodedPictures
import zone.ave.passauf.ui.DevMenuScreen
import zone.ave.passauf.ui.FailureScreen
import zone.ave.passauf.ui.FileScreen
import zone.ave.passauf.ui.InputScreen
import zone.ave.passauf.ui.LicencesScreen
import zone.ave.passauf.ui.LocalDecodedPictures
import zone.ave.passauf.ui.LogScreen
import zone.ave.passauf.ui.LocalTextSelectable
import zone.ave.passauf.ui.MainButton
import zone.ave.passauf.ui.MessagePage
import zone.ave.passauf.ui.Note
import zone.ave.passauf.ui.PassaufTheme
import zone.ave.passauf.ui.QuietButton
import zone.ave.passauf.ui.ReadHaptics
import zone.ave.passauf.ui.ReadingScreen
import zone.ave.passauf.ui.ResultScreen
import zone.ave.passauf.ui.SettingsScreen
import zone.ave.passauf.ui.TerminalScreen
import zone.ave.passauf.ui.WaitingScreen
import zone.ave.passauf.ui.everythingIn
import zone.ave.passauf.ui.rememberExporter

/**
 * The whole app.
 *
 * Reader mode stays on while the activity is in front, and the view model
 * decides whether a tag that turns up is one we currently want.
 */
/** How far apart the platform checks that the document is still there. */
private const val PRESENCE_CHECK_DELAY = 5000

/** How long to leave discovery off for, so that turning it back on takes effect. */
private const val READER_RESTART_PAUSE = 300L

class MainActivity : ComponentActivity() {

    private val viewModel: ReaderViewModel by viewModels()
    private var nfcAdapter: NfcAdapter? = null

    /**
     * Whether NFC is on, as state the screen follows.
     *
     * Read once, the "NFC is off" screen would stay up after someone turned it on in
     * the quick settings and came back, which is exactly what it tells them to do.
     */
    private val nfcEnabled = mutableStateOf(false)

    /** Hears NFC being switched on or off while the app is in front. */
    private val nfcStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            refreshNfcState()
        }
    }

    private fun refreshNfcState() {
        val enabled = nfcAdapter?.isEnabled == true
        val turnedOn = enabled && !nfcEnabled.value
        nfcEnabled.value = enabled
        // Reader mode asked for while the radio was off is not waiting to take effect.
        if (turnedOn && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            startReaderMode()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        nfcAdapter = NfcAdapter.getDefaultAdapter(this)

        // The app switcher takes a picture of whatever was last on screen, which for
        // this app is a passport, and keeps it until the task is dismissed. Nobody asked
        // for that one, so it goes where it can, regardless of the setting. Deliberate
        // screenshots are a separate question, which Settings answers.
        //
        // Only from Android 13. Before that the single thumbnail cannot be suppressed on
        // its own: FLAG_SECURE takes it away along with every screenshot, which is the
        // trade this app declines to make for people. Said plainly in Settings instead.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.screenshotsBlocked.collect { block ->
                    if (block) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                }
            }
        }

        // Every time the app starts waiting for a document, including a retry with the
        // same one still held against the phone.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) {
                viewModel.state
                    .map { it is ReadState.WaitingForTag }
                    .distinctUntilChanged()
                    .collect { waiting -> if (waiting) restartReaderMode() }
            }
        }

        setContent {
            PassaufTheme {
                PassaufApp(
                    viewModel = viewModel,
                    hasNfc = nfcAdapter != null,
                    nfcEnabled = nfcEnabled.value,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        nfcEnabled.value = nfcAdapter?.isEnabled == true
        ContextCompat.registerReceiver(
            this,
            nfcStateReceiver,
            IntentFilter(NfcAdapter.ACTION_ADAPTER_STATE_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        startReaderMode()
    }

    /**
     * Start looking for a document.
     *
     * Reader mode keeps the platform from firing its own tag intents at us, which would
     * otherwise restart the activity mid-read.
     */
    private fun startReaderMode() {
        nfcAdapter?.enableReaderMode(
            this,
            { tag -> viewModel.onTagDiscovered(tag) },
            // eMRTDs are ISO/IEC 14443 type A or B, and never have an NDEF message to
            // look for.
            NfcAdapter.FLAG_READER_NFC_A or
                NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
            Bundle().apply {
                // A document sitting against the back of a phone answers slowly enough
                // that the default presence check can drop it mid-read.
                putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, PRESENCE_CHECK_DELAY)
            },
        )
    }

    /**
     * Look again, for a document that never went away.
     *
     * A tag is handed over once, when it is discovered, and the platform will not offer
     * the same one twice. It stops counting a tag as present only when a presence check
     * fails, and this app asks for those five seconds apart so that a slow chip is not
     * dropped part way through a read.
     *
     * The two together mean that after one read, the document lying against the phone is
     * still "there" as far as the platform is concerned. Moving it does nothing, and
     * taking it away needs several seconds to register before putting it back counts as
     * a new arrival. Turning reader mode off and on starts discovery over, so a document
     * that never moved is found again immediately.
     */
    private suspend fun restartReaderMode() {
        nfcAdapter?.disableReaderMode(this)
        // Long enough for the controller to actually drop its discovery loop; without
        // it the enable can land before the disable has taken effect.
        delay(READER_RESTART_PAUSE)
        startReaderMode()
    }

    override fun onPause() {
        super.onPause()
        unregisterReceiver(nfcStateReceiver)
        nfcAdapter?.disableReaderMode(this)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PassaufApp(viewModel: ReaderViewModel, hasNfc: Boolean, nfcEnabled: Boolean) {
    val state by viewModel.state.collectAsState()
    val form by viewModel.form.collectAsState()
    val blockScreenshots by viewModel.blockScreenshots.collectAsState()
    val allowSaving by viewModel.allowSaving.collectAsState()
    val terminalFiles by viewModel.terminal.collectAsState()

    ReadHaptics(state)

    // Local rather than a ReadState: settings are somewhere you step aside to, not a
    // stage of reading a document, and the back stack should treat them that way.
    // Saved, so a rotation or a theme change leaves the user where they were.
    var settings by rememberSaveable { mutableStateOf(false) }
    // One step further aside, reached only from settings.
    var licences by rememberSaveable { mutableStateOf(false) }
    // Likewise, by tapping the version five times.
    var devMenu by rememberSaveable { mutableStateOf(false) }
    // And one more, with a row of its own.
    var terminal by rememberSaveable { mutableStateOf(false) }
    // The camera is a way of filling the form in, not a step of reading a document, so
    // it is not a ReadState either. Saved, because turning the phone to fit a document
    // under the camera recreates the activity, and that should not be a way out of it.
    var scanning by rememberSaveable { mutableStateOf(false) }

    val finished = state as? ReadState.Finished
    // Somewhere further in than the result: the log, or one file by name. Up here
    // because the bar has to know, and forgotten along with the result.
    var page by rememberSaveable { mutableStateOf<String?>(null) }
    // The tab and how far down it the result was, for coming back to from there.
    val results = rememberSaveableStateHolder()
    LaunchedEffect(finished == null) {
        if (finished == null) {
            page = null
            results.removeState("result")
        }
    }
    // Shared by the result and the pages of its files, and dropped with it.
    val pictures = remember(finished?.report) { DecodedPictures() }
    val showingLog = finished != null && page == LOG_PAGE
    val file = finished?.report?.files?.find { it.name == page }
    // Always here, rather than only with a result on screen, so that the picker's answer
    // has somewhere to land when the activity was recreated behind it.
    val exporter = rememberExporter(
        documentNumber = finished?.report?.document?.documentNumber,
        onBegin = viewModel::beginExport,
        onFinish = viewModel::finishExport,
    )
    // Null while saving is turned off, and then nothing offers it.
    val export = exporter.takeIf { allowSaving }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    BarTitle(
                        when {
                            licences -> "Open-source licences"
                            terminal -> "Terminal Authentication"
                            devMenu -> "Dev menu"
                            settings -> "Settings"
                            scanning -> "Scan with camera"
                            showingLog -> "Log"
                            file != null -> "${file.name} (${file.description})"
                            else -> title(state)
                        },
                    )
                },
                navigationIcon = {
                    // Only the screens that came from the form can go back to it.
                    if (licences) {
                        IconButton(onClick = { licences = false }) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    } else if (terminal) {
                        IconButton(onClick = { terminal = false }) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    } else if (devMenu) {
                        IconButton(onClick = { devMenu = false }) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    } else if (settings) {
                        IconButton(onClick = { settings = false }) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    } else if (scanning) {
                        IconButton(onClick = { scanning = false }) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back to the details",
                            )
                        }
                    } else if (finished != null && page != null) {
                        IconButton(onClick = { page = null }) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back to the result",
                            )
                        }
                    } else if (state !is ReadState.Editing) {
                        IconButton(onClick = viewModel::backToForm) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back to the details",
                            )
                        }
                    }
                },
                actions = {
                    // Only from the form: opening settings mid-read would either
                    // interrupt it or pretend the change applied to it.
                    if (!settings && !scanning && state is ReadState.Editing) {
                        // The details stay for the next read of the same document. This is
                        // for when the next one belongs to somebody else.
                        if (form.hasDetails) {
                            TextButton(
                                onClick = { viewModel.updateForm { it.withoutDetails() } },
                            ) { Text("Clear") }
                        }
                        IconButton(onClick = { settings = true }) {
                            Icon(Icons.Outlined.Tune, contentDescription = "Settings")
                        }
                    }
                    if (showingLog && export != null) {
                        IconButton(
                            onClick = {
                                export(
                                    PendingExport.Log(
                                        Exporting.logName(LocalDate.now()),
                                        finished.report.log.joinToString("\n"),
                                    )
                                )
                            },
                        ) { Icon(Icons.Outlined.FileDownload, contentDescription = "Save the log") }
                    }
                    // The file itself. What was taken out of it can be saved from its page.
                    file?.takeIf { export != null }
                        ?.let { finished.files.named(it.dumped - it.images.toSet()) }
                        ?.firstOrNull()
                        ?.let { whole ->
                            IconButton(onClick = { exporter(PendingExport.One(whole)) }) {
                                Icon(Icons.Outlined.FileDownload, contentDescription = "Save this file")
                            }
                        }
                    finished?.takeIf { page == null && export != null }?.let { result ->
                        if (result.files.all.isNotEmpty()) {
                            IconButton(
                                onClick = { exporter(everythingIn(result.report, result.files)) },
                            ) {
                                Icon(Icons.Outlined.FileDownload, contentDescription = "Save all files")
                            }
                        }
                    }
                },
            )
        },
    ) { padding ->
        // Every screen but the form was reached from the form, so that is where
        // back goes. Without this the system handles it and closes the app,
        // which throws away a read the user is still looking at.
        BackHandler(enabled = state !is ReadState.Editing, onBack = viewModel::backToForm)
        BackHandler(enabled = finished != null && page != null) { page = null }
        BackHandler(enabled = settings) { settings = false }
        // Registered last, so it is asked first.
        BackHandler(enabled = licences) { licences = false }
        BackHandler(enabled = devMenu) { devMenu = false }
        BackHandler(enabled = terminal) { terminal = false }

        val modifier = Modifier
            .fillMaxSize()
            .padding(padding)
            // So that what makes room for the keyboard does not add the bars again.
            .consumeWindowInsets(padding)

        if (licences) {
            LicencesScreen(modifier)
            return@Scaffold
        }

        if (terminal) {
            TerminalScreen(
                files = terminalFiles,
                onAddZip = viewModel::addTerminalZip,
                onAddCertificates = viewModel::addTerminalCertificates,
                onKey = viewModel::setTerminalKey,
                onForget = viewModel::forgetTerminal,
                modifier = modifier,
            )
            return@Scaffold
        }

        if (devMenu) {
            DevMenuScreen(modifier)
            return@Scaffold
        }

        if (settings) {
            SettingsScreen(
                onShowLicences = { licences = true },
                blockScreenshots = blockScreenshots,
                allowSaving = allowSaving,
                onAllowSavingChange = viewModel::setAllowSaving,
                onBlockScreenshotsChange = viewModel::setBlockScreenshots,
                detailedLog = form.detailedLog,
                onDetailedLogChange = { on -> viewModel.updateForm { it.copy(detailedLog = on) } },
                terminal = terminalFiles.holder,
                onShowTerminal = { terminal = true },
                onShowDevMenu = { devMenu = true },
                modifier = modifier,
            )
            return@Scaffold
        }

        // Only where a document is about to be asked for. Opening a saved read, or looking
        // at a finished one, needs no NFC.
        if (!nfcEnabled && state is ReadState.WaitingForTag) {
            if (hasNfc) {
                NfcOffScreen(onBack = viewModel::backToForm, modifier)
            } else {
                NoNfcScreen(onBack = viewModel::backToForm, modifier)
            }
            return@Scaffold
        }

        if (showingLog) {
            LogScreen(finished.report.log, detailed = form.detailedLog, modifier = modifier)
            return@Scaffold
        }

        if (file != null) {
            CompositionLocalProvider(
                LocalDecodedPictures provides pictures,
                LocalTextSelectable provides allowSaving,
            ) {
                FileScreen(file, finished.files, onExport = export, modifier = modifier)
            }
            return@Scaffold
        }

        if (finished != null && !finished.report.ok) {
            FailureScreen(
                report = finished.report,
                form = form,
                tagLost = finished.tagLost,
                commandTooLong = finished.commandTooLong,
                imported = finished.imported,
                // Straight back to waiting for a tag, with the details the user already
                // entered: a lost connection needs no re-typing.
                onRetry = viewModel::armScanner,
                onEdit = viewModel::backToForm,
                onScan = {
                    viewModel.backToForm()
                    scanning = true
                },
                onShowLog = { page = LOG_PAGE },
                modifier = modifier,
            )
            return@Scaffold
        }

        when (val current = state) {
            is ReadState.Editing -> InputScreen(
                form = form,
                onChange = viewModel::updateForm,
                onReady = viewModel::armScanner,
                onScanned = viewModel::useScannedMrz,
                onOpenSaved = viewModel::openSavedRead,
                scanning = scanning,
                onScanningChange = { scanning = it },
                modifier = modifier,
            )
            is ReadState.WaitingForTag -> WaitingScreen(
                kind = form.looksLike,
                isCard = form.isSurelyCard,
                terminal = terminalFiles.holder,
                onCancel = viewModel::backToForm,
                modifier = modifier,
            )
            is ReadState.Reading -> ReadingScreen(
                reading = current,
                onCancel = viewModel::backToForm,
                modifier = modifier,
            )
            is ReadState.Finished -> results.SaveableStateProvider("result") {
                CompositionLocalProvider(
                    LocalDecodedPictures provides pictures,
                    LocalTextSelectable provides allowSaving,
                ) {
                    ResultScreen(
                        report = current.report,
                        held = current.files,
                        onExport = export,
                        onOpenFile = { page = it.name },
                        onShowLog = { page = LOG_PAGE },
                        modifier = modifier,
                    )
                }
            }
        }
    }
}

/** The name of the log's page, which no file on a document has. */
private const val LOG_PAGE = "log"

/** What the bar calls the step the app is on. */
private fun title(state: ReadState): String = when (state) {
    is ReadState.Editing -> "passauf"
    is ReadState.WaitingForTag -> "Read chip"
    is ReadState.Reading -> if (state.stage == "opening") "Saved read" else "Reading"
    is ReadState.Finished -> when {
        state.imported -> "Saved read"
        state.report.ok -> "Result"
        else -> "Read chip"
    }
}

@Composable
private fun NfcOffScreen(onBack: () -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    MessagePage(
        title = "NFC is off",
        icon = Icons.Outlined.Contactless,
        buttons = {
            MainButton(
                "Open NFC settings",
                onClick = {
                    try {
                        context.startActivity(
                            Intent(android.provider.Settings.ACTION_NFC_SETTINGS)
                        )
                    } catch (error: ActivityNotFoundException) {
                        Log.w("passauf", "Could not open the NFC settings.", error)
                    }
                },
            )
            QuietButton("Back", onBack)
        },
        modifier = modifier,
    ) {
        Note(
            "Reading a document needs NFC. Turn it on in your phone's settings and come back.",
        )
    }
}

/**
 * For a phone with nothing to turn on.
 *
 * The manifest asks for NFC, but only a shop holds to that: an APK installs anywhere.
 */
@Composable
private fun NoNfcScreen(onBack: () -> Unit, modifier: Modifier = Modifier) {
    MessagePage(
        title = "This phone has no NFC",
        icon = Icons.Outlined.Contactless,
        buttons = { QuietButton("Back", onBack) },
        modifier = modifier,
    ) {
        Note(
            "Reading a document's chip needs NFC. You can still open saved reads on this phone.",
        )
    }
}
