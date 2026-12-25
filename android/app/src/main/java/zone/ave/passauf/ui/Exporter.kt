package zone.ave.passauf.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import zone.ave.passauf.DocumentReport
import zone.ave.passauf.Exporting
import zone.ave.passauf.PendingExport
import java.io.File
import java.time.LocalDate

/** The files of [report] that are still on the phone. */
fun savedFiles(report: DocumentReport, filesOnDisk: Boolean): List<File> =
    if (!filesOnDisk) {
        emptyList()
    } else {
        report.files.flatMap { it.dumped }.map(::File).filter { it.exists() }
    }

/** Saving all of [files], under the name the archive should have. */
fun everythingIn(report: DocumentReport, files: List<File>): PendingExport =
    PendingExport.Everything(
        Exporting.exportName(report.document?.documentNumber, LocalDate.now()),
        files,
        report.files.flatMap { it.images }.map(::File).filter { it in files },
    )

/**
 * The one way out of the app for anything a document held.
 *
 * Shared by the bar and the result screen, so the warning cannot be routed around: both
 * are handed this and neither has the file picker itself.
 */
@Composable
fun rememberExporter(
    /** Names a single file's export after the document. */
    documentNumber: String?,
    onBegin: (PendingExport) -> Unit,
    onFinish: (Uri?) -> Unit,
): (PendingExport) -> Unit {
    val context = LocalContext.current

    // The export itself waits in the view model while the picker is open; this is only
    // the question of whether to show the warning first.
    var asking by remember { mutableStateOf<PendingExport?>(null) }

    val saver = rememberLauncherForActivityResult(
        // One mime type for every kind of export here; the name carries the extension,
        // and asking for a tree instead would hand over a whole directory.
        ActivityResultContracts.CreateDocument("*/*"),
        onFinish,
    )

    val save: (PendingExport) -> Unit = { job ->
        onBegin(job)
        saver.launch(
            when (job) {
                is PendingExport.Everything -> job.name
                is PendingExport.Log -> job.name
                is PendingExport.One ->
                    Exporting.singleFileName(job.file, documentNumber, LocalDate.now())
                is PendingExport.AsPng ->
                    Exporting.pngName(job.picture, documentNumber, LocalDate.now())
            }
        )
    }

    asking?.let { job ->
        ExportWarning(
            onConfirm = {
                asking = null
                rememberExportWarningShown(context)
                save(job)
            },
            onDismiss = { asking = null },
        )
    }

    return { job -> if (oweExportWarning(context)) asking = job else save(job) }
}
