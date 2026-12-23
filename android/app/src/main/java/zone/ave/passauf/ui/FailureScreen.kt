package zone.ave.passauf.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Contactless
import androidx.compose.material.icons.outlined.PhotoCamera
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import zone.ave.passauf.AccessForm
import zone.ave.passauf.DocumentReport
import zone.ave.passauf.KeyKind
import zone.ave.passauf.MrzDate

/**
 * A read that came to nothing.
 *
 * Different problems wearing the same words. Which one it was decides what there is to do
 * about it, and offering the wrong thing wastes someone's time in a loop: retrying
 * unchanged after a mistyped date fails again, identically.
 */
@Composable
fun FailureScreen(
    report: DocumentReport,
    form: AccessForm,
    /** Whether the document stopped answering part way through. */
    tagLost: Boolean,
    /** Whether it needed a command longer than the phone can send. */
    commandTooLong: Boolean,
    /** Whether this was a saved file, where there is no document to hold still. */
    imported: Boolean,
    onRetry: () -> Unit,
    onEdit: () -> Unit,
    onScan: () -> Unit,
    onShowLog: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val log: @Composable () -> Unit = {
        if (report.log.isNotEmpty()) {
            Group { GroupRow("Log", note = lineCount(report.log.size), onClick = onShowLog) }
        }
    }

    if (imported) {
        MessagePage(
            title = "Could not open the saved read",
            buttons = { MainButton("Go back", onEdit) },
            modifier = modifier,
        ) {
            Note(report.error ?: "No reason given.")
            log()
        }
        return
    }

    if (report.errorKind == "authentication" && !tagLost) {
        MessagePage(
            title = "The document refused those details",
            // Deliberately no retry. The same details produce the same key and the same
            // refusal; the only way forward is to change them.
            buttons = {
                MainButton("Check the details", onEdit)
                QuietButton("Scan MRZ with camera", onScan, icon = Icons.Outlined.PhotoCamera)
            },
            modifier = modifier,
        ) {
            Note(
                "It does not say what was wrong with them. " + when (form.kind) {
                    KeyKind.MRZ ->
                        "Check them against the rows printed at the bottom of the document, not " +
                            "the text above those rows, and leave out the check digits."
                    KeyKind.CAN ->
                        "The CAN is the short number printed on the document itself, not the " +
                            "document number."
                },
            )
            EnteredDetails(form)
            log()
        }
        return
    }

    if (commandTooLong && !tagLost) {
        MessagePage(
            title = "This phone cannot read the document",
            icon = Icons.Outlined.Contactless,
            // No retry here either: the next read would need the same command.
            buttons = { MainButton("Go back", onEdit) },
            modifier = modifier,
        ) {
            Note(
                "The document's keys need a longer command than this phone's NFC can send. " +
                    "Nothing is wrong with the document or the details, and another phone may " +
                    "be able to read it.",
            )
            log()
        }
        return
    }

    // The app knows when the tag threw. passauf knows when the document stopped answering
    // in some way the app never saw, and either one is worth another go.
    val lost = tagLost || report.errorKind == "cardLost"
    MessagePage(
        title = if (lost) "The document moved away" else "Could not read the document",
        icon = Icons.Outlined.Contactless,
        buttons = {
            MainButton("Try again", onRetry)
            QuietButton("Change details", onEdit)
        },
        modifier = modifier,
    ) {
        if (lost) {
            Note(
                "It stopped answering part way through. Reading takes a few seconds, and the " +
                    "document has to stay against the phone the whole time.",
            )
            Note(
                "Lay the phone down, put the document flat on top of it, and leave both alone " +
                    "until the read finishes. Phone cases, thick covers and holding the " +
                    "document by hand all shorten the range.",
            )
        } else {
            Note(report.error ?: "No reason given.")
            Note(
                "To try again, hold the document flat against the back of the phone and keep it " +
                    "still. You will not have to enter the details again.",
            )
        }
        log()
    }
}

/** What was entered, laid out for holding against the document. */
@Composable
private fun EnteredDetails(form: AccessForm) {
    Group {
        when (form.kind) {
            KeyKind.MRZ -> {
                Entered("Document number", form.documentNumber)
                GroupDivider()
                Entered(
                    "Date of birth",
                    form.dateOfBirth,
                    MrzDate.parse(form.dateOfBirth, isBirth = true)?.inWords(),
                )
                GroupDivider()
                Entered(
                    "Date of expiry",
                    form.dateOfExpiry,
                    MrzDate.parse(form.dateOfExpiry, isBirth = false)?.inWords(),
                )
            }
            KeyKind.CAN -> Entered("Card Access Number", form.cardAccessNumber)
        }
    }
}

@Composable
private fun Entered(label: String, value: String, inWords: String? = null) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 11.dp),
        verticalArrangement = Arrangement.spacedBy(NOTE_GAP),
    ) {
        Text(
            value,
            style = MaterialTheme.typography.bodyLarge,
            fontFamily = OcrB,
            fontSize = 18.sp,
        )
        Text(
            if (inWords == null) label else "$label, $inWords",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
