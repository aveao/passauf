package zone.ave.passauf.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import zone.ave.passauf.DocumentKind
import zone.ave.passauf.ReadState
import zone.ave.passauf.ReadStep

/** Waiting for a document to come into range. */
@Composable
fun WaitingScreen(
    kind: DocumentKind,
    /** Whether it is known to be a card, so that the text can say so. */
    isCard: Boolean,
    /** Who Terminal Authentication will be run as, if it will be. */
    terminal: String?,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val words: @Composable () -> Unit = {
        Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text(
                if (isCard) {
                    "Hold the card against the back of your phone"
                } else {
                    "Hold the document against the back of your phone"
                },
                style = MaterialTheme.typography.headlineSmall,
                modifier = Modifier.semantics { heading() },
            )
            Note(
                if (isCard) {
                    "The chip is inside the card. Keep it still until the read finishes."
                } else {
                    "The chip is usually in the cover of a passport or the middle of an ID " +
                        "card. Keep it still until the read finishes."
                },
            )
            // Said every time, because it can change the chip for good.
            if (terminal != null) {
                Note("Terminal Authentication will run as $terminal.")
            }
        }
    }

    BoxWithConstraints(modifier.fillMaxSize().padding(horizontal = PAGE)) {
        val sideways = maxWidth > maxHeight
        Column {
            Box(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
                // One beside the other when the phone is on its side, where the picture
                // alone is about as tall as the screen.
                if (sideways) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(32.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        DocumentPicture(kind)
                        words()
                    }
                } else {
                    Column(Modifier.padding(bottom = 16.dp)) {
                        DocumentPicture(
                            kind,
                            Modifier
                                .align(Alignment.CenterHorizontally)
                                .padding(top = 28.dp, bottom = 44.dp),
                        )
                        words()
                    }
                }
            }
            QuietButton("Change details", onCancel, Modifier.padding(top = 8.dp, bottom = 18.dp))
        }
    }
}

/** A read in progress, saying what it is doing. */
@Composable
fun ReadingScreen(
    reading: ReadState.Reading,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    // Nobody touches the phone during a read, so a slow one can outlast the screen
    // timeout. The screen going off pauses the activity, which turns NFC off with it.
    val view = LocalView.current
    DisposableEffect(view) {
        view.keepScreenOn = true
        onDispose { view.keepScreenOn = false }
    }

    // A saved read is opened on this screen too, with no document to hold.
    val opening = reading.stage == "opening"

    Column(modifier.fillMaxSize().padding(horizontal = PAGE)) {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(top = 28.dp, bottom = 16.dp),
        ) {
            Text(
                if (opening) reading.message else "Keep the document still",
                style = MaterialTheme.typography.headlineSmall,
                modifier = Modifier.semantics { heading() },
            )
            Spacer(Modifier.height(22.dp))
            if (opening) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            } else {
                FileProgress(reading)
                Spacer(Modifier.height(26.dp))
                StepRow("Connected", reading.step, ReadStep.Connecting)
                StepRow("Authenticating", reading.step, ReadStep.SigningIn, reading.method)
                StepRow(
                    "Reading files",
                    reading.step,
                    ReadStep.ReadingFiles,
                    if (reading.files > 0) "${reading.file} of ${reading.files}" else null,
                )
                StepRow("Checking the chip and files", reading.step, ReadStep.Checking)
            }
        }
        QuietButton("Cancel", onCancel, Modifier.padding(bottom = 18.dp))
    }
}

/** Which file is being read, and a bar for all of them together. */
@Composable
private fun FileProgress(reading: ReadState.Reading) {
    val style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum")
    val quiet = MaterialTheme.colorScheme.onSurfaceVariant
    // Always a line of text high, so that nothing moves when there is something to say.
    Row(Modifier.fillMaxWidth()) {
        Text(
            if (reading.stage == "checkingChip" && reading.files > 0) {
                reading.message
            } else if (reading.files > 0) {
                "${reading.message.removePrefix("Reading ")}, " +
                    "file ${reading.file} of ${reading.files}"
            } else {
                ""
            },
            style = style,
            color = quiet,
            modifier = Modifier.weight(1f),
        )
        Text(sizeNote(reading), style = style, color = quiet)
    }
    LinearProgressIndicator(
        progress = {
            if (reading.step == ReadStep.Checking) 1f else reading.fraction
        },
        gapSize = 0.dp,
        drawStopIndicator = {},
        trackColor = MaterialTheme.colorScheme.outlineVariant,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp)
            .height(6.dp),
    )
}

/** One step of the read: done, under way or still to come. */
@Composable
private fun StepRow(text: String, current: ReadStep, step: ReadStep, note: String? = null) {
    val done = step < current
    val now = step == current
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 42.dp)
            .semantics(mergeDescendants = true) {
                stateDescription = if (done) "Done" else if (now) "Under way" else "To do"
            },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(20.dp), contentAlignment = Alignment.Center) {
            when {
                done -> Icon(Icons.Default.Check, contentDescription = null, tint = scheme.primary)
                now -> Box(
                    Modifier
                        .fillMaxSize()
                        .border(3.dp, scheme.primary, CircleShape)
                )
                else -> Box(
                    Modifier
                        .size(6.dp)
                        .background(scheme.outline, CircleShape)
                )
            }
        }
        Spacer(Modifier.width(14.dp))
        Text(
            text,
            style = MaterialTheme.typography.bodyLarge,
            fontWeight = if (now) FontWeight.SemiBold else null,
            color = if (done || now) scheme.onSurface else scheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        if (note != null && (done || now)) {
            Text(
                note,
                style = MaterialTheme.typography.bodySmall,
                color = scheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * How much of a file has arrived, for the ones big enough to wait for.
 *
 * Most are a few hundred bytes and gone before anyone could read this. The portrait is
 * what it is for.
 */
private fun sizeNote(reading: ReadState.Reading): String =
    if (reading.fileLength < 2000) {
        ""
    } else {
        "${reading.bytesRead / 1000} of ${reading.fileLength / 1000} KB"
    }
