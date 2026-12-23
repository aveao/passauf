package zone.ave.passauf.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import zone.ave.passauf.DocumentKind
import zone.ave.passauf.ReadState

/** Waiting for a document to come into range. */
@Composable
fun WaitingScreen(
    kind: DocumentKind,
    /** Whether it is known to be a card, so that the text can say so. */
    isCard: Boolean,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize().padding(horizontal = PAGE)) {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            DocumentPicture(
                kind,
                Modifier
                    .align(Alignment.CenterHorizontally)
                    .padding(vertical = 28.dp),
            )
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
        }
        QuietButton("Change details", onCancel, Modifier.padding(bottom = 18.dp))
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

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        CircularProgressIndicator(modifier = Modifier.size(64.dp))
        Text(
            reading.message,
            style = MaterialTheme.typography.titleMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 32.dp),
        )
        // Laid out from the start and only drawn once there is something to count, so that
        // nothing moves when it appears.
        val counting = reading.files > 0
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = if (counting) {
                Modifier
            } else {
                Modifier
                    .alpha(0f)
                    .clearAndSetSemantics {}
            },
        ) {
            Text(
                "File ${reading.file} of ${reading.files}" + sizeNote(reading),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = 12.dp),
            )
            LinearProgressIndicator(
                progress = { reading.fraction },
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 12.dp),
            )
        }
        // A saved read is opened on this screen too, with no document to hold.
        if (reading.stage != "opening") {
            Text(
                "Keep holding the document still.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(top = 12.dp),
            )
        }
        TextButton(onClick = onCancel, modifier = Modifier.padding(top = 24.dp)) {
            Text("Cancel")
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
        " · ${reading.bytesRead / 1000} of ${reading.fileLength / 1000} KB"
    }
