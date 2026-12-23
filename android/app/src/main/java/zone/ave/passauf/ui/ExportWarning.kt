package zone.ave.passauf.ui

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/** How long the confirm button stays out of reach, in seconds. */
private const val COUNTDOWN = 3

private const val PREFERENCES = "passauf"
private const val HAS_EXPORTED = "hasExported"

/**
 * Whether the warning is still owed.
 *
 * Once per install, not once per read. A dialog that appears every time is one people
 * learn to dismiss without reading, and a warning nobody reads is worse than none: it
 * costs the same and buys the illusion of having said something.
 */
fun oweExportWarning(context: Context): Boolean =
    !context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        .getBoolean(HAS_EXPORTED, false)

fun rememberExportWarningShown(context: Context) {
    context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        .edit()
        .putBoolean(HAS_EXPORTED, true)
        .apply()
}

/**
 * Said once, before the first export of a document's contents.
 *
 * The wording is careful about what it claims. Keeping your own document's data is not
 * unlawful anywhere we know of, and saying it is would be a lie that costs us the next
 * warning too — someone who catches us overstating once discounts everything after.
 * What is actually true is narrower: the rules differ by country, and holding someone
 * else's is a different matter from holding your own.
 *
 * The countdown exists because the confirm button is the one thing here anybody looks
 * at. Three seconds is enough to make reading the cheaper option and short enough not
 * to be an obstacle.
 */
@Composable
fun ExportWarning(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    var remaining by remember { mutableIntStateOf(COUNTDOWN) }

    LaunchedEffect(Unit) {
        while (remaining > 0) {
            delay(1000)
            remaining -= 1
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text("Before you save this", style = MaterialTheme.typography.headlineSmall)
        },
        textContentColor = MaterialTheme.colorScheme.onSurface,
        text = {
            Text(
                "This file contains what was on the document: the photo, the name, the dates and " +
                    "the document number. Those details are also what unlocks the chip.\n\n" +
                    "Keeping a copy of your own document is your business, but what you may do " +
                    "with it depends on the country, so check the rules where you are. If the " +
                    "document is someone else's, find out whether you may keep a copy before you " +
                    "save one.\n\n" +
                    "Either way, do not send this file to anyone.",
                style = MaterialTheme.typography.bodyMedium,
            )
        },
        // Both in one slot, since they are too wide to go side by side.
        confirmButton = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                MainButton(
                    if (remaining > 0) {
                        "I understand, and I have permission ($remaining)"
                    } else {
                        "I understand, and I have permission"
                    },
                    onConfirm,
                    enabled = remaining == 0,
                )
                QuietButton("Cancel", onDismiss)
            }
        },
    )
}
