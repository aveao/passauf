package zone.ave.passauf.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import zone.ave.passauf.BuildConfig

/** Where this came from. */
private const val SOURCE = "https://github.com/aveao/passauf"

/**
 * The few things worth choosing, and why each one is worth choosing rather than being
 * decided here.
 *
 * The explanations are longer than a settings screen usually carries. That is on
 * purpose: all of these trade one real thing against another, and a switch with a
 * three-word label would be asking people to guess which.
 */
@Composable
fun SettingsScreen(
    onShowLicences: () -> Unit,
    blockScreenshots: Boolean,
    onBlockScreenshotsChange: (Boolean) -> Unit,
    allowSaving: Boolean,
    onAllowSavingChange: (Boolean) -> Unit,
    detailedLog: Boolean,
    onDetailedLogChange: (Boolean) -> Unit,
    /** Who Terminal Authentication will be run as, if it will be. */
    terminal: String?,
    onShowTerminal: () -> Unit,
    onShowDevMenu: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(start = PAGE, top = 16.dp, end = PAGE, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Group {
            Setting(
                title = "Block screenshots",
                explanation = "Blocks screenshots and screen recording while a document is " +
                    "showing, and hides it in the app switcher.\n\n" +
                    "Off by default, since the printed page can be photographed anyway. Turn it " +
                    "on if you are sharing your screen, if your phone uploads screenshots " +
                    "somewhere, or if the document is not yours.\n\n" +
                    recentsNote() + "\n\n" +
                    "Always on while saving is not allowed.",
                checked = blockScreenshots || !allowSaving,
                enabled = allowSaving,
                onChange = onBlockScreenshotsChange,
            )
            GroupDivider()
            Setting(
                title = "Allow saving",
                explanation = "Shows buttons to save a document's files and pictures, and the " +
                    "log, to this phone. It also lets you take screenshots, and select text " +
                    "to copy it.\n\n" +
                    "Off by default, since a saved copy stays until you delete it, and other " +
                    "apps may be able to open it. Otherwise the app only keeps a " +
                    "document in memory, until you leave it.",
                checked = allowSaving,
                onChange = onAllowSavingChange,
            )
            GroupDivider()
            Setting(
                title = "Detailed log",
                explanation = "Records every step of the exchange with the document, to help " +
                    "work out why a read went wrong. It leaves out what the files contain, but " +
                    "the log can still identify the document.\n\n" +
                    "Only turn it on when you need it, and do not send the log to anyone. It " +
                    "turns itself off the next time the app starts.",
                checked = detailedLog,
                onChange = onDetailedLogChange,
            )
        }

        Group {
            GroupRow(
                "Terminal Authentication",
                note = if (terminal == null) {
                    "Read restricted files, such as fingerprints, with certificates from the issuer"
                } else {
                    "On, as $terminal"
                },
                onClick = onShowTerminal,
            )
        }

        Group {
            GroupRow(
                "Get the source code",
                note = SOURCE.removePrefix("https://"),
                onClick = { openSource(context) },
            )
            GroupDivider()
            GroupRow("Open-source licences", onClick = onShowLicences)
        }

        // Which build this is, so a report of something going wrong can name it. The
        // code is here as well as the name because it is what an install is compared
        // by, and two builds can carry the same name.
        Text(
            "Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth().onFiveTaps(onShowDevMenu),
            textAlign = TextAlign.Center,
        )
    }
}

/** Five taps, each within a second of the last. Nothing on screen gives it away. */
@Composable
private fun Modifier.onFiveTaps(action: () -> Unit): Modifier {
    val current by rememberUpdatedState(action)
    return pointerInput(Unit) {
        var taps = 0
        var last = 0L
        detectTapGestures {
            val now = SystemClock.uptimeMillis()
            taps = if (now - last < 1_000) taps + 1 else 1
            last = now
            if (taps == 5) {
                taps = 0
                current()
            }
        }
    }
}

/**
 * Where the source is.
 *
 * An app that reads passports and says it keeps them to itself is asking to be taken at
 * its word. It should not have to be: the way to check any of it is to read it, so the
 * address is in the app rather than only in a listing somewhere.
 *
 * Handing a URL to ACTION_VIEW asks the browser to fetch it, and needs no INTERNET
 * permission here — this app still cannot reach the network, which is the point.
 */
private fun openSource(context: Context) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, SOURCE.toUri()))
    } catch (error: ActivityNotFoundException) {
        // No browser to hand it to, which is unusual but not worth a crash.
        Log.w("passauf", "No app could open that link.", error)
    }
}

/**
 * What happens to the app switcher's preview, which differs by Android version.
 *
 * Worth saying rather than leaving people to assume the better case: before Android 13
 * that thumbnail cannot be suppressed on its own, and the only thing that removes it
 * also removes every deliberate screenshot.
 */
private fun recentsNote(): String =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        "The app switcher preview is hidden either way."
    } else {
        "On this version of Android, the app switcher preview can only be hidden by blocking " +
            "screenshots too. Newer versions hide it on their own."
    }

@Composable
private fun Setting(
    title: String,
    explanation: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    enabled: Boolean = true,
) {
    Column(
        Modifier
            .toggleable(checked, enabled, role = Role.Checkbox, onValueChange = onChange)
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
            )
            Checkbox(checked = checked, onCheckedChange = null, enabled = enabled)
        }
        Text(
            explanation,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = NOTE_GAP),
        )
    }
}
