package zone.ave.passauf.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** How much of one line is shown. The saved log has the rest. */
private const val LOG_LINE_LENGTH = 1000

internal fun lineCount(lines: Int): String = if (lines == 1) "1 line" else "$lines lines"

/** What a read noted along the way, drawn only where it is being looked at. */
@Composable
fun LogScreen(
    log: List<String>,
    /** Whether it was recorded in detail, which changes what it holds. */
    detailed: Boolean,
    modifier: Modifier = Modifier,
) {
    val lines = remember(log) {
        log.map { if (it.length > LOG_LINE_LENGTH) it.take(LOG_LINE_LENGTH) + "…" else it }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(start = PAGE, top = 16.dp, end = PAGE, bottom = 18.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // The ordinary log says what happened. A detailed one has the messages exchanged
        // with the chip and its public keys, and under BAC the MRZ details can be guessed
        // offline from those messages. Someone saves a log precisely when they are about
        // to send it to a stranger for help.
        Text(
            if (detailed) {
                "This is a detailed log. It leaves out what the files contain, but it can " +
                    "identify the document, and someone may be able to work out the document's " +
                    "details from it. Do not send it to anyone."
            } else {
                "The log can identify the document. Do not send it to anyone."
            },
            style = MaterialTheme.typography.bodySmall,
            color = if (detailed) StatusColors.bad else MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Surface(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            LazyColumn(contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp)) {
                items(lines) { line ->
                    Text(
                        line,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.5.sp,
                        modifier = Modifier.padding(vertical = 3.dp),
                    )
                }
            }
        }
    }
}
