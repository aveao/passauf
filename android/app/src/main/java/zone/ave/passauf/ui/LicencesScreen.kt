package zone.ave.passauf.ui

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Written by tools/third_party_notices.py; see there for what goes in and why. */
private const val NOTICES_ASSET = "third_party_notices.txt"

/**
 * The licences and copyright notices of everything the app is built from.
 *
 * Most of them ask to travel with every copy, and an installed APK is one. The file
 * runs to a few thousand lines, so it is shown a block at a time rather than as one
 * Text that would lay all of it out at once.
 */
@Composable
fun LicencesScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val blocks by produceState(initialValue = emptyList<String>()) {
        value = withContext(Dispatchers.IO) {
            context.assets.open(NOTICES_ASSET).bufferedReader().use { it.readText() }
                .split("\n\n")
        }
    }

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
    ) {
        items(blocks) { block ->
            Text(
                block + "\n",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}
