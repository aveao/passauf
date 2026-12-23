package zone.ave.passauf.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/** Features that are not ready to be offered to everyone. */
@Composable
fun DevMenuScreen(
    /** Who Terminal Authentication will be run as, if it will be. */
    terminal: String?,
    onShowTerminal: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(start = PAGE, top = 16.dp, end = PAGE, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Note(
            "The features here have not been tested on real documents. They may not work, and " +
                "some can change a document's chip for good. Only use them on a document you " +
                "can afford to lose.",
        )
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
    }
}
