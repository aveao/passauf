package zone.ave.passauf.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/** Features that are not ready to be offered to everyone. None at the moment. */
@Composable
fun DevMenuScreen(modifier: Modifier = Modifier) {
    Column(
        modifier
            .verticalScroll(rememberScrollState())
            .padding(start = PAGE, top = 16.dp, end = PAGE, bottom = 20.dp),
    ) {
        Note("This is where features go that have not been tested yet. There are none right now.")
    }
}
