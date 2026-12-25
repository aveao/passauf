package zone.ave.passauf.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.outlined.FileDownload
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/** How far in a picture can be pinched. */
private const val MAX_ZOOM = 6f

/** The same in both schemes, so that the picture looks the same in both. */
private val BACKDROP = Color(0xFF0E1011)

/**
 * One picture over the whole screen, to look at closely and to save.
 *
 * A dialog is a window of its own, but it takes the app's choice about screenshots along
 * with it, which is what its default policy does.
 */
@Composable
fun ImageViewer(
    image: Bitmap,
    /** Null when there is no file left to save, or saving is turned off. */
    onSave: (() -> Unit)?,
    onClose: () -> Unit,
) {
    var zoom by remember { mutableFloatStateOf(1f) }
    var pan by remember { mutableStateOf(Offset.Zero) }

    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        Box(
            Modifier
                .fillMaxSize()
                .background(BACKDROP)
                .safeDrawingPadding()
        ) {
            Image(
                bitmap = image.asImageBitmap(),
                contentDescription = "Picture from the document",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .clipToBounds()
                    .pointerInput(Unit) {
                        detectTransformGestures { _, movement, change, _ ->
                            zoom = (zoom * change).coerceIn(1f, MAX_ZOOM)
                            // Only as far as the edges, so it cannot be lost off screen.
                            val reach = Offset(
                                size.width * (zoom - 1) / 2,
                                size.height * (zoom - 1) / 2,
                            )
                            pan = Offset(
                                (pan.x + movement.x).coerceIn(-reach.x, reach.x),
                                (pan.y + movement.y).coerceIn(-reach.y, reach.y),
                            )
                        }
                    }
                    .graphicsLayer {
                        scaleX = zoom
                        scaleY = zoom
                        translationX = pan.x
                        translationY = pan.y
                    },
            )
            // Dark behind the buttons, since a portrait is usually on white.
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(BACKDROP.copy(alpha = 0.6f))
                    .padding(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onClose) {
                    Icon(Icons.Default.Close, contentDescription = "Close", tint = Color.White)
                }
                Spacer(Modifier.weight(1f))
                if (onSave != null) {
                    IconButton(onClick = onSave) {
                        Icon(
                            Icons.Outlined.FileDownload,
                            contentDescription = "Save this picture",
                            tint = Color.White,
                        )
                    }
                }
            }
        }
    }
}
