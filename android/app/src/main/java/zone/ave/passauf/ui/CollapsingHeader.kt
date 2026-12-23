package zone.ave.passauf.ui

import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.rememberScrollableState
import androidx.compose.foundation.gestures.scrollable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.layout.layout
import kotlin.math.roundToInt

/**
 * How much of a header has been scrolled out of sight, for lists that share one.
 *
 * Set as the lists' nested scroll connection, it goes first when they are scrolled up
 * and comes back once they are at their beginning.
 */
class HeaderState(hidden: Float = 0f) : NestedScrollConnection {
    var hidden by mutableFloatStateOf(hidden)
        private set
    internal var height by mutableIntStateOf(0)

    /** Moves the header by as much of [delta] as it has room for, and returns that. */
    fun move(delta: Float): Float {
        val before = hidden
        hidden = (before - delta).coerceIn(0f, height.toFloat())
        return before - hidden
    }

    override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset =
        if (available.y < 0) Offset(0f, move(available.y)) else Offset.Zero

    override fun onPostScroll(
        consumed: Offset,
        available: Offset,
        source: NestedScrollSource,
    ): Offset = if (available.y > 0) Offset(0f, move(available.y)) else Offset.Zero

    companion object {
        val Saver = Saver<HeaderState, Float>(save = { it.hidden }, restore = { HeaderState(it) })
    }
}

/** The header itself. Dragging it scrolls [list], as if it were the top of it. */
@Composable
fun CollapsingHeader(
    state: HeaderState,
    list: LazyListState,
    content: @Composable () -> Unit,
) {
    val drag = rememberScrollableState { delta ->
        if (delta < 0) {
            val moved = state.move(delta)
            moved - list.dispatchRawDelta(-(delta - moved))
        } else {
            val scrolled = -list.dispatchRawDelta(-delta)
            scrolled + state.move(delta - scrolled)
        }
    }
    Box(
        Modifier
            .clipToBounds()
            .scrollable(drag, Orientation.Vertical)
            .layout { measurable, constraints ->
                val placeable = measurable.measure(constraints)
                state.height = placeable.height
                val hidden = state.hidden.roundToInt().coerceAtMost(placeable.height)
                layout(placeable.width, placeable.height - hidden) {
                    placeable.place(0, -hidden)
                }
            }
    ) { content() }
}
