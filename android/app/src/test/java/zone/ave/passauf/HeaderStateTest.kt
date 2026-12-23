package zone.ave.passauf

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import org.junit.Assert.assertEquals
import org.junit.Test
import zone.ave.passauf.ui.HeaderState

class HeaderStateTest {
    private val finger = NestedScrollSource.UserInput
    private val header = HeaderState().apply { height = 100 }

    @Test
    fun it_goes_before_the_list_scrolls_and_takes_no_more_than_its_height() {
        assertEquals(Offset(0f, -60f), header.onPreScroll(Offset(0f, -60f), finger))
        assertEquals(Offset(0f, -40f), header.onPreScroll(Offset(0f, -60f), finger))
        assertEquals(100f, header.hidden, 0f)
    }

    @Test
    fun it_comes_back_only_with_what_the_list_leaves() {
        header.onPreScroll(Offset(0f, -100f), finger)
        assertEquals(Offset.Zero, header.onPreScroll(Offset(0f, 30f), finger))
        assertEquals(Offset(0f, 30f), header.onPostScroll(Offset.Zero, Offset(0f, 30f), finger))
        assertEquals(70f, header.hidden, 0f)
    }

    @Test
    fun swiping_sideways_leaves_it_alone() {
        assertEquals(Offset.Zero, header.onPreScroll(Offset(-50f, 0f), finger))
        assertEquals(0f, header.hidden, 0f)
    }
}
