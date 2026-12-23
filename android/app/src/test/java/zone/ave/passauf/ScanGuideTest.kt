package zone.ave.passauf

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import zone.ave.passauf.ui.DocumentShape
import zone.ave.passauf.ui.PixelRect
import zone.ave.passauf.ui.onSensor
import zone.ave.passauf.ui.placeGuide
import zone.ave.passauf.ui.readRegion

class ScanGuideTest {
    private val buttons = 64f
    private val margin = 16f

    /** The outline's left, top, right and bottom in the part of the picture that shows. */
    private fun outline(shape: DocumentShape, width: Float, height: Float): List<Float> {
        val guide = placeGuide(shape, width, height, buttons, margin)
        val box = guide.boxWidth * width
        val across = box / shape.zoneWidthOfDocument
        val down = across / shape.documentAspect
        val bottom = height / 2 + guide.boxDrop * width + box / shape.aspect / 2 +
            down * shape.zoneBottomMargin
        return listOf((width - across) / 2, bottom - down, (width + across) / 2, bottom)
    }

    @Test
    fun the_outline_is_in_the_middle_of_an_upright_phone() {
        for (shape in DocumentShape.entries) {
            val (_, top, _, bottom) = outline(shape, 412f, 570f)
            assertEquals(570f / 2, (top + bottom) / 2, 0.01f)
            assertTrue(top > buttons)
        }
    }

    @Test
    fun the_outline_fits_and_clears_the_buttons_in_any_space() {
        val spaces = listOf(412f to 570f, 360f to 290f, 360f to 180f, 610f to 300f, 1000f to 700f)
        for (shape in DocumentShape.entries) {
            for ((width, height) in spaces) {
                val (left, top, _, bottom) = outline(shape, width, height)
                val where = "$shape in $width by $height"
                assertTrue(where, top >= 0 && bottom <= height)
                assertTrue(where, top >= buttons - 0.01f || left >= buttons - 0.01f)
            }
        }
    }

    @Test
    fun what_is_read_surrounds_the_box() {
        for (shape in DocumentShape.entries) {
            val guide = placeGuide(shape, 412f, 570f, buttons, margin)
            val region = guide.readRegion(shape, 1080, 1920)
            val box = guide.boxWidth * 1080
            val middle = 960 + guide.boxDrop * 1080
            assertTrue(region.width > box)
            assertTrue(region.top < middle - box / shape.aspect / 2)
            assertTrue(region.top + region.height > middle + box / shape.aspect / 2)
        }
    }

    @Test
    fun a_region_is_found_again_on_a_turned_sensor() {
        // Upright, the picture is 100 across and 200 down, or the other way for a half
        // turn. The region is near its top left corner.
        val region = PixelRect(left = 10, top = 20, width = 30, height = 5)
        assertEquals(PixelRect(20, 60, 5, 30), region.onSensor(90, 200, 100))
        assertEquals(PixelRect(175, 10, 5, 30), region.onSensor(270, 200, 100))
        assertEquals(PixelRect(160, 75, 30, 5), region.onSensor(180, 200, 100))
        assertEquals(region, region.onSensor(0, 200, 100))
    }
}
