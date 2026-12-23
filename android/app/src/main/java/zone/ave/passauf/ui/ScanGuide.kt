package zone.ave.passauf.ui

import kotlin.math.roundToInt

/** How much of the frame's width is read at most, whatever the guide happens to show. */
private const val ANALYSIS_WIDTH_FRACTION = 0.975f

/**
 * How much of the read region the drawn box covers.
 *
 * Deliberately well under one. The box is something to aim at, not a promise about
 * where reading stops, so a zone that fills it sits comfortably inside what is
 * actually looked at, with document either side of it.
 *
 * That margin is the point rather than a tolerance for bad aim. A recogniser finds a
 * line, and the breaks between its characters, from the whitespace around the print;
 * a zone crammed edge to edge gives it none, and the first and last characters come
 * back wrong while everything between them reads perfectly.
 */
private const val GUIDE_FILL = 0.78f

/**
 * Where the box to aim with is, which both the drawing and the crop go by.
 *
 * In shares of the frame's width, down as well as across, so that it means the same on
 * the preview and on the larger frames that are read. The box is always in the middle
 * from left to right.
 */
data class ScanGuide(
    val boxWidth: Float,
    /** How far the box's middle is below the frame's middle. */
    val boxDrop: Float,
)

/** A rectangle in whole pixels. */
data class PixelRect(val left: Int, val top: Int, val width: Int, val height: Int)

/**
 * Places the guide so that the outline of the document is in the middle of the picture.
 *
 * The outline keeps clear of the buttons in the top corners. It goes between them if
 * that leaves it larger, as on a phone on its side, and otherwise stays below them,
 * moving down from the middle or shrinking only if there is too little room.
 *
 * @param width of the camera's picture, all of which shows.
 * @param height of the part of the picture that shows.
 * @param buttons how far the buttons reach in from the corners.
 * @param margin to leave above and below the outline.
 */
fun placeGuide(
    shape: DocumentShape,
    width: Float,
    height: Float,
    buttons: Float,
    margin: Float,
): ScanGuide {
    val aspect = shape.documentAspect
    val widest = width * ANALYSIS_WIDTH_FRACTION * GUIDE_FILL / shape.zoneWidthOfDocument
    val betweenButtons = minOf(widest, width - 2 * buttons, (height - 2 * margin) * aspect)
    val belowButtons = minOf(widest, (height - buttons - margin) * aspect)
    val documentWidth = maxOf(betweenButtons, belowButtons, 1f)
    val documentHeight = documentWidth / aspect

    val middle = (height - documentHeight) / 2f
    val top = if (documentWidth <= width - 2 * buttons) middle else maxOf(middle, buttons)

    val boxWidth = documentWidth * shape.zoneWidthOfDocument
    val boxBottom = top + documentHeight * (1f - shape.zoneBottomMargin)
    val boxMiddle = boxBottom - boxWidth / shape.aspect / 2f
    return ScanGuide(boxWidth / width, (boxMiddle - height / 2f) / width)
}

/**
 * The part of an upright frame to read: the box, and some of the document around it.
 */
fun ScanGuide.readRegion(shape: DocumentShape, frameWidth: Int, frameHeight: Int): PixelRect {
    val width = (frameWidth * boxWidth / GUIDE_FILL).roundToInt().coerceIn(1, frameWidth)
    val height = (frameWidth * boxWidth / GUIDE_FILL / shape.aspect).roundToInt()
        .coerceIn(1, frameHeight)
    val middle = frameHeight / 2f + boxDrop * frameWidth
    return PixelRect(
        left = (frameWidth - width) / 2,
        top = (middle - height / 2f).roundToInt().coerceIn(0, frameHeight - height),
        width = width,
        height = height,
    )
}

/**
 * The same rectangle in the camera's own picture, which has to be turned clockwise by
 * [rotation] degrees to be upright.
 */
fun PixelRect.onSensor(rotation: Int, sensorWidth: Int, sensorHeight: Int): PixelRect =
    when (rotation) {
        90 -> PixelRect(top, sensorHeight - left - width, height, width)
        180 -> PixelRect(sensorWidth - left - width, sensorHeight - top - height, width, height)
        270 -> PixelRect(sensorWidth - top - height, left, height, width)
        else -> this
    }
