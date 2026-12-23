package zone.ave.passauf.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import zone.ave.passauf.DocumentKind

private class PictureColors(
    val cover: Color,
    val mark: Color,
    val paper: Color,
    val soft: Color,
    val edge: Color,
    val ground: Color,
    val text: TextStyle,
)

/**
 * A document lying sideways behind a phone, which is how to hold the two together.
 *
 * Everything is to the same scale, 1.7 units to the millimetre: a phone of 72 by 153, a
 * closed passport of 88 by 125 and a card of 85.6 by 54.
 */
@Composable
fun DocumentPicture(kind: DocumentKind, modifier: Modifier = Modifier) {
    val dark = isSystemInDarkTheme()
    val scheme = MaterialTheme.colorScheme
    val colors = PictureColors(
        cover = if (dark) Color(0xFF3B4E58) else scheme.primary,
        mark = if (dark) Color(0xFFC9D6DC) else scheme.secondaryContainer,
        paper = scheme.surfaceContainerLow,
        soft = scheme.secondaryContainer,
        edge = scheme.outline,
        ground = scheme.background,
        text = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
    )
    val measurer = rememberTextMeasurer()
    val width = if (kind == DocumentKind.Card) 223 else 265

    Canvas(modifier.size(width.dp, 276.dp)) {
        // Drawn in units of a dp from here on.
        scale(density, pivot = Offset.Zero) {
            when (kind) {
                DocumentKind.Passport -> {
                    passport(colors, measurer)
                    phone(colors, left = 137f)
                }
                DocumentKind.Card -> {
                    card(colors, measurer)
                    phone(colors, left = 95f)
                }
            }
        }
    }
}

/** Letters belonging to the drawing, so the phone's text size does not apply to them. */
private fun DrawScope.lettering(
    measurer: TextMeasurer,
    text: String,
    style: TextStyle,
    size: Float,
    at: Offset,
    centred: Boolean,
) {
    val laid = measurer.measure(
        text,
        style.copy(fontSize = size.sp, lineHeight = size.sp, letterSpacing = (size * 0.08f).sp),
        softWrap = false,
        density = Density(1f, fontScale = 1f),
    )
    val left = if (centred) at.x - laid.size.width / 2f else at.x
    drawText(laid, topLeft = Offset(left, at.y - laid.size.height / 2f))
}

private fun DrawScope.passport(colors: PictureColors, measurer: TextMeasurer) {
    // The cover is 212 by 150 on its side. What shows of it is the first 128.
    drawRoundRect(colors.cover, Offset(4f, 63f), Size(212f, 150f), CornerRadius(8f))
    drawLine(
        colors.mark.copy(alpha = 0.35f), Offset(4f, 202f), Offset(216f, 202f), strokeWidth = 1.5f,
    )
    rotate(-90f, pivot = Offset(31f, 138f)) {
        lettering(
            measurer, "PASSPORT", colors.text.copy(color = colors.mark), 14f, Offset(31f, 138f),
            centred = true,
        )
    }
    // A globe, so that it is not any one country's.
    val centre = Offset(84f, 138f)
    val line = Stroke(2f, cap = StrokeCap.Round)
    drawCircle(colors.mark, 27f, centre, style = line)
    drawOval(colors.mark, centre - Offset(27f, 11f), Size(54f, 22f), style = line)
    for ((x, reach) in listOf(-14f to 23f, 0f to 27f, 14f to 23f)) {
        drawLine(
            colors.mark, centre + Offset(x, -reach), centre + Offset(x, reach), 2f, StrokeCap.Round,
        )
    }
}

private fun DrawScope.card(colors: PictureColors, measurer: TextMeasurer) {
    val corner = CornerRadius(6f)
    val at = Offset(4f, 92f)
    val size = Size(146f, 92f)
    drawRoundRect(colors.soft, at, size, corner)
    clipRect(top = 92f, bottom = 113f) { drawRoundRect(colors.cover, at, size, corner) }
    drawRoundRect(colors.edge, at, size, corner, style = Stroke(2f))
    lettering(
        measurer, "ID CARD", colors.text.copy(color = colors.mark), 11f, Offset(14f, 103.5f),
        centred = false,
    )
    drawRoundRect(colors.paper, Offset(14f, 122f), Size(38f, 50f), CornerRadius(3f))
    drawCircle(colors.edge, 8f, Offset(33f, 140f))
    clipRect(bottom = 172f) { drawOval(colors.edge, Offset(18f, 154f), Size(30f, 36f)) }
    for (y in listOf(127f, 139f, 151f, 163f)) {
        drawLine(
            colors.edge.copy(alpha = 0.6f), Offset(61f, y), Offset(111f, y), 3f, StrokeCap.Round,
        )
    }
}

private fun DrawScope.phone(colors: PictureColors, left: Float) {
    val at = Offset(left, 8f)
    val size = Size(122f, 260f)
    val corner = CornerRadius(19f)
    // A gap around it, so that it stands clear of what it lies on.
    drawRoundRect(colors.ground, at, size, corner, style = Stroke(10f))
    drawRoundRect(colors.paper, at, size, corner)
    drawRoundRect(colors.edge, at, size, corner, style = Stroke(2.5f))
    drawCircle(colors.edge, 3f, Offset(left + 61f, 24f))
    drawLine(
        colors.edge, Offset(left + 44f, 257f), Offset(left + 78f, 257f), 2.5f, StrokeCap.Round,
    )
}
