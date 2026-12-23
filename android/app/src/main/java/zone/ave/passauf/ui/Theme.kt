package zone.ave.passauf.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import zone.ave.passauf.R

// The same on every phone rather than following the wallpaper: red has to mean that
// something is wrong, and it only stands out against colours known in advance.
private val LightColors = lightColorScheme(
    primary = Color(0xFF48626F),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE8EDEF),
    onPrimaryContainer = Color(0xFF22292C),
    secondary = Color(0xFF48626F),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE8EDEF),
    onSecondaryContainer = Color(0xFF22292C),
    tertiary = Color(0xFF48626F),
    onTertiary = Color.White,
    background = Color(0xFFF6F7F7),
    onBackground = Color(0xFF22292C),
    surface = Color(0xFFF6F7F7),
    onSurface = Color(0xFF22292C),
    surfaceVariant = Color(0xFFE8EDEF),
    onSurfaceVariant = Color(0xFF5D686D),
    surfaceTint = Color(0xFF48626F),
    surfaceBright = Color.White,
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color.White,
    surfaceContainer = Color.White,
    surfaceContainerHigh = Color.White,
    surfaceContainerHighest = Color(0xFFE8EDEF),
    outline = Color(0xFF7C898F),
    outlineVariant = Color(0xFFE0E5E6),
    error = Color(0xFFA5382F),
    onError = Color.White,
    errorContainer = Color(0xFFF6E3E0),
    onErrorContainer = Color(0xFF5E1D17),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFFA8BFCA),
    onPrimary = Color(0xFF182126),
    primaryContainer = Color(0xFF293033),
    onPrimaryContainer = Color(0xFFE3E7E8),
    secondary = Color(0xFFA8BFCA),
    onSecondary = Color(0xFF182126),
    secondaryContainer = Color(0xFF293033),
    onSecondaryContainer = Color(0xFFE3E7E8),
    tertiary = Color(0xFFA8BFCA),
    onTertiary = Color(0xFF182126),
    background = Color(0xFF15181A),
    onBackground = Color(0xFFE3E7E8),
    surface = Color(0xFF15181A),
    onSurface = Color(0xFFE3E7E8),
    surfaceVariant = Color(0xFF293033),
    onSurfaceVariant = Color(0xFFA0ABAF),
    surfaceTint = Color(0xFFA8BFCA),
    surfaceBright = Color(0xFF3A4347),
    surfaceContainerLowest = Color(0xFF1E2325),
    surfaceContainerLow = Color(0xFF1E2325),
    surfaceContainer = Color(0xFF1E2325),
    surfaceContainerHigh = Color(0xFF1E2325),
    surfaceContainerHighest = Color(0xFF293033),
    outline = Color(0xFF758187),
    outlineVariant = Color(0xFF31383B),
    error = Color(0xFFF0A8A0),
    onError = Color(0xFF2A1210),
    errorContainer = Color(0xFF3D2422),
    onErrorContainer = Color(0xFFF6D9D5),
)

@OptIn(ExperimentalTextApi::class)
private fun publicSans(weight: FontWeight) = Font(
    R.font.public_sans,
    weight = weight,
    variationSettings = FontVariation.Settings(FontVariation.weight(weight.weight)),
)

private val PublicSans = FontFamily(
    publicSans(FontWeight.Normal),
    publicSans(FontWeight.Medium),
    publicSans(FontWeight.SemiBold),
)

/** What the codes on a document are printed in, for showing those codes. */
val OcrB = FontFamily(Font(R.font.ocr_b))

private fun style(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) = TextStyle(
    fontFamily = PublicSans,
    fontWeight = weight,
    fontSize = size.sp,
    lineHeight = line.sp,
)

private val Type = Typography(
    headlineSmall = style(22, 29, FontWeight.SemiBold),
    titleLarge = style(19, 25, FontWeight.SemiBold),
    titleMedium = style(16, 22, FontWeight.SemiBold),
    titleSmall = style(14, 20, FontWeight.Medium),
    bodyLarge = style(16, 22),
    bodyMedium = style(15, 22),
    bodySmall = style(14, 20),
    labelLarge = style(15, 20, FontWeight.SemiBold),
    labelMedium = style(13, 18, FontWeight.Medium),
    labelSmall = style(12, 16, FontWeight.Medium),
)

private val Corners = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(16.dp),
)

/** Colours that say "this passed" and "this did not", in both schemes. */
object StatusColors {
    /**
     * Not green. What the app can check is less than whether a document is genuine, and
     * green beside a portrait reads as the document having been approved.
     */
    val good: Color
        @Composable get() = MaterialTheme.colorScheme.primary
    val bad: Color
        @Composable get() = MaterialTheme.colorScheme.error
    val unknown: Color
        @Composable get() = MaterialTheme.colorScheme.onSurfaceVariant
}

@Composable
fun PassaufTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors,
        typography = Type,
        shapes = Corners,
        content = content,
    )
}
