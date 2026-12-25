package zone.ave.passauf.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.FileDownload
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import zone.ave.passauf.FileReport
import zone.ave.passauf.HeldFile
import zone.ave.passauf.HeldFiles
import zone.ave.passauf.PassaufNative
import zone.ave.passauf.Exporting
import zone.ave.passauf.PendingExport

/** Every file that was read, each opening a page of its own. */
@Composable
fun FileList(files: List<FileReport>, onOpen: (FileReport) -> Unit) {
    Group {
        files.forEachIndexed { index, file ->
            if (index > 0) {
                GroupDivider()
            }
            GroupRow(
                file.description,
                note = "${file.name} · ${sizeInWords(file.size)}",
                // Only the trouble. That the rest match is for the checks to say.
                problem = when (file.hashStatus) {
                    "mismatch" -> "Does not match its hash"
                    "notCovered" -> "Has no hash in EF.SOD"
                    else -> null
                },
                onClick = { onOpen(file) },
            )
        }
    }
}

/** What one file says, the pictures in it, and what can be saved of it. */
@Composable
fun FileScreen(
    file: FileReport,
    held: HeldFiles,
    /** Null while saving is turned off. */
    onExport: ((PendingExport) -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val saved = remember(file, held) { held.named(file.dumped) }
    // Which of the dumped files are pictures is the library's call, not something to
    // infer from a file extension here: a face image whose format the document failed to
    // name is dumped as .image_bin, and guessing by extension hid it.
    val images = remember(file, held) { held.named(file.images) }
    // The page waits for its pictures, which are at the top of it: everything below would
    // jump down when they arrived.
    val pictures = decodedImages(images)
    if (pictures == null) {
        SlowLoading(modifier)
        return
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(start = PAGE, top = 16.dp, end = PAGE, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        if (images.isNotEmpty()) {
            ImageStrip(pictures, onExport)
        }

        // Above the list for the same reason as a picture: it is what the file holds, and
        // it is too wide to go beside a label. Everything in the list is taken from it.
        val (zones, details) = remember(file) { file.details.partition { ZONE.matches(it.value) } }
        zones.forEach { MachineReadableZone(it.label, it.value) }

        if (details.isNotEmpty()) {
            Column { details.forEach { DetailRow(it.label, detailText(it.value)) } }
            GroupDivider()
        }

        // About the file rather than out of it, so below what it is opened for. What it
        // holds is in the title.
        Column {
            DetailRow("Size", sizeInWords(file.size))
            DetailRow("File ID", file.fileId)
            DetailRow("Hash", hashStatusText(file))
            if (file.hashStatus == "mismatch") {
                Hash("In EF.SOD", file.expectedHash)
                Hash("Of this file", file.actualHash)
            }
        }

        if (saved.isNotEmpty() && onExport != null) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Save from this file",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.semantics { heading() },
                )
                Group {
                    saved.forEachIndexed { index, one ->
                        if (index > 0) {
                            GroupDivider()
                        }
                        SaveRow(one.name, if (one in images) "A picture" else null) {
                            onExport(PendingExport.One(one))
                        }
                        // Only for one that decoded, or there is nothing to convert.
                        if (Exporting.offersPng(one) && pictures.any { it.file == one }) {
                            GroupDivider()
                            SaveRow("${one.nameWithoutExtension}.png", "The same picture, as a PNG") {
                                onExport(PendingExport.AsPng(one))
                            }
                        }
                    }
                }
            }
        }
    }
}

/** Something to save, by name. */
@Composable
private fun SaveRow(name: String, note: String?, onSave: () -> Unit) {
    GroupRow(
        name,
        note = note,
        onClick = onSave,
        trailing = {
            Icon(
                Icons.Outlined.FileDownload,
                contentDescription = "Save",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
        },
    )
}

/** Nothing at first, as most pictures are ready before a spinner could be made out. */
@Composable
private fun SlowLoading(modifier: Modifier = Modifier) {
    var slow by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        delay(400)
        slow = true
    }
    Box(modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        if (slow) {
            CircularProgressIndicator()
        }
    }
}

/** The rows of a machine readable zone, as wide as they are on the document. */
@Composable
private fun MachineReadableZone(label: String, rows: String) {
    val measurer = rememberTextMeasurer()
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            label,
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.semantics { heading() },
        )
        Group {
            SelectionContainer(Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
                BoxWithConstraints(Modifier.fillMaxWidth()) {
                    val style = MaterialTheme.typography.bodyLarge.copy(
                        fontFamily = OcrB,
                        lineHeight = 1.5.em,
                    )
                    // Whatever size makes the rows as wide as the box, up to a limit for a
                    // screen on its side: a row that folds or runs off the edge cannot be
                    // compared with the one that is printed. The phone's text size is left
                    // out, as it enlarges small text more than large and the rows would no
                    // longer fit.
                    val density = LocalDensity.current
                    val unscaled = Density(density.density, fontScale = 1f)
                    val width = constraints.maxWidth
                    val fitted = remember(rows, style, width, unscaled) {
                        fun widthAt(size: TextUnit) = measurer.measure(
                            rows,
                            style.copy(fontSize = size),
                            softWrap = false,
                            density = unscaled,
                        ).size.width

                        val scale = width.toFloat() / widthAt(style.fontSize)
                        var size = minOf(style.fontSize.value * scale, 20f)
                        // Characters are rounded to whole pixels, which over a row can add
                        // up to more than a character, so the size is only an estimate.
                        while (size > 6f && widthAt(size.sp) > width) {
                            size -= 0.2f
                        }
                        size.sp
                    }
                    CompositionLocalProvider(LocalDensity provides unscaled) {
                        Text(
                            rows,
                            style = style,
                            fontSize = fitted,
                            softWrap = false,
                        )
                    }
                }
            }
        }
    }
}

/** A hash over the full width, since it is only of use when all of it can be compared. */
@Composable
private fun Hash(label: String, hash: String?) {
    if (hash.isNullOrBlank()) {
        return
    }
    Column(
        Modifier.padding(vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(VALUE_GAP),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SelectionContainer {
            Text(
                hash,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}

/** A size to read at a glance, in the units a phone's file manager uses. */
internal fun sizeInWords(bytes: Int, locale: Locale = Locale.getDefault()): String =
    if (bytes < 1000) "$bytes bytes" else String.format(locale, "%.1f KB", bytes / 1000.0)

/**
 * The pictures a data group held, side by side and big enough to look at.
 *
 * Tapping one opens it over the whole screen, where it can be saved.
 */
@Composable
private fun ImageStrip(decoded: List<DecodedImage>, onExport: ((PendingExport) -> Unit)?) {
    var viewing by remember(decoded) { mutableStateOf<DecodedImage?>(null) }

    viewing?.let { image ->
        ImageViewer(
            image = image.bitmap,
            onSave = onExport?.let { export ->
                {
                    viewing = null
                    export(PendingExport.One(image.file))
                }
            },
            onClose = { viewing = null },
        )
    }

    if (decoded.isEmpty()) {
        // Which is what a JPEG 2000 that even our own decoder choked on looks like. The
        // file is still there to be exported.
        Note(
            if (onExport == null) {
                "The image could not be decoded."
            } else {
                "The image could not be decoded. You can still save the file."
            },
        )
        return
    }

    Row(
        modifier = Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        decoded.forEachIndexed { index, image ->
            val bitmap = image.bitmap
            Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = "Image ${index + 1} from this data group",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .height(190.dp)
                    // Keep the document's own proportions: a face image is
                    // portrait, a signature is a wide strip.
                    .aspectRatio(bitmap.width.toFloat() / bitmap.height.toFloat())
                    .clip(MaterialTheme.shapes.extraSmall)
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .clickable(onClickLabel = "View full screen") { viewing = image },
            )
        }
    }
}

/** A picture, and the file it was decoded from. */
internal data class DecodedImage(val file: HeldFile, val bitmap: Bitmap)

/**
 * The pictures of one read that have been decoded, and null for those that could not be.
 *
 * So that a page opened again, or one showing a picture that another already has, does
 * not have to wait for it. One is made for each read and goes when the read does.
 */
class DecodedPictures {
    internal val byFile = mutableMapOf<HeldFile, Bitmap?>()
}

val LocalDecodedPictures = compositionLocalOf { DecodedPictures() }

/**
 * Decode images off the main thread. Null until that is done.
 *
 * A JPEG 2000 face image goes through a software decoder and takes long enough
 * that doing it during composition would stall the frame.
 *
 * Files that do not decode are left out, so each picture comes with its file: its
 * position here is not its position in [files].
 */
@Composable
internal fun decodedImages(files: List<HeldFile>): List<DecodedImage>? {
    val known = LocalDecodedPictures.current.byFile
    fun ready(): List<DecodedImage>? =
        if (known.keys.containsAll(files)) {
            files.mapNotNull { file -> known[file]?.let { DecodedImage(file, it) } }
        } else {
            null
        }

    var decoded by remember(known, files) { mutableStateOf(ready()) }
    LaunchedEffect(known, files) {
        if (decoded == null) {
            for (file in files.filterNot(known::containsKey)) {
                known[file] = withContext(Dispatchers.IO) {
                    runCatching { PassaufNative.decodePicture(file) }.getOrNull()
                }
            }
            decoded = ready()
        }
    }
    return decoded
}

/**
 * What the hash check made of this file, or null when there was never one to make.
 *
 * EF.SOD covers the LDS1 data groups; EF.COM, EF.CardAccess, EF.CardSecurity, EF.DIR
 * and EF.SOD itself are outside it by construction. Telling someone nothing was checked
 * there reads as a check that went missing, and sends them looking for a fault that the
 * format says should not exist.
 */
private fun hashStatusText(file: FileReport): String? = when (file.hashStatus) {
    "matches" -> "Matches its hash in EF.SOD"
    "mismatch" -> "Does not match its hash in EF.SOD"
    "notApplicable" -> null
    "notCovered" -> "EF.SOD has no hash for this file, so it was not checked"
    else -> "EF.SOD was not read, so this file was not checked"
}
