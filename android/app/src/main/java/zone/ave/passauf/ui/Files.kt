package zone.ave.passauf.ui

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Help
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import java.io.File
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import zone.ave.passauf.FileReport
import zone.ave.passauf.PassaufNative
import zone.ave.passauf.PendingExport

/**
 * Every file that was read, a row each, opening to what it says.
 *
 * One card rather than a card per file: there can be a dozen and more, and most people
 * scroll past them.
 */
@Composable
fun FilesCard(
    files: List<FileReport>,
    filesOnDisk: Boolean,
    onExport: (PendingExport) -> Unit,
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp, bottom = 4.dp)) {
            Text("Files", style = MaterialTheme.typography.titleMedium)
            files.forEachIndexed { index, file ->
                key(file.name) {
                    if (index > 0) {
                        HorizontalDivider()
                    }
                    FileRow(file, filesOnDisk, onExport)
                }
            }
        }
    }
}

@Composable
private fun FileRow(
    file: FileReport,
    filesOnDisk: Boolean,
    onExport: (PendingExport) -> Unit,
) {
    // Saved, because the list throws away whatever scrolls off it, and a file someone
    // opened should still be open when they come back to it.
    var isOpen by rememberSaveable { mutableStateOf(false) }

    Column {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { isOpen = !isOpen }
                .padding(vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            HashIcon(file.hashStatus)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(file.name, style = MaterialTheme.typography.bodyLarge)
                Text(
                    "${file.description} · ${sizeInWords(file.size)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Icon(
                if (isOpen) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = if (isOpen) "Collapse" else "Expand",
            )
        }

        if (!isOpen) {
            return@Column
        }

        hashStatusText(file)?.let { status ->
            Spacer(Modifier.height(12.dp))
            SelectionContainer { Text(status, style = MaterialTheme.typography.bodySmall) }
        }

        val dumped = if (!filesOnDisk) {
            emptyList()
        } else {
            file.dumped.map(::File).filter { it.exists() }
        }

        // Which of the dumped files are pictures is the library's call,
        // not something to infer from a file extension here: a face image
        // whose format the document failed to name is dumped as
        // .image_bin, and guessing by extension hid it.
        val images = remember(file, filesOnDisk) {
            if (!filesOnDisk) {
                emptyList()
            } else {
                file.images.map(::File).filter { it.exists() }
            }
        }
        if (images.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            ImageStrip(images, onExport)
        }

        Spacer(Modifier.height(8.dp))
        DetailRow("File ID", file.fileId)
        file.details.forEach {
            DetailRow(it.label, detailText(it.value))
        }

        if (dumped.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            dumped.forEach { saved ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClickLabel = "Save") { onExport(PendingExport.One(saved)) }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Default.Save, contentDescription = null)
                    Spacer(Modifier.width(12.dp))
                    Text(saved.name, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        // Clear of the line under it.
        Spacer(Modifier.height(12.dp))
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
private fun ImageStrip(files: List<File>, onExport: (PendingExport) -> Unit) {
    val decoded = decodedImages(files)
    var viewing by remember(files) { mutableStateOf<DecodedImage?>(null) }

    viewing?.let { image ->
        ImageViewer(
            image = image.bitmap,
            onSave = {
                viewing = null
                onExport(PendingExport.One(image.file))
            },
            onClose = { viewing = null },
        )
    }

    if (decoded.isEmpty()) {
        Text(
            // Which is what a JPEG 2000 that even our own decoder choked on
            // looks like. The file is still there to be exported.
            "The image could not be decoded, but it was saved.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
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
                    .height(220.dp)
                    // Keep the document's own proportions: a face image is
                    // portrait, a signature is a wide strip.
                    .aspectRatio(bitmap.width.toFloat() / bitmap.height.toFloat())
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .clickable(onClickLabel = "View full screen") { viewing = image },
            )
        }
    }
}

/** A picture, and the file it was decoded from. */
internal data class DecodedImage(val file: File, val bitmap: Bitmap)

/**
 * Decode images off the main thread.
 *
 * A JPEG 2000 face image goes through a software decoder and takes long enough
 * that doing it during composition would stall the frame. The result arrives
 * when it arrives; until then the caller shows its own placeholder.
 *
 * Files that do not decode are left out, so each picture comes with its file: its
 * position here is not its position in [files].
 */
@Composable
internal fun decodedImages(files: List<File>): List<DecodedImage> {
    val decoded by produceState(initialValue = emptyList(), files) {
        value = withContext(Dispatchers.IO) {
            files.mapNotNull { file ->
                runCatching { decodeImage(file) }.getOrNull()?.let { DecodedImage(file, it) }
            }
        }
    }
    return decoded
}


@Composable
private fun HashIcon(status: String) {
    when (status) {
        "matches" -> Icon(
            Icons.Default.CheckCircle,
            contentDescription = "Matches EF.SOD",
            tint = StatusColors.good,
        )
        "mismatch" -> Icon(
            Icons.Default.Cancel,
            contentDescription = "Does not match EF.SOD",
            tint = StatusColors.bad,
        )
        // Not a question mark: nothing about this file is in question. EF.SOD hashes
        // the data groups and none of these is one, so there is no result missing.
        "notApplicable" -> Icon(
            Icons.Default.Description,
            contentDescription = "Not a file EF.SOD covers",
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        else -> Icon(
            Icons.AutoMirrored.Filled.Help,
            contentDescription = "Not covered by EF.SOD",
            tint = StatusColors.unknown,
        )
    }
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
    "matches" -> "Matches its hash in EF.SOD."
    "mismatch" -> "Does NOT match EF.SOD.\nExpected ${file.expectedHash}\nGot      ${file.actualHash}"
    "notApplicable" -> null
    "notCovered" -> "EF.SOD has no hash for this file, so it was not checked."
    else -> "EF.SOD was not read, so this file was not checked."
}

/**
 * Decode an image a document carried, whatever it was encoded as.
 *
 * BitmapFactory first, since it handles JPEG and is hardware-accelerated;
 * passauf's decoder second, for the JPEG 2000 that Android has no support for
 * and that a great many issuers use for DG2.
 */
private fun decodeImage(file: File): Bitmap? {
    if (!file.exists()) {
        return null
    }
    BitmapFactory.decodeFile(file.absolutePath)?.let { return it }
    return PassaufNative.decodeJpeg2000(file.readBytes())
}

/**
 * Where this read's files are, and how to be rid of them.
 *
 * A document's data groups carry the holder's name, date of birth and face,
 * and a face is biometric data. Somebody who has read a document and moved on
 * should not have to guess whether a copy is still sitting on the phone, so
 * the app says plainly what it kept and offers to delete it now.
 */
@Composable
fun StorageCard(filesOnDisk: Boolean, fileCount: Int, onDiscard: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Files on this phone", style = MaterialTheme.typography.titleMedium)

            if (!filesOnDisk) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Default.CheckCircle,
                        contentDescription = null,
                        tint = StatusColors.good,
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(
                        "Deleted. What is still on screen is only in memory, and is gone once you " +
                            "leave.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                return@Column
            }

            Text(
                "$fileCount files are in this app's cache so that you can save them. They are " +
                    "deleted when you read another document or reopen the app. They are never " +
                    "backed up, and they only leave the phone if you save them somewhere else.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(onClick = onDiscard, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.DeleteForever, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Delete them now")
            }
        }
    }
}

