package zone.ave.passauf.ui

import android.graphics.BitmapFactory
import android.util.Log
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Remove
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SecondaryTabRow
import androidx.compose.material3.Tab as TabButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.File
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlinx.coroutines.launch
import zone.ave.passauf.CryptographyEntry
import zone.ave.passauf.DocumentReport
import zone.ave.passauf.FileReport
import zone.ave.passauf.PendingExport

/** The form's style too, with the month as a word so it cannot be taken for the day. */
private val LOCAL_DATE: DateTimeFormatter =
    DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG)

private val ISO_DATE = Regex("\\d{4}-\\d{2}-\\d{2}")

/** A detail from the library, which writes any date it could read as YYYY-MM-DD. */
internal fun detailText(value: String): String =
    if (ISO_DATE.matches(value)) formatDate(value) ?: value else value

private enum class Tab { Details, Checks, Files }

@Composable
fun ResultScreen(
    report: DocumentReport,
    filesOnDisk: Boolean,
    onDiscardFiles: () -> Unit,
    /** Null while saving is turned off. */
    onExport: ((PendingExport) -> Unit)?,
    onOpenFile: (FileReport) -> Unit,
    onShowLog: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val pager = rememberPagerState { Tab.entries.size }
    val header = rememberSaveable(saver = HeaderState.Saver) { HeaderState() }
    val lists = Tab.entries.map { rememberLazyListState() }
    val scope = rememberCoroutineScope()
    val checks = remember(report) { checks(report) }
    val saved = remember(report, filesOnDisk) { savedFiles(report, filesOnDisk) }
    val show = { chosen: Tab ->
        scope.launch { pager.animateScrollToPage(chosen.ordinal) }
        Unit
    }

    Column(modifier.fillMaxSize()) {
        CollapsingHeader(header, lists[pager.currentPage]) {
            Holder(report, filesOnDisk, onExport)
        }
        Tabs(
            Tab.entries[pager.currentPage],
            failures = checks.count { it.outcome == Outcome.Failed },
            onSelect = show,
        )
        HorizontalPager(
            state = pager,
            modifier = Modifier.weight(1f).fillMaxWidth().nestedScroll(header),
        ) { page ->
            val tab = Tab.entries[page]
            Column(Modifier.fillMaxSize()) {
                LazyColumn(
                    state = lists[page],
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    contentPadding = PaddingValues(bottom = 20.dp),
                ) {
                    when (tab) {
                        Tab.Details -> details(report, onShowChecks = { show(Tab.Checks) })
                        Tab.Checks -> checks(report, checks)
                        Tab.Files -> files(report, filesOnDisk, onOpenFile, onShowLog)
                    }
                }
                if (tab == Tab.Files && saved.isNotEmpty()) {
                    FileActions(
                        onDiscardFiles,
                        onSaveAll = onExport?.let { { it(everythingIn(report, saved)) } },
                    )
                }
            }
        }
    }
}

private fun LazyListScope.part(key: String, content: @Composable () -> Unit) = item(key = key) {
    Box(Modifier.padding(start = PAGE, top = 16.dp, end = PAGE)) { content() }
}

@Composable
private fun Tabs(selected: Tab, failures: Int, onSelect: (Tab) -> Unit) {
    SecondaryTabRow(
        selectedTabIndex = selected.ordinal,
        containerColor = MaterialTheme.colorScheme.background,
        contentColor = MaterialTheme.colorScheme.onBackground,
    ) {
        Tab.entries.forEach { tab ->
            TabButton(
                selected = tab == selected,
                onClick = { onSelect(tab) },
                selectedContentColor = MaterialTheme.colorScheme.onBackground,
                unselectedContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            ) {
                Row(
                    modifier = Modifier.heightIn(min = 48.dp).padding(horizontal = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        tab.name,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = if (tab == selected) FontWeight.SemiBold else null,
                    )
                    if (tab == Tab.Checks && failures > 0) {
                        // Material's badge has a fixed height, which large text outgrows.
                        Text(
                            failures.toString(),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onError,
                            modifier = Modifier
                                .padding(start = 6.dp)
                                .background(StatusColors.bad, CircleShape)
                                .padding(horizontal = 6.dp, vertical = 1.dp)
                                .semantics { contentDescription = "$failures failed" },
                        )
                    }
                }
            }
        }
    }
}

/** Who the document says it belongs to, above all three tabs. */
@Composable
private fun Holder(
    report: DocumentReport,
    filesOnDisk: Boolean,
    onExport: ((PendingExport) -> Unit)?,
) {
    val document = report.document ?: return
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = PAGE, top = 4.dp, end = PAGE, bottom = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Portrait(report.portraits, filesOnDisk, onExport)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            SelectionContainer {
                Text(document.heading, style = MaterialTheme.typography.titleLarge)
            }
            document.documentNumber?.let {
                SelectionContainer {
                    Text(it, style = MaterialTheme.typography.bodyLarge, fontFamily = OcrB)
                }
            }
            document.documentType?.let {
                Text(it, style = MaterialTheme.typography.bodyMedium)
            }
            Expiry(document.dateOfExpiry)
        }
    }
}

/**
 * The holder's portrait, from the first image that decodes.
 *
 * DG2 comes first in the list because it is the one a border check would use,
 * DG5's printed portrait after it. Each is tried with BitmapFactory first,
 * which is hardware-accelerated and covers the JPEG half of documents, then
 * with passauf's own decoder, which covers the JPEG 2000 half that Android
 * has no support for.
 */
@Composable
private fun Portrait(
    paths: List<String>,
    filesOnDisk: Boolean,
    onExport: ((PendingExport) -> Unit)?,
) {
    val images = decodedImages(remember(paths) { paths.map(::File) })
    val image = images?.firstOrNull()
    val bitmap = image?.bitmap
    var viewing by remember(paths) { mutableStateOf(false) }
    if (viewing && image != null) {
        ImageViewer(
            image = image.bitmap,
            // The picture outlives its file, which can be deleted while it is on screen.
            onSave = if (filesOnDisk && onExport != null) {
                {
                    viewing = false
                    onExport(PendingExport.One(image.file))
                }
            } else {
                null
            },
            onClose = { viewing = false },
        )
    }

    Box(
        modifier = Modifier
            .size(width = 76.dp, height = 98.dp)
            .clip(MaterialTheme.shapes.extraSmall)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .then(
                if (bitmap == null) {
                    Modifier
                } else {
                    Modifier.clickable(onClickLabel = "View full screen") { viewing = true }
                }
            ),
        contentAlignment = Alignment.Center,
    ) {
        when {
            bitmap != null -> Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = "Portrait from the document",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
            // Still being decoded, which is no reason to say that it cannot be.
            images == null -> Unit
            // Neither decoder could make sense of any of them. The file can still be saved
            // and opened elsewhere, unless it was deleted.
            paths.isNotEmpty() -> Text(
                if (filesOnDisk) "Portrait\ncannot be\nshown" else "Deleted",
                style = MaterialTheme.typography.labelSmall,
                textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            else -> Text(
                "No\nportrait",
                style = MaterialTheme.typography.labelSmall,
                textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * The date and nothing more, unless it has passed.
 *
 * No tick for one still to come: this compares a date with today's, and anything
 * approving beside the portrait would read as the document having been checked.
 */
@Composable
private fun Expiry(dateOfExpiry: String?) {
    val date = formatDate(dateOfExpiry) ?: return
    val expired = remember(dateOfExpiry) {
        runCatching { LocalDate.parse(dateOfExpiry).isBefore(LocalDate.now()) }.getOrDefault(false)
    }
    Text(
        if (expired) "Expired $date" else "Expires $date",
        style = MaterialTheme.typography.bodySmall,
        fontWeight = if (expired) FontWeight.SemiBold else null,
        color = if (expired) StatusColors.bad else MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

private fun LazyListScope.details(report: DocumentReport, onShowChecks: () -> Unit) {
    part("summary") {
        Group(Modifier.clickable(onClickLabel = "Show the checks", onClick = onShowChecks)) {
            summary(report).forEachIndexed { index, line ->
                if (index > 0) {
                    GroupDivider()
                }
                CheckLine(line, Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
            }
        }
    }

    val document = report.document ?: return
    part("details") {
        Column {
            // Only when it says something the name at the top does not. That one comes from
            // DG11 where there is one, and the zone's copy is truncated to fit and
            // transliterated into A-Z, so where the two part ways is worth seeing.
            if (!document.mrzName.equals(document.heading, ignoreCase = true)) {
                DetailRow("MRZ full name", document.mrzName)
            }
            DetailRow("Nationality", document.nationality)
            DetailRow("Date of birth", formatDate(document.dateOfBirth))
            DetailRow("Legal sex marker", document.sex)
            // DG11's name is what the document is headed with, so not again here. The
            // file's own page still has it.
            document.personalDetails
                .filterNot { it.label == "Full name" && document.heading.startsWith(it.value) }
                .forEach { DetailRow(it.label, detailText(it.value)) }
            document.documentDetails.forEach { DetailRow(it.label, detailText(it.value)) }
            DetailRow("Document type", document.documentType)
            DetailRow("Issuing state", document.issuingState)
            DetailRow("Optional data", document.optionalData)
            DetailRow("MRZ format", document.mrzFormat)
        }
    }
}

private fun LazyListScope.checks(report: DocumentReport, checks: List<Check>) {
    part("checks") {
        // The first starts open: something that went wrong, or else what was never checked.
        val failed = checks.any { it.outcome == Outcome.Failed }
        Group {
            checks.forEachIndexed { index, check ->
                if (index > 0) {
                    GroupDivider()
                }
                key(check.topic) {
                    CheckRow(
                        check,
                        startsOpen = check.outcome == Outcome.Failed ||
                            (check.topic == Topic.Issuer && !failed),
                    )
                }
            }
        }
    }

    // Right under the checks, which send people here for the reasons.
    if (report.warnings.isNotEmpty()) {
        part("warnings") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Heading("Warnings")
                Group {
                    report.warnings.forEachIndexed { index, warning ->
                        if (index > 0) {
                            GroupDivider()
                        }
                        SelectionContainer(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                            Text(warning, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }

    if (report.cryptography.isNotEmpty()) {
        part("cryptography") { Cryptography(report.cryptography) }
    }
}

@Composable
private fun Heading(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.semantics { heading() },
    )
}

/** An outcome's icon, title and note. */
@Composable
private fun CheckLine(check: Check, modifier: Modifier = Modifier) {
    val bad = check.outcome == Outcome.Failed
    Row(modifier.fillMaxWidth()) {
        Icon(
            when (check.outcome) {
                Outcome.Passed -> Icons.Default.Check
                Outcome.Failed -> Icons.Default.Close
                Outcome.Unknown -> Icons.Default.Remove
            },
            contentDescription = when (check.outcome) {
                Outcome.Passed -> "Passed"
                Outcome.Failed -> "Failed"
                Outcome.Unknown -> "No result"
            },
            tint = when (check.outcome) {
                Outcome.Passed -> StatusColors.good
                Outcome.Failed -> StatusColors.bad
                Outcome.Unknown -> StatusColors.unknown
            },
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(12.dp))
        Column(verticalArrangement = Arrangement.spacedBy(NOTE_GAP)) {
            Text(
                check.title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = if (bad) FontWeight.SemiBold else null,
                color = if (bad) StatusColors.bad else Color.Unspecified,
            )
            Text(
                check.note,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** A row that opens to show more under it. */
@Composable
private fun OpeningRow(
    startsOpen: Boolean,
    header: @Composable () -> Unit,
    content: @Composable () -> Unit,
) {
    var open by rememberSaveable { mutableStateOf(startsOpen) }
    Column {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(
                    onClickLabel = if (open) "Show less" else "Show more",
                ) { open = !open }
                .heightIn(min = 58.dp)
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.weight(1f)) { header() }
            Spacer(Modifier.width(8.dp))
            Icon(
                if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
        }
        if (open) {
            content()
        }
    }
}

@Composable
private fun CheckRow(check: Check, startsOpen: Boolean) {
    OpeningRow(startsOpen, header = { CheckLine(check) }) {
        SelectionContainer(Modifier.padding(start = 48.dp, end = 16.dp, bottom = 14.dp)) {
            Text(
                check.detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * Which algorithms and key sizes the document relies on, one row per mechanism.
 *
 * Facts only, no verdicts: what counts as strong enough changes, and someone checking
 * whether their document uses a given kind of key needs the kind, not a ruling.
 */
@Composable
private fun Cryptography(entries: List<CryptographyEntry>) {
    Group {
        OpeningRow(
            startsOpen = false,
            header = {
                Column(verticalArrangement = Arrangement.spacedBy(NOTE_GAP)) {
                    Text("Cryptography", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        "What the document says it uses",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            },
        ) {
            Column(
                modifier = Modifier.padding(start = 16.dp, top = 8.dp, end = 16.dp, bottom = 14.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp),
            ) {
                entries.forEach { entry ->
                    Column(verticalArrangement = Arrangement.spacedBy(VALUE_GAP)) {
                        Text(
                            "${entry.mechanism}, from ${entry.source}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        SelectionContainer {
                            Text(entry.description, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }
        }
    }
}

private fun LazyListScope.files(
    report: DocumentReport,
    filesOnDisk: Boolean,
    onOpenFile: (FileReport) -> Unit,
    onShowLog: () -> Unit,
) {
    val present = report.files.filter { it.present }
    if (present.isNotEmpty()) {
        part("files") { FileList(present, onOpenFile) }
    }
    if (report.log.isNotEmpty()) {
        part("log") {
            Group { GroupRow("Log", note = lineCount(report.log.size), onClick = onShowLog) }
        }
    }
    // A read that wrote nothing has nothing to say here. It still says so once files have
    // been deleted, because that is worth confirming.
    if (!filesOnDisk || savedFiles(report, filesOnDisk).isNotEmpty()) {
        part("storage") {
            Note(
                if (filesOnDisk) {
                    "These files are only in this app's cache, and are never backed up. They " +
                        "are deleted when you read another document or reopen the app."
                } else {
                    "The files were deleted. What is still on screen is only in memory, and is " +
                        "gone once you leave."
                },
            )
        }
    }
}

/**
 * Deleting or saving the files, always in reach while looking at them.
 *
 * They carry the holder's name, date of birth and face. Somebody who has read a document
 * and moved on should not have to guess whether a copy is still sitting on the phone.
 */
@Composable
private fun FileActions(onDiscard: () -> Unit, onSaveAll: (() -> Unit)?) {
    Column {
        GroupDivider()
        Row(
            modifier = Modifier.padding(start = PAGE, top = 12.dp, end = PAGE, bottom = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            QuietButton("Delete now", onDiscard, Modifier.weight(1f))
            if (onSaveAll != null) {
                MainButton("Save all", onSaveAll, Modifier.weight(1f))
            }
        }
    }
}

/** A code as documents print them: capitals and digits, with nothing between them. */
private val CODE = Regex("(?=.*[0-9])[A-Z0-9<]{5,}")

/** The rows of a machine readable zone. */
internal val ZONE = Regex("[A-Z0-9<]+(\n[A-Z0-9<]+)+")

/** A hash or a key, written out in hexadecimal. */
private val HEX = Regex("[0-9a-f]{16,}")

@Composable
internal fun DetailRow(label: String, value: String?) {
    if (value.isNullOrBlank()) {
        return
    }

    // A value with rows of its own cannot share a line with its label: the column beside
    // one is too narrow, and rows that fold stop being rows. Under the label they keep
    // their shape, and scroll sideways on a narrow screen.
    if (value.contains('\n')) {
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
                    value,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    // Rows keep their own length; the row of characters is the unit here,
                    // and letting it fold would undo the point.
                    softWrap = false,
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                )
            }
        }
        return
    }

    // With the largest text a label no longer fits beside its value without breaking in
    // the middle of a word.
    if (LocalDensity.current.fontScale > 1.6f) {
        Column(
            Modifier.padding(vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(NOTE_GAP),
        ) {
            Text(
                label,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            SelectionContainer {
                DetailValue(value)
            }
        }
        return
    }

    // Lined up on the first line of text, since the label is set smaller than the value.
    // The label's share rather than a width of its own, so that large text squeezes both.
    Row(
        modifier = Modifier.padding(vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier
                .weight(0.36f)
                .alignByBaseline(),
        )
        // The values one at a time, so that copying one does not take its label along.
        SelectionContainer(
            Modifier
                .weight(0.64f)
                .alignByBaseline()
        ) {
            DetailValue(value)
        }
    }
}

@Composable
private fun DetailValue(value: String) {
    // Every character of a hash as wide as the next, so that two can be compared by eye.
    // Set smaller, as such letters are wider.
    val isHex = HEX.matches(value)
    Text(
        value,
        style = if (isHex) {
            MaterialTheme.typography.bodySmall
        } else {
            MaterialTheme.typography.bodyLarge
        },
        fontFamily = when {
            CODE.matches(value) -> OcrB
            isHex -> FontFamily.Monospace
            else -> null
        },
    )
}

/** ISO dates from the library, shown the way the phone's locale writes them. */
private fun formatDate(isoDate: String?): String? {
    if (isoDate.isNullOrBlank()) {
        return null
    }
    return runCatching { LocalDate.parse(isoDate).format(LOCAL_DATE) }.getOrDefault(isoDate)
}

