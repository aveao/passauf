package zone.ave.passauf.ui

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.automirrored.filled.Help
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import android.util.Log
import zone.ave.passauf.Exporting
import zone.ave.passauf.PendingExport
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import zone.ave.passauf.CryptographyEntry
import zone.ave.passauf.Detail
import zone.ave.passauf.DocumentDetails
import zone.ave.passauf.ActiveAuthenticationReport
import zone.ave.passauf.DocumentReport
import zone.ave.passauf.FileReport
import zone.ave.passauf.IntegrityReport
import zone.ave.passauf.KeyKind
import zone.ave.passauf.PassaufNative
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/** The form's style too, with the month as a word so it cannot be taken for the day. */
private val LOCAL_DATE: DateTimeFormatter =
    DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG)

private val ISO_DATE = Regex("\\d{4}-\\d{2}-\\d{2}")

/** A detail from the library, which writes any date it could read as YYYY-MM-DD. */
private fun detailText(value: String): String =
    if (ISO_DATE.matches(value)) formatDate(value) ?: value else value

@Composable
fun ResultScreen(
    report: DocumentReport,
    directory: File?,
    keyKind: KeyKind,
    /** Whether the document stopped answering part way through. */
    tagLost: Boolean,
    /** Whether this came out of a saved file rather than off a chip. */
    imported: Boolean,
    filesOnDisk: Boolean,
    /** Whether this read was recorded in detail, which changes what the log holds. */
    detailedLog: Boolean,
    onDone: () -> Unit,
    onRetry: () -> Unit,
    onDiscardFiles: () -> Unit,
    onExport: (PendingExport) -> Unit,
    modifier: Modifier = Modifier,
) {
    val dumped = remember(report, filesOnDisk) { savedFiles(report, filesOnDisk) }

    LazyColumn(
        modifier = modifier.fillMaxWidth(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (!report.ok) {
            item {
                if (imported) {
                    ImportFailureCard(report, onDone)
                } else {
                    FailureCard(report, keyKind, tagLost, onRetry, onDone)
                }
            }
        } else if (imported) {
            item { ImportedCard() }
        }

        report.document?.let { document ->
            item { IdentityCard(document, report.portraits, report) }
        }

        // Straight after what the document says, because it is what to make of it: each
        // file below carries its own hash result, and this says what all of them
        // together do and do not establish.
        if (report.ok) {
            item { ValidationCard(report) }
        }

        // Next to the checks, which send people here for the reasons.
        if (report.warnings.isNotEmpty()) {
            item { WarningsCard(report.warnings) }
        }

        report.document?.let { document ->
            // DG11's name is what the document is headed with, so not again here. The
            // file's own rows further down still have it.
            val personal = document.personalDetails.filterNot {
                it.label == "Full name" && document.heading.startsWith(it.value)
            }
            if (personal.isNotEmpty()) {
                item { DetailsCard("Additional personal details", personal) }
            }
            if (document.documentDetails.isNotEmpty()) {
                item { DetailsCard("Additional document details", document.documentDetails) }
            }
        }

        if (report.cryptography.isNotEmpty()) {
            item(key = "cryptography") { CryptographyCard(report.cryptography) }
        }

        if (report.files.isNotEmpty()) {
            item(key = "files") {
                FilesCard(report.files.filter { it.present }, filesOnDisk, onExport)
            }
        }

        item(key = "log") { LogCard(report.log) }

        // A read that wrote nothing has nothing to report here. The card still appears
        // once files have been deleted, because that is worth confirming.
        if (!filesOnDisk || dumped.isNotEmpty()) {
            item { StorageCard(filesOnDisk, dumped.size, onDiscardFiles) }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (dumped.isNotEmpty()) {
                    Button(
                        onClick = {
                            onExport(everythingIn(report, dumped))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Default.Save, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Save ${dumped.size} files")
                    }
                }
                // Held in memory rather than on disk, so deleting the files leaves it.
                if (report.log.isNotEmpty()) {
                    OutlinedButton(
                        onClick = {
                            onExport(
                                PendingExport.Log(
                                    Exporting.logName(LocalDate.now()),
                                    report.log.joinToString("\n"),
                                )
                            )
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Save the log") }
                    if (detailedLog) {
                        // The ordinary log says what happened. This one has the messages
                        // exchanged with the chip and its public keys, and under BAC the
                        // MRZ details can be guessed offline from those messages. Someone
                        // exports a log precisely when they are about to send it to a
                        // stranger for help.
                        Text(
                            "This log was recorded in detail. It leaves out what the " +
                                "files contain, but it can identify the document, and " +
                                "its details may be worked out from it. Do not send it " +
                                "to anyone.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
                OutlinedButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) {
                    Text("Read another document")
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun FailureCard(
    report: DocumentReport,
    keyKind: KeyKind,
    tagLost: Boolean,
    onRetry: () -> Unit,
    onEdit: () -> Unit,
) {
    // Three different problems wearing the same words. Which one it was decides what
    // there is to do about it, and offering the wrong thing wastes someone's time in a
    // loop: retrying unchanged after a mistyped date fails again, identically.
    val details = when (keyKind) {
        KeyKind.MRZ -> "document number, date of birth and date of expiry"
        KeyKind.CAN -> "CAN"
    }
    // The app knows when the tag threw. passauf knows when the document stopped
    // answering in some way the app never saw, and either one is worth another go.
    val lost = tagLost || report.errorKind == "cardLost"

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
        ),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                when {
                    lost -> "The document moved away"
                    report.errorKind == "authentication" -> "The document refused those details"
                    else -> "Could not read the document"
                },
                style = MaterialTheme.typography.titleMedium,
            )

            when {
                lost -> {
                    Text(
                        "It stopped answering part way through. Reading takes a few seconds " +
                            "and the document has to stay against the phone for all of them.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        "Lay the phone down, put the document flat on top of it, and leave " +
                            "both alone until it finishes. Cases and thick covers shorten the " +
                            "range; so does holding it by hand.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Button(onClick = onRetry, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Default.Refresh, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Try again")
                    }
                    Text(
                        "Keeps the $details you already gave.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                report.errorKind == "authentication" -> {
                    Text(
                        "The chip builds its key from the $details and would not accept the " +
                            "one this made. It cannot say which of them was wrong, only that " +
                            "the result did not match.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        when (keyKind) {
                            KeyKind.MRZ ->
                                "Check them against the rows printed at the bottom of the " +
                                    "document rather than the writing above them, and leave " +
                                    "out the check digits."
                            KeyKind.CAN ->
                                "The CAN is the short number printed on the document itself, " +
                                    "not the document number."
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                    // Deliberately no retry. The same details produce the same key and
                    // the same refusal; the only way forward is to change them.
                    Button(onClick = onEdit, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Default.Edit, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Check the details")
                    }
                }

                else -> {
                    Text(
                        report.error ?: "No reason given.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Button(onClick = onRetry, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Default.Refresh, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Try again")
                    }
                    Text(
                        "Keeps the $details you already gave. Hold the document flat against " +
                            "the back of the phone and keep it still.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
    }
}

/** A saved read that would not open, where there is no document to hold still. */
@Composable
private fun ImportFailureCard(report: DocumentReport, onBack: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
        ),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Could not open the saved read", style = MaterialTheme.typography.titleMedium)
            Text(
                report.error ?: "No reason given.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Button(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                Text("Go back")
            }
        }
    }
}

@Composable
private fun IdentityCard(
    document: DocumentDetails,
    portraits: List<String>,
    report: DocumentReport,
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Portrait(portraits)
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    SelectionContainer {
                        Text(
                            document.heading,
                            style = MaterialTheme.typography.titleLarge,
                        )
                    }
                    document.documentType?.let {
                        Text(it, style = MaterialTheme.typography.bodyMedium)
                    }
                    document.documentNumber?.let {
                        SelectionContainer {
                            Text(
                                it,
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                    ExpiryNote(document.dateOfExpiry)
                }
            }

            HorizontalDivider(Modifier.padding(vertical = 12.dp))

            // Only when it says something the name above does not. That one comes from
            // DG11 where there is one, and the zone's copy is truncated to fit and
            // transliterated into A-Z, so where the two part ways is worth seeing.
            if (!document.mrzName.equals(document.heading, ignoreCase = true)) {
                DetailRow("MRZ full name", document.mrzName)
            }
            DetailRow("Nationality", document.nationality)
            DetailRow("Issuing state", document.issuingState)
            DetailRow("Date of birth", formatDate(document.dateOfBirth))
            DetailRow("Date of expiry", formatDate(document.dateOfExpiry))
            DetailRow("Legal sex marker", document.sex)
            DetailRow("Optional data", document.optionalData)
            DetailRow("MRZ format", document.mrzFormat)
            document.mrzChecksumsValid?.let { valid ->
                DetailRow(
                    "MRZ check digits",
                    if (valid) "All valid" else "Mismatches found",
                    failed = !valid,
                )
            }

            HorizontalDivider(Modifier.padding(vertical = 12.dp))

            // How the chip was opened, at a glance. The checks card below says
            // what it means; this is so it can be read without scrolling.
            DetailRow("Read with", accessSummary(report))
            DetailRow("Data groups", integrityProblem(report.integrity), failed = true)
            DetailRow(
                "Chip Authentication",
                chipAuthenticationSummary(report),
                failed = report.chipAuthentication?.status == "failed",
            )
            DetailRow(
                "Active Authentication",
                activeAuthenticationSummary(report),
                failed = report.activeAuthentication?.status == "failed",
            )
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
private fun Portrait(paths: List<String>) {
    val bitmap = decodedImages(remember(paths) { paths.map(::File) }).firstOrNull()?.bitmap

    Box(
        modifier = Modifier
            .size(width = 96.dp, height = 124.dp)
            .background(
                MaterialTheme.colorScheme.surfaceVariant,
                RoundedCornerShape(8.dp),
            ),
        contentAlignment = Alignment.Center,
    ) {
        when {
            bitmap != null -> Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = "Portrait from the document",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxWidth(),
            )
            // Neither decoder could make sense of any of them. They are all
            // still saved, so the file can be opened elsewhere.
            paths.isNotEmpty() -> Text(
                "Saved,\nbut not\ndisplayable",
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

@Composable
private fun ExpiryNote(dateOfExpiry: String?) {
    val expired = remember(dateOfExpiry) {
        dateOfExpiry?.let {
            runCatching { LocalDate.parse(it).isBefore(LocalDate.now()) }.getOrNull()
        }
    } ?: return

    if (!expired) {
        // Plain, and without a tick: this compares one date with today's. Something
        // green beside the portrait would read as the document having been approved.
        Text(
            "In date",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        return
    }

    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            Icons.Default.Warning,
            contentDescription = null,
            tint = StatusColors.bad,
            modifier = Modifier.size(18.dp),
        )
        Spacer(Modifier.width(6.dp))
        Text("Expired", style = MaterialTheme.typography.bodyMedium, color = StatusColors.bad)
    }
}

/**
 * What the read established about the document, and what it did not.
 *
 * The distinction matters more here than anywhere else in the app: passauf
 * checks that the document agrees with itself, not that a country issued it.
 */
@Composable
private fun ValidationCard(report: DocumentReport) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Checks", style = MaterialTheme.typography.titleMedium)

            report.authentication?.let { authentication ->
                CheckRow(
                    icon = Icons.Default.CheckCircle,
                    tint = StatusColors.good,
                    title = "Authenticated with ${authentication.method}",
                    detail = authentication.algorithm?.let { "Using $it." }
                        ?: if (authentication.paceOffered) {
                            "Basic Access Control, the older scheme, with a session key derived " +
                                "from the MRZ alone. The document also offers PACE, which could " +
                                "not be used. The warnings below say why."
                        } else {
                            "Basic Access Control, the older scheme. The document offered " +
                                "nothing better, so the session key is derived from the MRZ alone."
                        },
                )
            }

            val chip = report.chipAuthentication
            when (chip?.status) {
                "passed" -> CheckRow(
                    icon = Icons.Default.CheckCircle,
                    tint = StatusColors.good,
                    title = "Chip Authentication passed" +
                        (chip.curve?.let { " ($it)" } ?: ""),
                    detail = if (chip.method == "standalone") {
                        "Run on its own, after the files were read. "
                    } else {
                        "Run as part of ${report.authentication?.algorithm ?: "PACE"}. "
                    } + "The chip holds the private key for the key it published in " +
                        "${chip.source ?: "the document"}, so it is not a straight copy of " +
                        "another chip's files. A chip that published a key of its own would " +
                        "pass as well: nothing checks that key was issued, because EF.SOD's " +
                        "signature is not verified.",
                )
                "failed" -> CheckRow(
                    icon = Icons.Default.Cancel,
                    tint = StatusColors.bad,
                    title = "Chip Authentication failed",
                    detail = "The chip did not prove that it holds the private key for a key " +
                        "the document published. The chip may not be genuine.",
                )
                "noKeyAvailable" -> CheckRow(
                    icon = Icons.AutoMirrored.Filled.Help,
                    tint = StatusColors.unknown,
                    title = "Chip Authentication incomplete",
                    detail = "There was no usable key to check the chip against. The " +
                        "warnings below say why.",
                )
                "incomplete" -> CheckRow(
                    icon = Icons.AutoMirrored.Filled.Help,
                    tint = StatusColors.unknown,
                    title = "Chip Authentication incomplete",
                    detail = "The check could not be carried out, so it says nothing about " +
                        "the chip either way. The warnings below say why.",
                )
                else -> if (report.authentication == null) {
                    CheckRow(
                        icon = Icons.AutoMirrored.Filled.Help,
                        tint = StatusColors.unknown,
                        title = "Chip and Active Authentication not available",
                        detail = "They run while the chip is being read, and a saved read " +
                            "holds the files, not that session, so there are no results to show.",
                    )
                } else {
                    CheckRow(
                        icon = Icons.AutoMirrored.Filled.Help,
                        tint = StatusColors.unknown,
                        title = "Chip Authentication not attempted",
                        detail = if (chip?.offered == true) {
                            "The document offers PACE with Chip Authentication Mapping, but " +
                                "this session was set up another way, and it has no key for " +
                                "Chip Authentication on its own."
                        } else {
                            "This document does not offer Chip Authentication, on its own " +
                                "or as part of PACE."
                        },
                    )
                }
            }

            // Without a session there was nothing to run it over, which the row above has
            // just said for both.
            if (report.authentication != null) {
                ActiveAuthenticationRow(report.activeAuthentication)
            }

            val integrity = report.integrity
            when {
                integrity == null || !integrity.securityObjectRead -> CheckRow(
                    icon = Icons.AutoMirrored.Filled.Help,
                    tint = StatusColors.unknown,
                    title = "Data groups unchecked",
                    detail = "EF.SOD could not be read, so there was nothing to check against.",
                )
                integrity.mismatched.isNotEmpty() -> CheckRow(
                    icon = Icons.Default.Cancel,
                    tint = StatusColors.bad,
                    title = "${integrity.mismatched.size} of ${integrity.checked.size} " +
                        "data groups do not match EF.SOD",
                    detail = "Altered, read incorrectly, or an issuer's mistake: " +
                        integrity.mismatched.joinToString(", ") { "DG$it" },
                )
                integrity.checked.isEmpty() -> CheckRow(
                    icon = Icons.AutoMirrored.Filled.Help,
                    tint = StatusColors.unknown,
                    title = "No data group hashes were checked",
                    detail = "Nothing EF.SOD covers was read.",
                )
                integrity.uncovered.isNotEmpty() -> CheckRow(
                    icon = Icons.Default.Warning,
                    tint = StatusColors.bad,
                    title = "EF.SOD does not cover " +
                        integrity.uncovered.joinToString(", ") { "DG$it" },
                    detail = "${integrity.checked.size} data groups match EF.SOD, but " +
                        "these were read and EF.SOD has no hash for them, so nothing vouches " +
                        "for what they say. EF.SOD is meant to cover every data group a " +
                        "document holds; adding one without touching EF.SOD looks like this.",
                )
                else -> CheckRow(
                    icon = Icons.Default.CheckCircle,
                    tint = StatusColors.good,
                    title = "All ${integrity.checked.size} data groups match EF.SOD",
                    detail = "Hashed with ${integrity.hashAlgorithm ?: "the document's digest"}." +
                        if (integrity.unchecked.isEmpty()) {
                            ""
                        } else {
                            " Not read, so not checked: " +
                                integrity.unchecked.joinToString(", ") { "DG$it" } + "."
                        },
                )
            }

            val cardAccess = report.cardAccessCheck
            when (cardAccess?.status) {
                "matches" -> CheckRow(
                    icon = Icons.Default.CheckCircle,
                    tint = StatusColors.good,
                    title = "EF.CardAccess matches ${cardAccess.sources.joinToString(" and ")}",
                    detail = "EF.CardAccess, which PACE options are chosen from, is not signed. " +
                        if (cardAccess.exempt.isEmpty()) {
                            "Every entry in it is repeated in a file that is meant to be " +
                                "signed, and none is missing. That file's signature is not " +
                                "checked either."
                        } else {
                            "Every entry that a file meant to be signed should repeat is " +
                                "there, and none is missing. That file's signature is not " +
                                "checked either." + exemptNote(cardAccess.exempt)
                        },
                )
                "differs" -> CheckRow(
                    icon = Icons.Default.Cancel,
                    tint = StatusColors.bad,
                    title = "EF.CardAccess differs from " +
                        cardAccess.sources.joinToString(" and "),
                    detail = buildString {
                        append(
                            "EF.CardAccess is not signed, so this can mean it was altered, " +
                                "though an issuer's mistake looks the same.",
                        )
                        if (cardAccess.missingFromCardAccess.isNotEmpty()) {
                            append(" Left out of EF.CardAccess: ")
                            append(cardAccess.missingFromCardAccess.joinToString("; "))
                            append(".")
                        }
                        if (cardAccess.unconfirmed.isNotEmpty()) {
                            append(" Not repeated in any file meant to be signed: ")
                            append(cardAccess.unconfirmed.joinToString("; "))
                            append(".")
                        }
                        append(exemptNote(cardAccess.exempt))
                    },
                )
                "noSignedCopy" -> CheckRow(
                    icon = Icons.AutoMirrored.Filled.Help,
                    tint = StatusColors.unknown,
                    title = "EF.CardAccess unchecked",
                    detail = "Neither DG14 nor EF.CardSecurity could be used to check the " +
                        "unsigned list of PACE options against.",
                )
                else -> {}
            }

            HorizontalDivider()

            CheckRow(
                icon = Icons.Default.Warning,
                tint = StatusColors.unknown,
                title = "Not checked: is the document genuine?",
                detail = "EF.SOD's own signature is not verified against a country's signing " +
                    "certificate, so everything above shows the document is internally " +
                    "consistent, not that it was issued by anyone. Certificate chain " +
                    "validation is still to come.",
            )
        }
    }
}

@Composable
private fun ActiveAuthenticationRow(active: ActiveAuthenticationReport?) {
    when (active?.status) {
        "passed" -> CheckRow(
            icon = Icons.Default.CheckCircle,
            tint = StatusColors.good,
            title = "Active Authentication passed" + (active.key?.let { " with $it" } ?: ""),
            detail = "The chip signed a random challenge" +
                (active.hash?.let { ", hashed with $it," } ?: "") +
                " with the private key for the key in DG15, so it is not a straight copy of another chip's files. As with Chip " +
                "Authentication, nothing checks that key was issued.",
        )
        "failed" -> CheckRow(
            icon = Icons.Default.Cancel,
            tint = StatusColors.bad,
            title = "Active Authentication failed",
            detail = "The chip's signature was not made with the key in DG15. The chip may " +
                "not be genuine.",
        )
        "incomplete" -> CheckRow(
            icon = Icons.AutoMirrored.Filled.Help,
            tint = StatusColors.unknown,
            title = "Active Authentication incomplete",
            detail = "The check could not be carried out, so it says nothing about the chip " +
                "either way. The warnings below say why.",
        )
        else -> CheckRow(
            icon = Icons.AutoMirrored.Filled.Help,
            tint = StatusColors.unknown,
            title = "Active Authentication not attempted",
            detail = "This document does not list a key for it.",
        )
    }
}

/** Why some EF.CardAccess entries were left out of the comparison, if any were. */
private fun exemptNote(exempt: List<String>): String =
    if (exempt.isEmpty()) {
        ""
    } else {
        " Not checked, as only privileged terminals can read its signed copy: " +
            exempt.joinToString("; ") + "."
    }

@Composable
private fun CheckRow(icon: ImageVector, tint: Color, title: String, detail: String) {
    // The titles are the results, and enough on their own for a check that went well.
    // One that went badly starts open: what it does and does not mean is the first
    // thing anyone will want to know, and an accusation should not come without it.
    val bad = tint == StatusColors.bad
    var open by rememberSaveable(title) { mutableStateOf(bad) }

    Row(
        verticalAlignment = Alignment.Top,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(
                onClickLabel = if (open) "Hide the explanation" else "Show the explanation",
            ) { open = !open },
    ) {
        Icon(icon, contentDescription = null, tint = tint)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (open) {
                Text(
                    detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        Icon(
            if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun WarningsCard(warnings: List<String>) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Warnings", style = MaterialTheme.typography.titleMedium)
            warnings.forEach { warning ->
                Row(verticalAlignment = Alignment.Top) {
                    Icon(
                        Icons.Default.Warning,
                        contentDescription = null,
                        tint = StatusColors.unknown,
                    )
                    Spacer(Modifier.width(12.dp))
                    SelectionContainer {
                        Text(warning, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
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
private fun StorageCard(filesOnDisk: Boolean, fileCount: Int, onDiscard: () -> Unit) {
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
                        "Deleted. What is still on screen is only held in memory, and goes " +
                            "when you leave.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                return@Column
            }

            Text(
                "$fileCount files are in this app's cache so you can export them. They are " +
                    "deleted when you read the next document or reopen the app, are never " +
                    "backed up, and never leave the phone unless you share them.",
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

/**
 * Which algorithms and key sizes the document relies on, one row per mechanism.
 *
 * Facts only, no verdicts: what counts as strong enough changes, and someone checking
 * whether their document uses a given kind of key needs the kind, not a ruling.
 */
@Composable
private fun CryptographyCard(entries: List<CryptographyEntry>) {
    // Closed to begin with, like the files: it is reference material, and open it
    // pushes the files themselves well down the screen.
    var open by rememberSaveable { mutableStateOf(false) }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { open = !open },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Cryptography",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                    contentDescription = if (open) "Collapse" else "Expand",
                )
            }
            if (!open) {
                return@Column
            }
            entries.forEach { entry ->
                Column {
                    Text(
                        entry.mechanism,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(entry.description, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "From ${entry.source}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun DetailsCard(title: String, details: List<Detail>) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            details.forEach { DetailRow(it.label, detailText(it.value)) }
        }
    }
}

/**
 * Every file that was read, a row each, opening to what it says.
 *
 * One card rather than a card per file: there can be a dozen and more, and most people
 * scroll past them.
 */
@Composable
private fun FilesCard(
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
        DetailRow("File ID", file.fileId, monospaceValue = true)
        file.details.forEach {
            DetailRow(it.label, detailText(it.value), monospaceValue = true)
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
private data class DecodedImage(val file: File, val bitmap: Bitmap)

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
private fun decodedImages(files: List<File>): List<DecodedImage> {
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
    "notCovered" -> "EF.SOD records no hash for this file, so nothing was checked."
    else -> "EF.SOD was not read, so nothing was checked."
}

@Composable
private fun LogCard(log: List<String>) {
    var open by rememberSaveable { mutableStateOf(false) }
    if (log.isEmpty()) {
        return
    }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { open = !open },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    if (log.size == 1) "Log (1 line)" else "Log (${log.size} lines)",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                    contentDescription = if (open) "Collapse" else "Expand",
                )
            }
            if (open) {
                Spacer(Modifier.height(8.dp))
                LogLines(log)
            }
        }
    }
}

/** How tall an open log gets before it scrolls on its own. */
private val LOG_HEIGHT = 400.dp

/** How much of one line is shown. The saved log has the rest. */
private const val LOG_LINE_LENGTH = 1000

/**
 * The log, drawn only where it is being looked at.
 *
 * A detailed one runs to thousands of lines, and laying them all out at once stalls the
 * screen. A list inside a list has to have a height of its own to be allowed that.
 */
@Composable
private fun LogLines(log: List<String>) {
    val style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
    val lines = remember(log) {
        log.map { if (it.length > LOG_LINE_LENGTH) it.take(LOG_LINE_LENGTH) + "…" else it }
    }
    // As wide as the longest line, measured up front. The list only knows the lines it
    // has drawn, so its width would otherwise change while scrolling through it.
    val measurer = rememberTextMeasurer()
    val width = with(LocalDensity.current) {
        remember(lines, style, this) {
            val longest = lines.maxByOrNull { it.length }.orEmpty()
            measurer.measure(longest, style, softWrap = false).size.width.toDp()
        }
    }

    Box(Modifier.horizontalScroll(rememberScrollState())) {
        LazyColumn(Modifier.width(width).heightIn(max = LOG_HEIGHT)) {
            items(lines) { line -> Text(line, style = style, softWrap = false, maxLines = 1) }
        }
    }
}

@Composable
private fun DetailRow(
    label: String,
    value: String?,
    monospaceValue: Boolean = false,
    /** A check that went wrong, which should not look like one that went well. */
    failed: Boolean = false,
) {
    if (value.isNullOrBlank()) {
        return
    }

    // A value with rows of its own cannot share a line with its label. A machine
    // readable zone is forty four characters wide, which is more than the column beside
    // a label leaves, so it would wrap halfway and the rows would stop being rows —
    // which is the whole reason for splitting them up. Under the label at full width it
    // keeps its shape, and scrolls sideways on a narrow screen rather than folding.
    if (value.contains('\n')) {
        Column(Modifier.padding(vertical = 3.dp)) {
            Text(
                label,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(2.dp))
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

    // Lined up on the first line of text, since the label is set smaller than the value.
    Row(Modifier.padding(vertical = 3.dp)) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier
                .width(140.dp)
                .alignByBaseline(),
        )
        // The values one at a time, so that copying one does not take its label along.
        if (failed) {
            Icon(
                Icons.Default.Cancel,
                contentDescription = null,
                tint = StatusColors.bad,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(6.dp))
        }
        SelectionContainer(
            Modifier
                .weight(1f)
                .alignByBaseline()
        ) {
            Text(
                value,
                style = MaterialTheme.typography.bodyMedium,
                color = if (failed) StatusColors.bad else Color.Unspecified,
                fontFamily = if (monospaceValue) FontFamily.Monospace else null,
            )
        }
    }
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

/** The access mode in one line: the scheme, and for PACE the variant that ran. */
private fun accessSummary(report: DocumentReport): String {
    val authentication = report.authentication ?: return "Not kept in a saved read"
    return listOfNotNull(authentication.method, authentication.algorithm).joinToString(" · ")
}

/**
 * What is wrong between the files and EF.SOD, or null when nothing is.
 *
 * Only the trouble: that the rest agree is for the checks card, which has the room to
 * say what agreeing does and does not mean.
 */
internal fun integrityProblem(integrity: IntegrityReport?): String? {
    if (integrity == null || !integrity.securityObjectRead) {
        return null
    }
    val names = { numbers: List<Long> -> numbers.joinToString(", ") { "DG$it" } }
    return listOfNotNull(
        integrity.mismatched.takeIf { it.isNotEmpty() }
            ?.let { "${names(it)} ${if (it.size == 1) "does" else "do"} not match EF.SOD" },
        integrity.uncovered.takeIf { it.isNotEmpty() }
            ?.let { "${names(it)} not covered by EF.SOD" },
    ).joinToString("; ").ifEmpty { null }
}

/** How Chip Authentication went, in a word or two. The checks card has the rest. */
private fun chipAuthenticationSummary(report: DocumentReport): String {
    // A saved read holds the files, not the session, so there is no result to show.
    if (report.authentication == null) {
        return "Not kept in a saved read"
    }
    val chip = report.chipAuthentication ?: return "Not attempted"
    // The usual names for the two ways to run it: on its own, or as part of PACE.
    val method = when (chip.method) {
        "standalone" -> " (CA)"
        "mapping" -> " (CAM)"
        else -> ""
    }
    return when (chip.status) {
        "passed" -> "Passed$method"
        "failed" -> "Failed$method"
        "noKeyAvailable" -> "Ran$method, but there was no usable key to check"
        "incomplete" -> "Could not be completed$method"
        else -> if (chip.offered) "CAM offered, but not used" else "Not offered by this document"
    }
}

/** How Active Authentication went, likewise. */
private fun activeAuthenticationSummary(report: DocumentReport): String {
    if (report.authentication == null) {
        return "Not kept in a saved read"
    }
    val active = report.activeAuthentication ?: return "Not attempted"
    return when (active.status) {
        "passed" -> "Passed"
        "failed" -> "Failed"
        "incomplete" -> "Could not be completed"
        else -> "Not offered by this document"
    }
}

/** ISO dates from the library, shown the way the phone's locale writes them. */
private fun formatDate(isoDate: String?): String? {
    if (isoDate.isNullOrBlank()) {
        return null
    }
    return runCatching { LocalDate.parse(isoDate).format(LOCAL_DATE) }.getOrDefault(isoDate)
}

/**
 * Something waiting for the user to say where it goes.
 *
 * The name travels with the payload because the system picker needs it up front, and
 * because a name like passauf-export-L898-2026-08-05-NEVER-SHARE.zip is doing as much
 * work as anything else here.
 */

/**
 * Says where this came from, because it changes what the rest of the screen means.
 *
 * A read off a chip and a read off a disk look identical once they are on screen, and
 * they are not the same claim. The files could have been edited since; nothing here
 * establishes that a document was ever present, let alone that it was genuine. What the
 * hash check still shows is the same as ever — that the data groups agree with the
 * EF.SOD sitting beside them — because that holds for the files themselves.
 */
@Composable
private fun ImportedCard() {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Opened from a file", style = MaterialTheme.typography.titleMedium)
            Text(
                "These data groups were read from a saved archive, not from a document. " +
                    "Nothing here shows that a chip was present or that it authenticated: " +
                    "that happened wherever this was first read, if it happened at all, and " +
                    "is not something a file can carry.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "The hash check below still means what it always does, because it is about " +
                    "these files: the data groups either agree with the EF.SOD next to them " +
                    "or they do not.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
