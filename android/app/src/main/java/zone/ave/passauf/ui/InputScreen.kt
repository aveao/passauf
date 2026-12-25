package zone.ave.passauf.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CalendarMonth
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Image
import androidx.compose.material.icons.outlined.PhotoCamera
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import zone.ave.passauf.AccessForm
import zone.ave.passauf.KeyKind
import zone.ave.passauf.MrzDate
import zone.ave.passauf.PassaufNative
import zone.ave.passauf.checkDigit

private val MRZ_DATE = DateTimeFormatter.ofPattern("yyMMdd").withZone(ZoneOffset.UTC)

/**
 * Where the user says what the document has printed on it.
 *
 * The MRZ fields are the same three BAC has always wanted, and the camera can fill
 * them in rather than have them typed. A CAN is quicker to type but only works on a
 * document that offers PACE.
 */
@Composable
fun InputScreen(
    form: AccessForm,
    onChange: ((AccessForm) -> AccessForm) -> Unit,
    onReady: () -> Unit,
    onScanned: (PassaufNative.ScannedMrz) -> Unit,
    onOpenSaved: (Uri) -> Unit,
    /** Whether the camera is up, which the bar above this screen has to know too. */
    scanning: Boolean,
    onScanningChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val openSaved = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { source -> source?.let(onOpenSaved) }

    if (scanning) {
        BackHandler { onScanningChange(false) }
        ScanMrzScreen(
            // Straight on to the chip. The scanner does not report a zone until every
            // check digit in it has passed, so there is nothing left to confirm.
            onFound = { scanned ->
                onScanningChange(false)
                onScanned(scanned)
            },
            onCancel = { onScanningChange(false) },
            modifier = modifier,
        )
        return
    }

    // At least as tall as the screen, so that what is at the bottom sits at the bottom
    // where there is room, and scrolls with the rest where there is not.
    BoxWithConstraints(
        modifier = modifier
            // The app draws edge to edge, so the keyboard would otherwise cover the
            // lower fields and leave nowhere to scroll them to.
            .imePadding(),
    ) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .heightIn(min = maxHeight)
                .padding(start = PAGE, top = 6.dp, end = PAGE, bottom = 18.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Choice(
                    options = KeyKind.entries,
                    selected = form.kind,
                    label = { if (it == KeyKind.MRZ) "MRZ" else "CAN" },
                    onSelect = { kind -> onChange { it.copy(kind = kind) } },
                )

                when (form.kind) {
                    KeyKind.MRZ -> MrzFields(form, onChange)
                    KeyKind.CAN -> CanField(form, onChange)
                }

                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    MainButton("Read chip", onReady, enabled = form.isComplete)
                    QuietButton(
                        "Scan MRZ with camera",
                        onClick = { onScanningChange(true) },
                        icon = Icons.Outlined.PhotoCamera,
                    )
                }
            }

            Group(Modifier.padding(top = 24.dp)) {
                ToggleRow(
                    "Read pictures",
                    note = "The read is quicker without them",
                    icon = Icons.Outlined.Image,
                    checked = form.readImages,
                    onChange = { checked -> onChange { it.copy(readImages = checked) } },
                )
                GroupDivider()
                GroupRow(
                    "Open a saved read",
                    icon = Icons.Outlined.FolderOpen,
                    onClick = { openSaved.launch(arrayOf("application/zip", "*/*")) },
                )
            }
        }
    }
}

@Composable
private fun MrzFields(form: AccessForm, onChange: ((AccessForm) -> AccessForm) -> Unit) {
    val digit = checkDigit(form.documentNumber.trim())
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        CodeField(
            label = "Document number",
            value = form.documentNumber,
            onValueChange = { value ->
                // Another number is another document, so what the camera saw is no guide.
                onChange { it.copy(documentNumber = value.uppercase(), scanned = null) }
            },
            note = if (digit == null) {
                "As printed, without the check digit"
            } else {
                "The check digit is on the right"
            },
            checkDigit = digit,
            keyboard = KeyboardOptions(
                capitalization = KeyboardCapitalization.Characters,
                imeAction = ImeAction.Next,
            ),
        )

        MrzDateField(
            label = "Date of birth",
            value = form.dateOfBirth,
            date = MrzDate.parseBirth(form.dateOfBirth, form.dateOfExpiry),
            isBirth = true,
            // Down to the earliest that a birth is taken for, which with an expiry in the
            // past is a hundred years before that. The picker refuses a date outside these.
            years = LocalDate.now().year.let { thisYear ->
                val expiry = MrzDate.parseExpiry(form.dateOfExpiry)?.year ?: thisYear
                minOf(thisYear, expiry) - 100..thisYear
            },
            onValueChange = { value -> onChange { it.copy(dateOfBirth = value) } },
        )

        MrzDateField(
            label = "Date of expiry",
            value = form.dateOfExpiry,
            date = MrzDate.parseExpiry(form.dateOfExpiry),
            isBirth = false,
            years = MrzDate.EXPIRY_YEARS,
            onValueChange = { value -> onChange { it.copy(dateOfExpiry = value) } },
        )
    }
}

@Composable
private fun CanField(form: AccessForm, onChange: ((AccessForm) -> AccessForm) -> Unit) {
    CodeField(
        label = "Card Access Number",
        value = form.cardAccessNumber,
        onValueChange = { value ->
            // '0'..'9' rather than isDigit, which also takes other scripts' digits.
            onChange { it.copy(cardAccessNumber = value.filter { char -> char in '0'..'9' }) }
        },
        note = "Usually six digits, on the identity page or on the front or back of a card. It " +
            "only works on documents that offer PACE.",
        keyboard = KeyboardOptions(
            keyboardType = KeyboardType.NumberPassword,
            imeAction = ImeAction.Done,
        ),
    )
}

/**
 * A field for something printed on the document, in the letters it is printed in.
 *
 * The check digit at the end is worked out from what has been typed. The document
 * prints one too, so the two not matching is how a mistyped character shows.
 */
@Composable
private fun CodeField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    note: String,
    keyboard: KeyboardOptions,
    modifier: Modifier = Modifier,
    checkDigit: Char? = null,
    isError: Boolean = false,
    /** What else goes at the end, given a way to type at the end of the field. */
    trailing: @Composable (type: (String) -> Unit) -> Unit = {},
) {
    // Where the cursor is, which has to follow what the field's own buttons type.
    var typed by remember { mutableStateOf(TextFieldValue(value)) }
    val shown = typed.copy(text = value)
    Column {
        Text(
            label,
            style = MaterialTheme.typography.titleSmall,
            // The field below says it to a screen reader, along with what is in it.
            modifier = Modifier
                .padding(bottom = 5.dp)
                .clearAndSetSemantics {},
        )
        OutlinedTextField(
            value = shown,
            onValueChange = { latest ->
                typed = latest
                if (latest.text != value) {
                    onValueChange(latest.text)
                }
            },
            textStyle = MaterialTheme.typography.bodyLarge.copy(
                fontFamily = OcrB,
                fontSize = 18.sp,
            ),
            trailingIcon = {
                // As wide as the field makes room for anyway, so that the digits of all
                // three fields line up.
                Row(
                    modifier = Modifier.widthIn(min = 48.dp),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    trailing { more ->
                        val longer = value + more
                        typed = TextFieldValue(longer, TextRange(longer.length))
                        onValueChange(longer)
                    }
                    // Takes up its room without a digit too, or the buttons beside it would
                    // move from under a finger as the last character is typed.
                    Text(
                        checkDigit?.toString() ?: "0",
                        style = MaterialTheme.typography.bodyLarge,
                        fontFamily = OcrB,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .padding(start = 4.dp, end = 16.dp)
                            .alpha(if (checkDigit == null) 0f else 1f)
                            .clearAndSetSemantics {
                                if (checkDigit != null) {
                                    contentDescription = "Check digit $checkDigit"
                                }
                            },
                    )
                }
            },
            supportingText = { Text(note, style = MaterialTheme.typography.labelMedium) },
            isError = isError,
            singleLine = true,
            shape = MaterialTheme.shapes.small,
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                errorContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
            ),
            keyboardOptions = keyboard,
            modifier = modifier
                .fillMaxWidth()
                .semantics { contentDescription = label },
        )
    }
}

/**
 * A YYMMDD field, typed or picked.
 *
 * The chip wants exactly these six characters, so that is what is stored; the
 * picker is there because typing a date backwards is easy to get wrong. So is the
 * date in words underneath: it is what shows a day and a month swapped.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MrzDateField(
    label: String,
    value: String,
    /** What [value] says, or null while it is not a date. */
    date: MrzDate?,
    isBirth: Boolean,
    /** The years to pick from. */
    years: IntRange,
    onValueChange: (String) -> Unit,
) {
    var pickerOpen by remember { mutableStateOf(false) }
    var focused by remember { mutableStateOf(false) }
    // Half a date is not wrong while it is still being typed.
    val wrong = date == null && (value.length == 6 || (value.isNotEmpty() && !focused))

    CodeField(
        label = label,
        value = value,
        // Not isDigit, which lets through the digits of every other script. Those would
        // go into the key as they are, and the document would refuse it.
        onValueChange = { typed ->
            onValueChange(typed.filter { it in '0'..'9' || (isBirth && it == '<') }.take(6))
        },
        note = when {
            // The key is made from what is printed, and 00 makes another one than << does,
            // with the same check digit.
            date != null && isBirth && '<' !in value && date.day == null ->
                "${date.inWords()}. If it is printed with <, type that instead of 0."
            date != null -> date.inWords()
            wrong -> "Not a valid date. Use YYMMDD, with two digits each for year, month and day."
            else -> "YYMMDD"
        },
        isError = wrong,
        checkDigit = if (date != null) checkDigit(value) else null,
        keyboard = KeyboardOptions(
            keyboardType = KeyboardType.NumberPassword,
            imeAction = ImeAction.Next,
        ),
        trailing = { type ->
            // The number keyboard does not have one.
            if (isBirth) {
                IconButton(onClick = { type("<") }) {
                    Text(
                        "<",
                        style = MaterialTheme.typography.titleLarge,
                        fontFamily = OcrB,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.semantics {
                            contentDescription = "Type <, for a part that is not known"
                        },
                    )
                }
            }
            IconButton(onClick = { pickerOpen = true }) {
                Icon(
                    Icons.Outlined.CalendarMonth,
                    contentDescription = "Pick $label",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }
        },
        modifier = Modifier.onFocusChanged { focused = it.isFocused },
    )

    if (!pickerOpen) {
        return
    }

    val state = rememberDatePickerState(
        // Opens on what is already in the field, if that is a whole date.
        initialSelectedDateMillis = date?.toLocalDate()
            ?.atStartOfDay(ZoneOffset.UTC)?.toInstant()?.toEpochMilli(),
        yearRange = years,
    )
    DatePickerDialog(
        onDismissRequest = { pickerOpen = false },
        confirmButton = {
            TextButton(
                onClick = {
                    state.selectedDateMillis?.let { millis ->
                        onValueChange(MRZ_DATE.format(Instant.ofEpochMilli(millis)))
                    }
                    pickerOpen = false
                },
            ) { Text("Use this date") }
        },
        dismissButton = {
            TextButton(onClick = { pickerOpen = false }) { Text("Cancel") }
        },
    ) {
        DatePicker(state = state, title = { Text("  $label", Modifier.padding(16.dp)) })
    }
}
