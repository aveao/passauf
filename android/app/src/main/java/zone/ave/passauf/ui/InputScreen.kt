package zone.ave.passauf.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.filled.FolderOpen
import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CalendarMonth
import androidx.compose.material.icons.filled.PhotoCamera
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Card
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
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
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import zone.ave.passauf.AccessForm
import zone.ave.passauf.KeyKind
import zone.ave.passauf.MrzDate
import zone.ave.passauf.PassaufNative
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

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

    Column(
        modifier = modifier
            // The app draws edge to edge, so the keyboard would otherwise cover the
            // lower fields and leave nowhere to scroll them to.
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                "What is printed on the document?",
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.weight(1f),
            )
            // The details stay for the next read of the same document. This is for when
            // the next one belongs to somebody else.
            if (form.hasDetails) {
                TextButton(onClick = { onChange { it.withoutDetails() } }) { Text("Clear") }
            }
        }

        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            KeyKind.entries.forEachIndexed { index, kind ->
                SegmentedButton(
                    selected = form.kind == kind,
                    onClick = { onChange { it.copy(kind = kind) } },
                    shape = SegmentedButtonDefaults.itemShape(index, KeyKind.entries.size),
                ) {
                    // Short enough to stay on one line with large text, where a second
                    // one makes this half of the switch taller than the other.
                    Text(if (kind == KeyKind.MRZ) "MRZ" else "CAN")
                }
            }
        }

        if (form.kind == KeyKind.MRZ) {
            OutlinedButton(
                onClick = { onScanningChange(true) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.PhotoCamera, contentDescription = null)
                Spacer(Modifier.padding(horizontal = 4.dp))
                Text("Scan with camera")
            }
        }

        when (form.kind) {
            KeyKind.MRZ -> MrzFields(form, onChange)
            KeyKind.CAN -> CanField(form, onChange)
        }

        Card {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Read images", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        "Includes the portrait and other pictures. They are much larger than the " +
                            "other files, so the read is noticeably quicker without them.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.padding(horizontal = 8.dp))
                Switch(
                    checked = form.readImages,
                    onCheckedChange = { checked -> onChange { it.copy(readImages = checked) } },
                )
            }
        }

        Button(
            onClick = onReady,
            enabled = form.isComplete,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Read chip")
        }

        OutlinedButton(
            onClick = { openSaved.launch(arrayOf("application/zip", "*/*")) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Icon(Icons.Filled.FolderOpen, contentDescription = null)
            Spacer(Modifier.padding(horizontal = 4.dp))
            Text("Open a saved read")
        }

        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun MrzFields(form: AccessForm, onChange: ((AccessForm) -> AccessForm) -> Unit) {
    OutlinedTextField(
        value = form.documentNumber,
        onValueChange = { value -> onChange { it.copy(documentNumber = value.uppercase()) } },
        label = { Text("Document number") },
        supportingText = { Text("As printed, without the check digit") },
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.Characters,
            imeAction = ImeAction.Next,
        ),
        modifier = Modifier.fillMaxWidth(),
    )

    MrzDateField(
        label = "Date of birth",
        value = form.dateOfBirth,
        isBirth = true,
        onValueChange = { value -> onChange { it.copy(dateOfBirth = value) } },
    )

    MrzDateField(
        label = "Date of expiry",
        value = form.dateOfExpiry,
        isBirth = false,
        onValueChange = { value -> onChange { it.copy(dateOfExpiry = value) } },
    )
}

@Composable
private fun CanField(form: AccessForm, onChange: ((AccessForm) -> AccessForm) -> Unit) {
    OutlinedTextField(
        value = form.cardAccessNumber,
        onValueChange = { value ->
            // '0'..'9' rather than isDigit, which also takes other scripts' digits.
            onChange { it.copy(cardAccessNumber = value.filter { char -> char in '0'..'9' }) }
        },
        label = { Text("Card Access Number") },
        supportingText = {
            Text(
                "Usually six digits. On the identity page, on the back of a card, or " +
                    "sometimes on the page after. It only works on documents that offer " +
                    "PACE; for an older one, use the MRZ details instead."
            )
        },
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.NumberPassword,
            imeAction = ImeAction.Done,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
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
    isBirth: Boolean,
    onValueChange: (String) -> Unit,
) {
    var pickerOpen by remember { mutableStateOf(false) }
    var focused by remember { mutableStateOf(false) }
    val date = remember(value, isBirth) { MrzDate.parse(value, isBirth) }
    // Half a date is not wrong while it is still being typed.
    val wrong = date == null && (value.length == 6 || (value.isNotEmpty() && !focused))

    OutlinedTextField(
        value = value,
        // Not isDigit, which lets through the digits of every other script. Those would
        // go into the key as they are, and the document would refuse it.
        onValueChange = { typed -> onValueChange(typed.filter { it in '0'..'9' }.take(6)) },
        label = { Text(label) },
        supportingText = {
            Text(
                when {
                    date != null -> date.inWords()
                    wrong -> "Not a valid date. Use YYMMDD, with two digits each for year, month " +
                        "and day."
                    else -> "YYMMDD"
                }
            )
        },
        isError = wrong,
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.NumberPassword,
            imeAction = ImeAction.Next,
        ),
        trailingIcon = {
            IconButton(onClick = { pickerOpen = true }) {
                Icon(Icons.Default.CalendarMonth, contentDescription = "Pick $label")
            }
        },
        modifier = Modifier
            .fillMaxWidth()
            .onFocusChanged { focused = it.isFocused },
    )

    if (!pickerOpen) {
        return
    }

    val state = rememberDatePickerState(
        // Opens on what is already in the field, if that is a whole date.
        initialSelectedDateMillis = date?.toLocalDate()
            ?.atStartOfDay(ZoneOffset.UTC)?.toInstant()?.toEpochMilli(),
        // The years two digits can stand for, which is what will be made of the choice.
        yearRange = LocalDate.now().year.let { thisYear ->
            val latest = if (isBirth) thisYear else thisYear + MrzDate.EXPIRY_HORIZON_YEARS
            latest - 99..latest
        },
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
