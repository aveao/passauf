package zone.ave.passauf.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import zone.ave.passauf.TerminalCertificate
import zone.ave.passauf.TerminalFiles

/** Where the certificates and the key for Terminal Authentication are picked. */
@Composable
fun TerminalScreen(
    files: TerminalFiles,
    onAddZip: (Uri) -> Unit,
    onAddCertificates: (List<Uri>) -> Unit,
    onKey: (Uri) -> Unit,
    onForget: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val pickZip = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { source -> source?.let(onAddZip) }
    val pickCertificates = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { onAddCertificates(it) }
    val pickKey = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { source -> source?.let(onKey) }
    val anything = arrayOf("*/*")

    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(start = PAGE, top = 16.dp, end = PAGE, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Note(
            "This is only here as a test, provided as is for researchers with specimen " +
                "documents. It works, but do not rely on it. If you use it in production, you " +
                "do so at your own risk.",
        )
        Note(
            "That is also why certificates and keys are not kept: they are gone once the app " +
                "closes.",
        )
        Note(
            "Some files, such as fingerprints, are only for readers with a certificate from " +
                "the document's issuer. If you have the certificates and the private key, " +
                "reads can use them.",
        )
        Note(
            "This can change a chip for good. It remembers the dates in valid certificates and " +
                "may refuse older ones afterwards. It can also replace the key it trusts.",
        )

        Group {
            GroupRow(
                "Add everything from a zip",
                note = "Picks out the certificates and the key, whatever else is in it",
                onClick = { pickZip.launch(arrayOf("application/zip", "*/*")) },
            )
            GroupDivider()
            GroupRow(
                "Add certificates",
                note = when (files.certificates.size) {
                    0 -> "Card verifiable certificates, in any order"
                    in 1..3 -> files.certificates.joinToString("\n") { it.name }
                    else -> "${files.certificates.size} files"
                },
                onClick = { pickCertificates.launch(anything) },
            )
            GroupDivider()
            GroupRow(
                if (files.key == null) "Choose the private key" else "Change the private key",
                note = files.key?.name ?: "PEM or DER, without a password",
                onClick = { pickKey.launch(anything) },
            )
        }

        val check = files.check
        if (check?.problem != null) {
            Group {
                GroupRow(
                    "These cannot be used",
                    problem = check.problem.replaceFirstChar(Char::uppercase) + ".",
                )
            }
        } else if (check != null) {
            Group {
                check.certificates.forEachIndexed { index, certificate ->
                    if (index > 0) {
                        GroupDivider()
                    }
                    GroupRow(certificate.holder, note = describe(certificate))
                }
            }
            Note(
                "Every read uses these until you remove them or close the app. Fingerprints and " +
                    "irises are only read with \"Read pictures\" on.",
            )
        }

        if (!files.isEmpty) {
            QuietButton("Remove all", onForget)
        }
    }
}

private fun describe(certificate: TerminalCertificate): String =
    "${certificate.role.replaceFirstChar(Char::uppercase)}, signed by ${certificate.authority}\n" +
        "Valid ${certificate.validFrom ?: "?"} to ${certificate.validUntil ?: "?"}"
