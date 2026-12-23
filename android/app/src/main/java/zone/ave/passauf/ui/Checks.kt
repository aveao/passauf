package zone.ave.passauf.ui

import zone.ave.passauf.ActiveAuthenticationReport
import zone.ave.passauf.CardAccessCheckReport
import zone.ave.passauf.DocumentReport
import zone.ave.passauf.IntegrityReport
import zone.ave.passauf.TerminalAuthenticationReport

/** How a check came out. [Unknown] is for one that has no result, for whatever reason. */
enum class Outcome { Passed, Failed, Unknown }

/** What a check is about, for telling them apart when summing up. */
enum class Topic { Issuer, Files, MrzDigits, ChipKey, ActiveKey, CardAccess, SignIn, Terminal, Saved }

/**
 * One thing the read established about the document, or could not.
 *
 * The title says it in plain words, the note gives the technical name, and the detail
 * says what it does and does not mean.
 */
data class Check(
    val topic: Topic,
    val outcome: Outcome,
    val title: String,
    val note: String,
    val detail: String,
)

private val ISSUER = Check(
    Topic.Issuer,
    Outcome.Unknown,
    "Who issued it was not checked",
    "passauf cannot do this yet",
    "The app does not check EF.SOD's signature against a country's signing certificate. The " +
        "other checks can show that the document's files match each other, but not that a " +
        "country issued it.",
)

private val OPENED_FROM_FILE = Check(
    Topic.Saved,
    Outcome.Unknown,
    "Opened from a file",
    "A file cannot show that there was a chip, or that it authenticated",
    "Chip and Active Authentication run while the chip is being read. A saved read only " +
        "contains the files, so there are no results to show.",
)

/**
 * Everything there is to say about whether to believe the document.
 *
 * What went wrong comes first. Right after it is the one thing the app never checks,
 * which is also what people are most likely to assume it did.
 */
fun checks(report: DocumentReport): List<Check> {
    val found = listOfNotNull(
        ISSUER,
        if (report.authentication == null) OPENED_FROM_FILE else null,
        filesCheck(report.integrity),
        mrzDigitsCheck(report.document?.mrzChecksumsValid),
        // Without a session there was nothing to run these over.
        if (report.authentication != null) chipKeyCheck(report) else null,
        if (report.authentication != null) activeKeyCheck(report.activeAuthentication) else null,
        cardAccessCheck(report.cardAccessCheck),
        signInCheck(report),
        terminalCheck(report.terminalAuthentication),
    )
    return found.sortedBy {
        when {
            it.outcome == Outcome.Failed -> 0
            it.topic == Topic.Issuer -> 1
            it.outcome == Outcome.Unknown -> 2
            else -> 3
        }
    }
}

/**
 * The same in three or four lines, for the top of the result.
 *
 * Anything that failed is in here by itself, so nothing that went wrong can only be
 * found by opening the checks.
 */
fun summary(report: DocumentReport): List<Check> {
    val all = checks(report)
    val chipKeys = setOf(Topic.ChipKey, Topic.ActiveKey)
    return listOfNotNull(
        all.find { it.topic == Topic.Saved },
        all.find { it.topic == Topic.Files },
        chipSummary(all.filter { it.topic in chipKeys }),
    ) + all.filter {
        it.outcome == Outcome.Failed && it.topic != Topic.Files && it.topic !in chipKeys
    } + ISSUER
}

/** The two protocols that prove the same thing, in one line. */
private fun chipSummary(keys: List<Check>): Check? {
    if (keys.isEmpty()) {
        return null
    }
    fun line(outcome: Outcome, title: String, note: String) =
        Check(Topic.ChipKey, outcome, title, note, "")

    fun names(of: List<Check>) = when {
        of.size == 2 -> "Chip and Active Authentication"
        of.single().topic == Topic.ChipKey -> "Chip Authentication"
        else -> "Active Authentication"
    }

    val failed = keys.filter { it.outcome == Outcome.Failed }
    val passed = keys.filter { it.outcome == Outcome.Passed }
    return when {
        failed.isNotEmpty() -> line(
            Outcome.Failed,
            "The chip did not prove it has its key" + if (failed.size == 2) "s" else "",
            "${names(failed)} failed",
        )
        passed.isNotEmpty() -> line(
            Outcome.Passed,
            "The chip proved it has its key" + if (passed.size == 2) "s" else "",
            "${names(passed)} passed",
        )
        else -> line(
            Outcome.Unknown,
            "The chip was not checked",
            "It could be a copy of another one",
        )
    }
}

private fun groups(numbers: List<Long>): String = numbers.joinToString(", ") { "DG$it" }

private fun filesCheck(integrity: IntegrityReport?): Check {
    if (integrity == null || !integrity.securityObjectRead) {
        return Check(
            Topic.Files,
            Outcome.Unknown,
            "The files could not be checked",
            "EF.SOD was not read",
            "EF.SOD holds a hash of every data group. It could not be read, so there was " +
                "nothing to check against.",
        )
    }

    val wrong = integrity.mismatched
    val uncovered = integrity.uncovered
    val checked = integrity.checked.size
    val right = checked - wrong.size
    val others = when (right) {
        0 -> ""
        1 -> " The other data group matches."
        else -> " The other $right data groups match."
    }
    val notCovered = "EF.SOD has no hash for ${groups(uncovered)}, so the contents could not be " +
        "checked. It is meant to cover every data group in the document, so one may have been " +
        "added without updating EF.SOD."

    if (wrong.isNotEmpty()) {
        return Check(
            Topic.Files,
            Outcome.Failed,
            if (wrong.size == 1) {
                "One file does not match its hash"
            } else {
                "${wrong.size} files do not match their hashes"
            },
            "${groups(wrong)} ${if (wrong.size == 1) "differs" else "differ"} from EF.SOD" +
                if (uncovered.isEmpty()) "" else "; ${groups(uncovered)} not covered by it",
            "This can be tampering, a read error or a mistake by the issuer." + others +
                if (uncovered.isEmpty()) "" else " $notCovered",
        )
    }
    if (uncovered.isNotEmpty()) {
        return Check(
            Topic.Files,
            Outcome.Failed,
            if (uncovered.size == 1) "One file has no hash" else "${uncovered.size} files have no hash",
            "EF.SOD does not cover ${groups(uncovered)}",
            notCovered + others,
        )
    }
    if (checked == 0) {
        return Check(
            Topic.Files,
            Outcome.Unknown,
            "The files could not be checked",
            "No data group hashes were checked",
            "None of the files that EF.SOD covers were read.",
        )
    }
    return Check(
        Topic.Files,
        Outcome.Passed,
        if (checked == 1) "The file matches its hash" else "The files match their hashes",
        "$checked of $checked ${if (checked == 1) "matches" else "match"} EF.SOD",
        "Hashed with ${integrity.hashAlgorithm ?: "the document's digest"}." +
            if (integrity.unchecked.isEmpty()) {
                ""
            } else {
                " Not read, so not checked: ${groups(integrity.unchecked)}."
            },
    )
}

/** Only for digits that are wrong. Right ones say little, and are the usual case. */
private fun mrzDigitsCheck(valid: Boolean?): Check? =
    if (valid != false) {
        null
    } else {
        Check(
            Topic.MrzDigits,
            Outcome.Failed,
            "The MRZ has a wrong check digit",
            "At least one does not match its field",
            "Each check digit is worked out from the characters before it. A wrong one can be a " +
                "mistake by the issuer, or a field that was changed.",
        )
    }

private fun chipKeyCheck(report: DocumentReport): Check {
    val chip = report.chipAuthentication
    // The usual names for the two ways to run it: on its own, or as part of PACE.
    val name = "Chip Authentication" + when (chip?.method) {
        "standalone" -> " (CA)"
        "mapping" -> " (CAM)"
        else -> ""
    }
    fun check(outcome: Outcome, title: String, note: String, detail: String) =
        Check(Topic.ChipKey, outcome, title, note, detail)

    return when (chip?.status) {
        "passed" -> check(
            Outcome.Passed,
            "The chip has its ${chip.source ?: "Chip Authentication"} key",
            "$name passed",
            (chip.curve?.let { "$it. " } ?: "") +
                (if (chip.method == "standalone") {
                    "Run separately, after the files were read. "
                } else {
                    "Run as part of ${report.authentication?.algorithm ?: "PACE"}. "
                }) +
                "The chip has the private key for the public key in " +
                "${chip.source ?: "the document"}, so it is not just a copy of another chip's " +
                "files. A forged chip with its own key would pass too, because the app does not " +
                "check EF.SOD's signature and so cannot tell who issued the key.",
        )
        "failed" -> check(
            Outcome.Failed,
            "The chip did not prove it has its key",
            "$name failed",
            "It did not prove that it has the private key for the public key in the document. " +
                "The chip may not be genuine.",
        )
        "noKeyAvailable" -> check(
            Outcome.Unknown,
            "The chip's key could not be checked",
            "$name incomplete",
            "There was no usable key to check the chip against. The warnings below say why.",
        )
        "incomplete" -> check(
            Outcome.Unknown,
            "The chip's key could not be checked",
            "$name incomplete",
            "The check could not be completed, so there is no result for this chip. The " +
                "warnings below say why.",
        )
        else -> check(
            Outcome.Unknown,
            "Chip Authentication was not run",
            if (chip?.offered == true) "Offered, but not used" else "Not offered by this document",
            if (chip?.offered == true) {
                "The document offers PACE with Chip Authentication Mapping, but this session was " +
                    "set up another way. The document has no key for running Chip " +
                    "Authentication separately."
            } else {
                "This document does not offer Chip Authentication, either separately or as part " +
                    "of PACE."
            },
        )
    }
}

private fun activeKeyCheck(active: ActiveAuthenticationReport?): Check {
    fun check(outcome: Outcome, title: String, note: String, detail: String) =
        Check(Topic.ActiveKey, outcome, title, note, detail)

    return when (active?.status) {
        "passed" -> check(
            Outcome.Passed,
            "The chip has its DG15 key",
            "Active Authentication passed",
            (active.key?.let { "$it. " } ?: "") + "The chip signed a random challenge" +
                (active.hash?.let { ", hashed with $it," } ?: "") +
                " with the private key for the public key in DG15, so it is not just a copy of " +
                "another chip's files. The app cannot tell who issued the key.",
        )
        "failed" -> check(
            Outcome.Failed,
            "The chip did not prove it has its key",
            "Active Authentication failed",
            "The chip's signature was not made with the key in DG15. The chip may not be genuine.",
        )
        "incomplete" -> check(
            Outcome.Unknown,
            "The chip's DG15 key could not be checked",
            "Active Authentication incomplete",
            "The check could not be completed, so there is no result for this chip. The " +
                "warnings below say why.",
        )
        else -> check(
            Outcome.Unknown,
            "Active Authentication was not run",
            "Not offered by this document",
            "This document does not list a key for it.",
        )
    }
}

private fun cardAccessCheck(cardAccess: CardAccessCheckReport?): Check? {
    val sources = cardAccess?.sources.orEmpty().joinToString(" and ")
    return when (cardAccess?.status) {
        "matches" -> Check(
            Topic.CardAccess,
            Outcome.Passed,
            "The PACE options match",
            "EF.CardAccess matches $sources",
            "EF.CardAccess lists the document's PACE options and is not signed. " +
                if (cardAccess.exempt.isEmpty()) {
                    "All of its entries are also in a file that is meant to be signed, and none " +
                        "are missing. The app does not check that file's signature."
                } else {
                    "All the entries that should also be in a file meant to be signed are " +
                        "there, and none are missing. The app does not check that file's " +
                        "signature." + exemptNote(cardAccess.exempt)
                },
        )
        "differs" -> Check(
            Topic.CardAccess,
            Outcome.Failed,
            "The PACE options do not match",
            "EF.CardAccess differs from $sources",
            buildString {
                append(
                    "EF.CardAccess is not signed, so it may have been altered. A mistake by the " +
                        "issuer would look the same.",
                )
                if (cardAccess.missingFromCardAccess.isNotEmpty()) {
                    append(" Missing from EF.CardAccess: ")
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
        "noSignedCopy" -> Check(
            Topic.CardAccess,
            Outcome.Unknown,
            "The PACE options could not be checked",
            "EF.CardAccess has no signed copy",
            "EF.CardAccess lists the document's PACE options and is not signed. Neither DG14 nor " +
                "EF.CardSecurity could be used to check it.",
        )
        else -> null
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

private fun signInCheck(report: DocumentReport): Check? {
    val authentication = report.authentication ?: return null
    val algorithm = authentication.algorithm
    val older = "Basic Access Control, the older scheme, which makes the session key from the " +
        "MRZ alone."
    return Check(
        Topic.SignIn,
        Outcome.Passed,
        "Authenticated with ${authentication.method}",
        when {
            algorithm != null -> algorithm
            authentication.paceOffered -> "PACE is offered, but could not be used"
            else -> "The document does not offer PACE"
        },
        when {
            algorithm != null ->
                "The chip accepted the details that were entered, and everything after that was " +
                    "encrypted."
            authentication.paceOffered -> "$older The warnings below say why PACE was not used."
            else -> older
        },
    )
}

/** Only there for a read that had certificates to run it with. */
private fun terminalCheck(terminal: TerminalAuthenticationReport?): Check? = when (terminal?.status) {
    null -> null
    "passed" -> Check(
        Topic.Terminal,
        Outcome.Passed,
        "The chip accepted this terminal",
        "Terminal Authentication passed",
        "It accepted the certificate of ${terminal.terminal ?: "this terminal"}. This is about " +
            "what the reader may read, and says nothing about the document.",
    )
    else -> Check(
        Topic.Terminal,
        Outcome.Unknown,
        "The chip did not accept this terminal",
        "Terminal Authentication incomplete",
        "Files that need it were not read. The warnings below say why.",
    )
}
