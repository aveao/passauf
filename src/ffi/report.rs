//! The JSON a read hands back across the JNI boundary.
//!
//! This is the app's view of a document, and deliberately a flat one. The
//! printed details every document has get their own named fields, so the UI can
//! lay them out properly; everything else becomes label/value rows per file, so
//! a data group passauf learns to parse tomorrow shows up in the app without
//! the app changing.

use serde::Serialize;

use crate::dg_parsers::helpers as dg_helpers;
use crate::dg_parsers::helpers::{DateKind, SigningPeriod, YearMonthDay};
use crate::session::{
    self, ActiveAuthentication, Authentication, CardAccessCheck, ChipAuthentication,
    ChipAuthenticationMethod, DocumentRead, FileRead, HashCheck, Integrity, TerminalAuthentication,
};
use crate::types::{self, ParsedDataGroup};

/// Everything one read produced, or why it produced nothing.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// Whether a session was established and the document was read.
    pub ok: bool,
    /// Why not, when it wasn't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// A short, stable name for that reason, from [`session::SessionError::kind`].
    ///
    /// The sentence above is for reading; this is for deciding what to offer. Absent
    /// when the read failed some other way, such as a panic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<AuthenticationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chip_authentication: Option<ChipAuthenticationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_authentication: Option<ActiveAuthenticationReport>,
    /// Absent when there were no certificates to run it with, which is nearly always.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_authentication: Option<TerminalAuthenticationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<IntegrityReport>,
    /// Every cryptographic mechanism the document uses, with algorithm and key
    /// size, gathered from across its files. As the document describes itself:
    /// nothing here is verified.
    pub cryptography: Vec<CryptographyEntry>,
    /// Whether EF.CardAccess agrees with the signed files that repeat it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_access_check: Option<CardAccessCheckReport>,
    /// The document's printed details, gathered from DG1, DG11 and DG12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<DocumentReport>,
    pub files: Vec<FileReport>,
    /// Names of every portrait image that was extracted, best first.
    pub portraits: Vec<String>,
    pub warnings: Vec<String>,
    /// passauf's own log for this read, with terminal colours removed.
    pub log: Vec<String>,
}

impl Report {
    pub fn failure(error: String) -> Report {
        return Report {
            ok: false,
            error: Some(error),
            ..Default::default()
        };
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationReport {
    /// "PACE" or "BAC".
    pub method: String,
    /// Whether the document offers PACE, which says whether BAC was the only way in or
    /// what was left after PACE could not be used.
    pub pace_offered: bool,
    /// The PACE variant that ran, when it was PACE.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveAuthenticationReport {
    /// "notAttempted", "passed", "failed" or "incomplete".
    pub status: String,
    /// The DG15 key that was checked, e.g. "RSA, 1024-bit". Only for a pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The hash the chip signed with, e.g. "SHA-256". Only for a pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalAuthenticationReport {
    /// "passed" or "incomplete".
    pub status: String,
    /// The name in the certificate the chip accepted. Only for a pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChipAuthenticationReport {
    /// "notAttempted", "passed", "failed", "noKeyAvailable" or "incomplete".
    pub status: String,
    /// "mapping" when it ran as part of PACE, "standalone" when it ran on its own. Only
    /// for a pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Whether the document offers PACE with Chip Authentication Mapping, which "not
    /// attempted" alone does not say.
    pub offered: bool,
    /// Which file published the key that was checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The curve the key is on, or for DH the size of its group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityReport {
    pub security_object_read: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_algorithm: Option<String>,
    /// Every data group that was read matched EF.SOD. This is internal
    /// consistency only: EF.SOD's signature is not checked, so it does not say
    /// the document is genuine.
    pub consistent: bool,
    pub checked: Vec<u64>,
    pub mismatched: Vec<u64>,
    pub unchecked: Vec<u64>,
    /// Read, but EF.SOD has no hash for them.
    pub uncovered: Vec<u64>,
    pub missing_from_ef_com: Vec<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptographyEntry {
    /// E.g. "PACE", "Chip Authentication key", "Country Signing CA key".
    pub mechanism: String,
    /// Algorithm and size.
    pub description: String,
    /// The file it was read from.
    pub source: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardAccessCheckReport {
    /// "noSignedCopy", "matches" or "differs". Absent from the report when the
    /// document had no EF.CardAccess at all.
    pub status: String,
    /// The signed files EF.CardAccess was checked against.
    pub sources: Vec<String>,
    /// Entries left out of the check because the standard keeps them out of
    /// every signed file this reader can open (PrivilegedTerminalInfo).
    pub exempt: Vec<String>,
    /// Entries EF.CardAccess has that no signed file repeats.
    pub unconfirmed: Vec<String>,
    /// PACE entries a signed file has that EF.CardAccess leaves out.
    pub missing_from_card_access: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileReport {
    pub name: String,
    pub description: String,
    /// The file identifier, as "0x0101".
    pub file_id: String,
    /// Whether the document had this file at all.
    pub present: bool,
    pub size: usize,
    /// "notApplicable", "noSecurityObject", "notCovered", "matches" or
    /// "mismatch".
    pub hash_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_hash: Option<String>,
    /// Names of everything there is to keep of this file. The app is handed what is in
    /// them separately.
    pub dumped: Vec<String>,
    /// Of those, the ones that are pictures pulled out of the file, so a
    /// frontend can show them without having to work out which is which.
    pub images: Vec<String>,
    /// What the parser made of it, as rows to display.
    pub details: Vec<Detail>,
}

/// One line of a file's contents, ready to put on screen.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    pub label: String,
    pub value: String,
}

impl Detail {
    fn new(label: &str, value: impl Into<String>) -> Detail {
        return Detail {
            label: label.to_string(),
            value: value.into(),
        };
    }

    /// A row that is left out entirely when the document didn't fill the field
    /// in, which most of DG11 and DG12 are.
    fn optional(label: &str, value: &Option<String>) -> Option<Detail> {
        return value
            .as_ref()
            .filter(|text| !text.is_empty())
            .map(|text| Detail::new(label, text.clone()));
    }
}

/// The details printed on the document itself.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DocumentReport {
    // From DG1's MRZ.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mrz_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mrz_raw: Option<String>,
    /// Whether every check digit in the MRZ adds up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mrz_checksums_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuing_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nationality: Option<String>,
    /// Family name, as the MRZ separates it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surname: Option<String>,
    /// Given names, space separated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_names: Option<String>,
    /// The holder's name as DG11 spells it out, when the document carries one,
    /// with anything in its other-names group in brackets after it.
    ///
    /// From DG11 rather than the MRZ because the MRZ is the abbreviated copy:
    /// it truncates a name that does not fit its rows and has no way to write
    /// anything outside its own character set. DG11 is where the issuer put the
    /// name in full, so it is the one to show someone. See [`dg11_display_name`]
    /// for why the other names come along.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    /// "Male", "Female" or "X (or unspecified)".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sex: Option<String>,
    /// YYYY-MM-DD, so the app can format it for the reader's locale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_of_birth: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_of_expiry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional_data: Option<String>,

    /// Anything DG11 and DG12 add, as rows. These vary a lot by issuer, and
    /// most documents fill in very few of them.
    pub personal_details: Vec<Detail>,
    pub document_details: Vec<Detail>,
}

/// Turn a completed read into the JSON the app gets.
pub fn build(read: &DocumentRead, log: Vec<String>) -> Report {
    return Report {
        ok: true,
        error: None,
        error_kind: None,
        // Absent for a read rebuilt from files: there was no session to describe.
        authentication: read
            .authentication
            .as_ref()
            .map(|used| authentication(used, pace_offered(read, false))),
        // Likewise: Chip Authentication runs inside the session, so a read rebuilt from
        // files has no result for it, rather than a result of "not attempted".
        chip_authentication: read
            .authentication
            .as_ref()
            .map(|_| chip_authentication(&read.chip_authentication, pace_offered(read, true))),
        active_authentication: read
            .authentication
            .as_ref()
            .map(|_| active_authentication(&read.active_authentication)),
        terminal_authentication: terminal_authentication(&read.terminal_authentication),
        integrity: Some(integrity(&read.integrity)),
        cryptography: cryptography(read),
        card_access_check: card_access_check(&read.card_access_check),
        document: Some(document(read)),
        files: read
            .files
            .iter()
            .map(|one| file(one, signing_period(read)))
            .collect(),
        portraits: portraits(read),
        warnings: read.warnings.clone(),
        log,
    };
}

/// Whether EF.CardAccess lists PACE, or with `chip_authentication_mapping`, that kind of it.
#[cfg(feature = "pace")]
fn pace_offered(read: &DocumentRead, chip_authentication_mapping: bool) -> bool {
    return match read
        .file("EF.CardAccess")
        .and_then(|file| file.parsed.as_ref())
    {
        Some(ParsedDataGroup::EFCardAccess(card_access)) => {
            card_access.pace_infos().iter().any(|pace_info| {
                !chip_authentication_mapping
                    || pace_info.algorithm.mapping == crate::pace::oids::Mapping::ChipAuthentication
            })
        }
        _ => false,
    };
}

#[cfg(not(feature = "pace"))]
fn pace_offered(_read: &DocumentRead, _chip_authentication_mapping: bool) -> bool {
    return false;
}

fn authentication(authentication: &Authentication, pace_offered: bool) -> AuthenticationReport {
    return match authentication {
        Authentication::Pace { algorithm } => AuthenticationReport {
            method: "PACE".to_string(),
            pace_offered,
            algorithm: Some(algorithm.clone()),
        },
        Authentication::Bac => AuthenticationReport {
            method: "BAC".to_string(),
            pace_offered,
            algorithm: None,
        },
    };
}

fn terminal_authentication(
    terminal_authentication: &TerminalAuthentication,
) -> Option<TerminalAuthenticationReport> {
    let (status, terminal) = match terminal_authentication {
        TerminalAuthentication::NotAttempted => return None,
        TerminalAuthentication::Passed { terminal } => ("passed", Some(terminal.clone())),
        TerminalAuthentication::Incomplete => ("incomplete", None),
    };
    return Some(TerminalAuthenticationReport {
        status: status.to_string(),
        terminal,
    });
}

fn active_authentication(
    active_authentication: &ActiveAuthentication,
) -> ActiveAuthenticationReport {
    let (status, key, hash) = match active_authentication {
        ActiveAuthentication::NotAttempted => ("notAttempted", None, None),
        ActiveAuthentication::Passed { key, hash } => {
            ("passed", Some(key.clone()), Some(hash.clone()))
        }
        ActiveAuthentication::Failed => ("failed", None, None),
        ActiveAuthentication::Incomplete => ("incomplete", None, None),
    };
    return ActiveAuthenticationReport {
        status: status.to_string(),
        key,
        hash,
    };
}

fn chip_authentication(
    chip_authentication: &ChipAuthentication,
    offered: bool,
) -> ChipAuthenticationReport {
    let name = |method: &ChipAuthenticationMethod| {
        let name = match method {
            ChipAuthenticationMethod::Mapping => "mapping",
            ChipAuthenticationMethod::Standalone => "standalone",
        };
        return Some(name.to_string());
    };
    return match chip_authentication {
        ChipAuthentication::NotAttempted => ChipAuthenticationReport {
            status: "notAttempted".to_string(),
            method: None,
            offered,
            source: None,
            curve: None,
        },
        ChipAuthentication::Passed {
            method,
            source,
            curve,
        } => ChipAuthenticationReport {
            status: "passed".to_string(),
            method: name(method),
            offered,
            source: Some(source.clone()),
            curve: Some(curve.clone()),
        },
        ChipAuthentication::Failed { method } => ChipAuthenticationReport {
            status: "failed".to_string(),
            method: name(method),
            offered,
            source: None,
            curve: None,
        },
        ChipAuthentication::NoKeyAvailable => ChipAuthenticationReport {
            status: "noKeyAvailable".to_string(),
            // Only CAM runs before it is known whether there is a key.
            method: name(&ChipAuthenticationMethod::Mapping),
            offered,
            source: None,
            curve: None,
        },
        ChipAuthentication::Incomplete => ChipAuthenticationReport {
            status: "incomplete".to_string(),
            method: name(&ChipAuthenticationMethod::Standalone),
            offered,
            source: None,
            curve: None,
        },
    };
}

#[cfg(feature = "pace")]
fn cryptography(read: &DocumentRead) -> Vec<CryptographyEntry> {
    return crate::inventory::cryptography(read)
        .into_iter()
        .map(|entry| CryptographyEntry {
            mechanism: entry.mechanism,
            description: entry.description,
            source: entry.source,
        })
        .collect();
}

#[cfg(not(feature = "pace"))]
fn cryptography(_read: &DocumentRead) -> Vec<CryptographyEntry> {
    return vec![];
}

fn card_access_check(check: &CardAccessCheck) -> Option<CardAccessCheckReport> {
    let report = |status: &str,
                  sources: &[String],
                  exempt: &[String],
                  unconfirmed: &[String],
                  missing: &[String]| CardAccessCheckReport {
        status: status.to_string(),
        sources: sources.to_vec(),
        exempt: exempt.to_vec(),
        unconfirmed: unconfirmed.to_vec(),
        missing_from_card_access: missing.to_vec(),
    };
    return match check {
        CardAccessCheck::NotApplicable => None,
        CardAccessCheck::NoSignedCopy => Some(report("noSignedCopy", &[], &[], &[], &[])),
        CardAccessCheck::Matches { sources, exempt } => {
            Some(report("matches", sources, exempt, &[], &[]))
        }
        CardAccessCheck::Differs {
            sources,
            exempt,
            unconfirmed,
            missing_from_card_access,
        } => Some(report(
            "differs",
            sources,
            exempt,
            unconfirmed,
            missing_from_card_access,
        )),
    };
}

fn integrity(integrity: &Integrity) -> IntegrityReport {
    return IntegrityReport {
        security_object_read: integrity.security_object_read,
        hash_algorithm: integrity.hash_algorithm.clone(),
        consistent: integrity.consistent(),
        checked: integrity.checked.clone(),
        mismatched: integrity.mismatched.clone(),
        unchecked: integrity.unchecked.clone(),
        uncovered: integrity.uncovered.clone(),
        missing_from_ef_com: integrity.missing_from_ef_com.clone(),
    };
}

fn file(file: &FileRead, signed: Option<SigningPeriod>) -> FileReport {
    let (hash_status, expected_hash, actual_hash) = match &file.hash {
        // For a file EF.SOD could never cover there is no check to have gone
        // missing, and saying one "was not checked" invites the reader to
        // wonder what went wrong when the answer is that nothing was ever
        // meant to happen. Kept apart from notCovered, which is a real absence:
        // a data group EF.SOD *could* have recorded a hash for and did not.
        HashCheck::NoSecurityObject | HashCheck::NotCovered
            if !covered_by_security_object(file) =>
        {
            ("notApplicable", None, None)
        }
        HashCheck::NoSecurityObject => ("noSecurityObject", None, None),
        HashCheck::NotCovered => ("notCovered", None, None),
        HashCheck::Matches => ("matches", None, None),
        HashCheck::Mismatch { expected, actual } => (
            "mismatch",
            Some(session::hex(expected)),
            Some(session::hex(actual)),
        ),
    };

    return FileReport {
        name: file.name.to_string(),
        description: file.description.to_string(),
        file_id: format!("0x{:04X}", file.file_id),
        present: file.present(),
        size: file.data.as_ref().map_or(0, |data| data.len()),
        hash_status: hash_status.to_string(),
        expected_hash,
        actual_hash,
        dumped: file.dumped.iter().map(|one| one.name.clone()).collect(),
        images: images(file).collect(),
        details: file
            .parsed
            .as_ref()
            .map_or_else(Vec::new, |parsed| details(parsed, signed)),
    };
}

/// Every portrait the read extracted.
///
/// DG2 holds the encoded face, which is the one a border check would use; DG5
/// holds the portrait as printed on the document, which some issuers include as
/// well. DG2 comes first so the app can just take the head of the list.
fn portraits(read: &DocumentRead) -> Vec<String> {
    let mut portraits = vec![];
    for name in ["EF.DG2", "EF.DG5"] {
        let file = match read.file(name) {
            Some(file) => file,
            None => continue,
        };
        portraits.extend(images(file));
    }
    return portraits;
}

/// Whether EF.SOD could hold a hash for this file at all.
///
/// It covers the LDS1 data groups and nothing else. EF.COM, EF.CardAccess,
/// EF.CardSecurity, EF.DIR and EF.ATR/INFO are not data groups, and EF.SOD does
/// not hash itself, so for all of them the absence of a hash says nothing about
/// the document — it is what the format says should happen.
fn covered_by_security_object(file: &FileRead) -> bool {
    return types::DATA_GROUPS
        .iter()
        .any(|dg_info| dg_info.name == file.name && dg_info.in_lds1 && dg_info.dg_num > 0);
}

/// The names of the pictures that were pulled out of a file.
fn images(file: &FileRead) -> impl Iterator<Item = String> + '_ {
    return file
        .dumped
        .iter()
        .filter(|one| is_extracted_image(&one.name))
        .map(|one| one.name.clone());
}

/// Whether a dumped file is a picture pulled out of a file, rather than the
/// file's own contents.
///
/// Every dumper names the raw file `.bin` and gives anything it extracted
/// a name of its own, so that is the whole rule. It is stated here and nowhere
/// else on purpose: the app used to decide this from a list of known
/// extensions, and a face image whose format could not be named came out as
/// `.image_bin`, which that list did not have, so a picture the decoder
/// handles perfectly well was never shown.
fn is_extracted_image(name: &str) -> bool {
    return std::path::Path::new(name)
        .extension()
        .map_or(false, |extension| extension != "bin");
}

/// Gather the printed details from the data groups that carry them.
fn document(read: &DocumentRead) -> DocumentReport {
    let mut document = DocumentReport::default();

    if let Some(mrz) = read.mrz() {
        fill_from_mrz(&mut document, mrz, signing_period(read));
    } else if let Some(ParsedDataGroup::EFDG1(dg1)) =
        read.file("EF.DG1").and_then(|file| file.parsed.as_ref())
    {
        document.mrz_raw = Some(dg1.raw_mrz.clone());
    }

    if let Some(ParsedDataGroup::EFDG11(dg11)) =
        read.file("EF.DG11").and_then(|file| file.parsed.as_ref())
    {
        document.full_name = dg11_display_name(dg11);
        document.personal_details = personal_details(dg11);
    }

    if let Some(ParsedDataGroup::EFDG12(dg12)) =
        read.file("EF.DG12").and_then(|file| file.parsed.as_ref())
    {
        document.document_details = document_details(dg12);
    }

    return document;
}

/// When the document can have been signed, as far as the certificate in EF.SOD says.
fn signing_period(read: &DocumentRead) -> Option<SigningPeriod> {
    let Some(ParsedDataGroup::EFSOD(sod)) =
        read.file("EF.SOD").and_then(|file| file.parsed.as_ref())
    else {
        return None;
    };
    let date = |text: &Option<String>| -> Option<YearMonthDay> {
        let text = text.as_ref()?.replace('-', "");
        let (day, month, year) = dg_helpers::parse_dg_date(&text)?;
        return Some((year, month, day));
    };
    let certificate = sod.signer.certificate.as_ref()?;
    let from = date(&certificate.not_before)?;
    return Some(SigningPeriod {
        from,
        until: date(&certificate.signs_until).filter(|until| *until >= from),
    });
}

fn fill_from_mrz(document: &mut DocumentReport, mrz: &types::MRZ, signed: Option<SigningPeriod>) {
    // The two layouts hold the same fields in different places, so pull them
    // out once and fill the report the same way for both.
    let (
        format,
        raw,
        document_code,
        issuing_state,
        name_of_holder,
        document_number,
        nationality,
        date_of_birth,
        sex,
        date_of_expiry,
        optional_data,
    ) = match mrz {
        types::MRZ::TD1(td1) => (
            "TD1",
            &td1.raw_mrz,
            &td1.document_code,
            &td1.issuing_state,
            &td1.name_of_holder,
            &td1.document_number,
            &td1.nationality,
            &td1.date_of_birth,
            td1.sex,
            &td1.date_of_expiry,
            // TD1 splits its optional data across two lines, and the first is
            // where a long document number's tail lives, so join what is left.
            [
                td1.optional_data_elements_line_1.clone(),
                td1.optional_data_elements_line_2.clone(),
            ]
            .iter()
            .filter(|text| !text.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" "),
        ),
        types::MRZ::TD3(td3) => (
            "TD3",
            &td3.raw_mrz,
            &td3.document_code,
            &td3.issuing_state,
            &td3.name_of_holder,
            &td3.document_number,
            &td3.nationality,
            &td3.date_of_birth,
            td3.sex,
            &td3.date_of_expiry,
            td3.personal_number_or_optional_data_elements.clone(),
        ),
    };

    let (given_names, surname) = dg_helpers::format_mrz_name(name_of_holder);

    document.mrz_format = Some(describe_mrz_format(format));
    document.mrz_raw = Some(raw.clone());
    // Passing false keeps the check off the log; it has already run once with
    // the CLI's warnings during parsing.
    // A blank zone has no check digits to be right or wrong.
    document.mrz_checksums_valid = Some(mrz)
        .filter(|mrz| !mrz.is_blank())
        .map(|mrz| mrz.validate_check_digits(false).iter().all(|valid| *valid));
    document.document_code = Some(document_code.clone());
    document.document_type = Some(dg_helpers::parse_mrz_document_code(
        document_code,
        issuing_state,
    ));
    document.document_number = Some(document_number.clone()).filter(|text| !text.is_empty());
    document.issuing_state = Some(dg_helpers::format_country_code(issuing_state));
    document.nationality =
        Some(dg_helpers::format_country_code(nationality)).filter(|text| !text.is_empty());
    document.surname = Some(surname.trim().to_string());
    document.given_names = Some(given_names.trim().to_string());
    // A filler here means unspecified, unless the whole zone is filler and it means nothing.
    document.sex = Some(dg_helpers::parse_mrz_sex(sex)).filter(|_| !mrz.is_blank());
    // A date that is not one (8501<<, or a 00 for an unknown day) is passed on as
    // written, which the app shows as it stands rather than as a wrong date. One that is
    // filler throughout was never filled in, and is left out.
    let birth = DateKind::Birth {
        expiry: date_of_expiry,
        signed,
    };
    document.date_of_birth =
        iso_date_from_mrz(date_of_birth, birth).or_else(|| raw_date(date_of_birth));
    document.date_of_expiry = iso_date_from_mrz(date_of_expiry, DateKind::Expiry { signed })
        .or_else(|| raw_date(date_of_expiry));
    document.optional_data = Some(optional_data).filter(|text| !text.is_empty());
}

/// The layout's name, with the kind of document it is usually printed on.
///
/// TD1 is three rows of thirty on an ID-1 card (9303 Part 5); TD3 is two rows of
/// forty-four in a passport book (Part 4). Those names say nothing at all to
/// anyone who has not read the standard, while the shape of the thing in the
/// reader's hand is something they can check at a glance.
///
/// Approximate on purpose, hence the tilde. TD1 is the size of most residence
/// permits and a good many driving licences as well as ID cards, and a handful
/// of states issue a passport card. The layout is a fact; what it was printed on
/// is a good guess.
fn describe_mrz_format(format: &str) -> String {
    return match format {
        "TD1" => "TD1 (ID card)".to_string(),
        "TD3" => "TD3 (passport)".to_string(),
        other => other.to_string(),
    };
}

/// The holder's name as DG11 records it, given names first.
///
/// DG11 separates the family name the same way the MRZ does, with `<<`, so it
/// goes through the same splitter.
fn dg11_full_name(dg11: &types::EFDG11) -> Option<String> {
    return dg11
        .full_name
        .as_ref()
        .map(|name| {
            let (given_names, surname) = dg_helpers::format_mrz_name(name);
            format!("{} {}", given_names.trim(), surname.trim())
                .trim()
                .to_string()
        })
        .filter(|name| !name.is_empty());
}

/// The name to head the result with, other names in brackets after it.
///
/// 9303 puts the family name first in 5F0E and separates it with `<<`. Issuers
/// deviate in two ways that cannot be undone from the file: some write the two
/// halves with a plain space, which destroys which half is which, and some file
/// the family name in the other-names group rather than in 5F0E at all — that
/// group is meant for a name the holder is also known by, such as one carried
/// before marriage.
///
/// Since neither can be told apart from the outside, both parts are shown and
/// neither is labelled: `GENOVEVA (BAUER)` reads correctly whether the brackets
/// hold the family name or a former one. What it never does is leave a name the
/// document recorded off the screen, which is what happens if only 5F0E is
/// trusted.
fn dg11_display_name(dg11: &types::EFDG11) -> Option<String> {
    let name = dg11_full_name(dg11)?;
    return Some(
        match dg11.other_names.as_ref().filter(|names| !names.is_empty()) {
            Some(others) => format!("{} ({})", name, others.join(", ")),
            None => name,
        },
    );
}

/// A field whose parts the document separates with `<`, such as the lines of an address,
/// with commas instead.
fn separated(text: &Option<String>) -> Option<String> {
    return text.as_ref().map(|text| {
        text.split('<')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    });
}

fn personal_details(dg11: &types::EFDG11) -> Vec<Detail> {
    let mut details = vec![];
    details.extend(Detail::optional("Full name", &dg11_full_name(dg11)));
    if let Some(other_names) = dg11.other_names.as_ref().filter(|names| !names.is_empty()) {
        details.push(Detail::new("Other names", other_names.join(", ")));
    }
    details.extend(Detail::optional("Personal number", &dg11.personal_number));
    details.extend(Detail::optional(
        "Date of birth",
        &dg11
            .full_date_of_birth
            .as_ref()
            .and_then(date_from_data_group),
    ));
    details.extend(Detail::optional(
        "Place of birth",
        &separated(&dg11.place_of_birth),
    ));
    details.extend(Detail::optional(
        "Address",
        &separated(&dg11.permanent_address),
    ));
    details.extend(Detail::optional("Telephone", &dg11.telephone));
    details.extend(Detail::optional("Profession", &dg11.profession));
    details.extend(Detail::optional("Title", &dg11.title));
    details.extend(Detail::optional("Personal summary", &dg11.personal_summary));
    details.extend(Detail::optional(
        "Other valid document numbers",
        &separated(&dg11.other_valid_td_numbers),
    ));
    details.extend(Detail::optional(
        "Custody information",
        &dg11.custody_information,
    ));
    if let Some(proof) = dg11.proof_of_citizenship.as_ref() {
        details.push(Detail::new(
            "Proof of citizenship",
            format!("image, {} bytes", proof.len()),
        ));
    }
    return details;
}

/// What the machine readable zone says, field by field.
///
/// The same fields the document block at the top of the app already carries, and
/// deliberately so: there they are the document's details, gathered from wherever they
/// came from. Here they are this file's contents, next to the rows they were read out
/// of, so EF.DG1 can be checked on its own terms — which of those forty-four characters
/// became the date of birth is not something anyone should have to count out by hand.
fn mrz_details(mrz: &types::MRZ, signed: Option<SigningPeriod>) -> Vec<Detail> {
    let mut document = DocumentReport::default();
    fill_from_mrz(&mut document, mrz, signed);

    let mut details = vec![];
    details.extend(Detail::optional("Format", &document.mrz_format));
    details.extend(Detail::optional("Document code", &document.document_code));
    details.extend(Detail::optional("Document type", &document.document_type));
    details.extend(Detail::optional(
        "Document number",
        &document.document_number,
    ));
    details.extend(Detail::optional("Issuing state", &document.issuing_state));
    details.extend(Detail::optional("Nationality", &document.nationality));
    details.extend(Detail::optional("Surname", &document.surname));
    details.extend(Detail::optional("Given names", &document.given_names));
    details.extend(Detail::optional("Legal sex marker", &document.sex));
    details.extend(Detail::optional("Date of birth", &document.date_of_birth));
    details.extend(Detail::optional("Date of expiry", &document.date_of_expiry));
    details.extend(Detail::optional("Optional data", &document.optional_data));

    // Which check digit failed, rather than only that one did: they cover different
    // fields, and a document number that does not add up means something quite
    // different from a composite that does not.
    let valid = mrz.validate_check_digits(false);
    let failed: Vec<&str> = mrz
        .check_digit_names()
        .iter()
        .zip(valid.iter())
        .filter(|(_, valid)| !**valid)
        .map(|(name, _)| *name)
        .collect();
    details.push(Detail::new(
        "Check digits",
        if mrz.is_blank() {
            "Not present".to_string()
        } else if failed.is_empty() {
            format!("All {} valid", valid.len())
        } else {
            format!("Wrong: {}", failed.join(", "))
        },
    ));

    return details;
}

fn document_details(dg12: &types::EFDG12) -> Vec<Detail> {
    let mut details = vec![];
    details.extend(Detail::optional(
        "Issuing authority",
        &dg12.issuing_authority,
    ));
    details.extend(Detail::optional(
        "Date of issue",
        &dg12.date_of_issue.as_ref().and_then(date_from_data_group),
    ));
    if let Some(other_persons) = dg12
        .other_persons
        .as_ref()
        .filter(|persons| !persons.is_empty())
    {
        details.push(Detail::new("Other persons", other_persons.join(", ")));
    }
    details.extend(Detail::optional(
        "Endorsements and observations",
        &dg12.endorsements_observations,
    ));
    details.extend(Detail::optional(
        "Tax and exit requirements",
        &dg12.tax_exit_requirements,
    ));
    details.extend(Detail::optional(
        "Personalized at",
        &dg12.personalization_timestamp,
    ));
    details.extend(Detail::optional(
        "Personalization device",
        &dg12.personalization_device_serial_number,
    ));
    for (label, image) in [
        ("Front of document", &dg12.image_of_front_of_emrtd),
        ("Rear of document", &dg12.image_of_rear_of_emrtd),
    ] {
        if let Some(image) = image {
            details.push(Detail::new(label, format!("image, {} bytes", image.len())));
        }
    }
    return details;
}

/// The rows to show for one file's parsed contents.
fn details(parsed: &ParsedDataGroup, signed: Option<SigningPeriod>) -> Vec<Detail> {
    let mut details = vec![];
    match parsed {
        ParsedDataGroup::EFCom(ef_com) => {
            if let Some(version) = ef_com.lds_version {
                details.push(Detail::new(
                    "LDS version",
                    String::from_utf8_lossy(&version).into_owned(),
                ));
            }
            details.extend(Detail::optional("Unicode version", &ef_com.unicode_version));
            details.push(Detail::new(
                "Data groups listed",
                data_group_names(&ef_com.data_group_tag_list).join(", "),
            ));
        }
        ParsedDataGroup::SignedRecords(_) | ParsedDataGroup::SignerCertificates(_) => {
            for (label, value) in crate::dg_parsers::lds2::rows(parsed).unwrap_or_default() {
                details.push(Detail::new(&label, value));
            }
        }
        ParsedDataGroup::EFDir(dir) => {
            for application in dir.applications.iter() {
                details.push(Detail::new(
                    &application.describe(),
                    application.identifier_hex(),
                ));
            }
        }
        ParsedDataGroup::EFAtrInfo(info) => {
            for (label, value) in info.describe() {
                details.push(Detail::new(&label, value));
            }
        }
        ParsedDataGroup::EFSOD(security_object) => {
            details.push(Detail::new(
                "Hash algorithm",
                security_object.hash_algorithm.to_string(),
            ));
            for data_group_hash in security_object.data_group_hashes.iter() {
                details.push(Detail::new(
                    &format!("DG{}", data_group_hash.data_group_number),
                    session::hex(&data_group_hash.hash),
                ));
            }
            #[cfg(feature = "pace")]
            details.extend(signer_details(&security_object.signer));
        }
        ParsedDataGroup::EFDG1(dg1) => {
            // The zone laid out in rows rather than as one run of characters, so it can be
            // read against the document in someone's hand, if that has it printed. Shown
            // whether or not it parsed: it is what the chip said either way.
            details.push(Detail::new("MRZ", types::mrz_rows(&dg1.raw_mrz).join("\n")));
            match &dg1.mrz {
                Some(mrz) => details.extend(mrz_details(mrz, signed)),
                None => details.push(Detail::new("Contents", "Could not be parsed")),
            }
        }
        ParsedDataGroup::EFDG2_3_4(biometrics) => {
            if biometrics.biometrics.is_empty() {
                let contents = match biometrics.stated_count {
                    Some(0) => "The document says none are stored",
                    _ => "No image could be read",
                };
                details.push(Detail::new("Contents", contents));
            }
            for (index, biometric) in biometrics.biometrics.iter().enumerate() {
                details.push(Detail::new(
                    &format!("Biometric {}", index + 1),
                    [
                        biometric.position.clone(),
                        Some(biometric.image_format.get_extension()),
                        Some(format!("{} bytes", biometric.data.len())),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", "),
                ));
            }
        }
        ParsedDataGroup::EFDG5(dg5) => {
            for (index, portrait) in dg5.displayed_portraits.iter().enumerate() {
                details.push(Detail::new(
                    &format!("Portrait {}", index + 1),
                    image_summary(portrait),
                ));
            }
        }
        ParsedDataGroup::EFDG7(dg7) => {
            for (index, signature) in dg7.displayed_signatures.iter().enumerate() {
                details.push(Detail::new(
                    &format!("Signature {}", index + 1),
                    image_summary(signature),
                ));
            }
        }
        ParsedDataGroup::EFDG11(dg11) => details = personal_details(dg11),
        ParsedDataGroup::EFDG12(dg12) => details = document_details(dg12),
        ParsedDataGroup::EFDG16(dg16) => {
            for (index, person) in dg16.persons.iter().enumerate() {
                let label = |field: &str| format!("Person {} {}", index + 1, field);
                let name = person.name.as_ref().map(|name| {
                    let (given_names, surname) = dg_helpers::format_mrz_name(name);
                    format!("{} {}", given_names.trim(), surname.trim())
                        .trim()
                        .to_string()
                });
                let date = person.date_recorded.as_ref().and_then(date_from_data_group);
                details.extend(Detail::optional(&label("name"), &name));
                details.extend(Detail::optional(&label("telephone"), &person.telephone));
                details.extend(Detail::optional(
                    &label("address"),
                    &separated(&person.address),
                ));
                details.extend(Detail::optional(&label("recorded on"), &date));
            }
        }
        // The three SecurityInfos files read the same way, through the same
        // describer the CLI uses, so the app and the terminal agree on what an
        // entry says. The label names the protocol as the standards do; the value
        // is what the entry says about it, curve and key size included.
        #[cfg(feature = "pace")]
        ParsedDataGroup::EFCardAccess(card_access) => {
            details = security_info_details(&card_access.security_infos)
        }
        #[cfg(feature = "pace")]
        ParsedDataGroup::EFCardSecurity(card_security) => {
            details = security_info_details(&card_security.security_infos)
        }
        #[cfg(feature = "pace")]
        ParsedDataGroup::EFDG14(dg14) => details = security_info_details(&dg14.security_infos),
        #[cfg(feature = "pace")]
        ParsedDataGroup::EFDG15(dg15) => details.push(Detail::new(
            "Active Authentication key",
            crate::dg_parsers::public_keys::describe_public_key(&dg15.public_key),
        )),
    }
    return details;
}

/// An image as one line: its format and size.
fn image_summary(image: &[u8]) -> String {
    return format!(
        "{}, {} bytes",
        crate::images::file_extension(image),
        image.len()
    );
}

/// The Document Signer's certificate and signature, as EF.SOD carries them.
#[cfg(feature = "pace")]
fn signer_details(signer: &crate::dg_parsers::certificates::SodSigner) -> Vec<Detail> {
    use crate::dg_parsers::public_keys::{describe_public_key, describe_signer_key};

    let mut details = vec![];
    if let Some(certificate) = &signer.certificate {
        details.push(Detail::new("Document Signer", certificate.subject.clone()));
        if let Some(public_key) = &certificate.public_key {
            details.push(Detail::new(
                "Document Signer key",
                describe_public_key(public_key),
            ));
        }
        details.extend(Detail::optional("Valid from", &certificate.not_before));
        details.extend(Detail::optional("Valid until", &certificate.not_after));
        details.push(Detail::new("Issued by", certificate.issuer.clone()));
        let mut issuer_signature = certificate.signature.algorithm.clone();
        if let Some(key) = describe_signer_key(&certificate.signature) {
            issuer_signature.push_str(&format!(", {}", key));
        }
        details.push(Detail::new("Issuer's signature", issuer_signature));
    }
    if let Some(signature) = &signer.signature {
        details.push(Detail::new("Signature", signature.algorithm.clone()));
    }
    return details;
}

#[cfg(feature = "pace")]
fn security_info_details(security_infos: &[types::SecurityInfo]) -> Vec<Detail> {
    return security_infos
        .iter()
        .map(|security_info| {
            let (label, value) =
                crate::dg_parsers::security_infos::describe_security_info(security_info);
            Detail::new(&label, value)
        })
        .collect();
}

/// Name the data groups behind EF.COM's list of tags.
fn data_group_names(tags: &[u8]) -> Vec<String> {
    return tags
        .iter()
        .map(|tag| {
            types::DATA_GROUPS
                .iter()
                .find(|dg_info| dg_info.in_lds1 && dg_info.tag == *tag)
                .map_or_else(
                    || format!("0x{:02X}", tag),
                    |dg_info| dg_info.name.to_string(),
                )
        })
        .collect();
}

/// YYMMDD from an MRZ as YYYY-MM-DD.
fn iso_date_from_mrz(date: &String, kind: DateKind) -> Option<String> {
    let (day, month, year) = dg_helpers::parse_mrz_date(date, kind)?;
    return Some(format!("{:04}-{:02}-{:02}", year, month, day));
}

/// A date field as written, when it is not one passauf can read but does say something.
fn raw_date(date: &String) -> Option<String> {
    return Some(date.clone()).filter(|date| !date.trim_matches('<').is_empty());
}

/// YYYYMMDD from a data group as YYYY-MM-DD, or as written when it is not a date.
fn date_from_data_group(date: &String) -> Option<String> {
    return iso_date_from_data_group(date).or_else(|| raw_date(date));
}

/// YYYYMMDD from a data group as YYYY-MM-DD.
fn iso_date_from_data_group(date: &String) -> Option<String> {
    let (day, month, year) = dg_helpers::parse_dg_date(date)?;
    return Some(format!("{:04}-{:02}-{:02}", year, month, day));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_of_an_address_are_separated_by_commas() {
        let written = |text: &str| separated(&Some(text.to_string())).unwrap();
        assert_eq!(
            written("123 MAPLE RD<ANYTOWN<MN"),
            "123 MAPLE RD, ANYTOWN, MN"
        );
        assert_eq!(written("ZENITH<<UTOPIA<<<"), "ZENITH, UTOPIA");
        assert_eq!(written("ZENITH"), "ZENITH");
        assert_eq!(separated(&None), None);
    }

    /// The exact key names the Android app decodes. A rename on this side
    /// without one on that side leaves the app silently reading defaults,
    /// which is how readBinaryFiles went missing in the first place.
    /// What the app is actually handed for a read opened from a file.
    ///
    /// The library checks the data groups against the security object beside them and
    /// says so in the log, so anything the app fails to act on has gone missing between
    /// there and here.
    #[test]
    fn an_import_reports_its_integrity_check() {
        use sha2::Digest;
        let dg1 = b"\x61\x0BP<UTOTEST".to_vec();
        let digest = sha2::Sha256::digest(&dg1).to_vec();
        let files = vec![
            ("X-EF_DG1.bin".to_string(), dg1),
            (
                "X-EF_SOD.bin".to_string(),
                crate::session::import_tests::sod_over(&[(1, digest)]),
            ),
        ];
        let read = crate::session::read_from_files(&files);
        let json = serde_json::to_string(&build(&read, vec![])).unwrap();

        assert!(json.contains("\"securityObjectRead\":true"), "{}", json);
        assert!(json.contains("\"checked\":[1]"), "{}", json);
        // No session, so no Chip Authentication result either, not "not attempted".
        assert!(!json.contains("\"chipAuthentication\""), "{}", json);
        assert!(!json.contains("\"activeAuthentication\""), "{}", json);
        assert!(!json.contains("\"authentication\""), "{}", json);
    }

    /// BAC on a document that offers PACE is a fallback, and the app has to be able to
    /// say so rather than that there was nothing better.
    #[cfg(feature = "pace")]
    #[test]
    fn says_whether_pace_was_offered_whatever_was_used() {
        // One PACEInfo on BrainpoolP256r1, with the mapping's arc left to fill in.
        let card_access = |mapping: u8| {
            vec![
                0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
                mapping, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0D,
            ]
        };
        let offered = |files: Vec<(String, Vec<u8>)>| {
            let mut read = crate::session::read_from_files(&files);
            read.authentication = Some(Authentication::Bac);
            let report = build(&read, vec![]);
            (
                report.authentication.unwrap().pace_offered,
                report.chip_authentication.unwrap().offered,
            )
        };
        let name = || "X-EF_CardAccess.bin".to_string();
        assert_eq!(offered(vec![]), (false, false));
        assert_eq!(offered(vec![(name(), card_access(0x02))]), (true, false));
        assert_eq!(offered(vec![(name(), card_access(0x06))]), (true, true));
    }

    #[test]
    fn serializes_the_keys_the_app_expects() {
        let report = Report {
            ok: true,
            error_kind: None,
            authentication: Some(AuthenticationReport {
                method: "PACE".to_string(),
                pace_offered: true,
                algorithm: Some("PACE-ECDH-CAM-AES-CBC-CMAC-256".to_string()),
            }),
            chip_authentication: Some(ChipAuthenticationReport {
                status: "passed".to_string(),
                method: Some("mapping".to_string()),
                offered: true,
                source: Some("EF.CardSecurity".to_string()),
                curve: Some("brainpoolP256r1".to_string()),
            }),
            active_authentication: Some(ActiveAuthenticationReport {
                status: "passed".to_string(),
                key: Some("RSA, 1024-bit".to_string()),
                hash: Some("SHA-256".to_string()),
            }),
            terminal_authentication: Some(TerminalAuthenticationReport {
                status: "passed".to_string(),
                terminal: Some("UTIS00001".to_string()),
            }),
            integrity: Some(IntegrityReport {
                security_object_read: true,
                hash_algorithm: Some("SHA-256".to_string()),
                consistent: true,
                checked: vec![1, 2],
                mismatched: vec![],
                unchecked: vec![],
                uncovered: vec![],
                missing_from_ef_com: vec![],
            }),
            cryptography: vec![CryptographyEntry {
                mechanism: "PACE".to_string(),
                description: "PACE-ECDH-Generic Mapping with AES-CBC-CMAC-128 on \
                              BrainpoolP256r1 (domain parameter 13)"
                    .to_string(),
                source: "EF.CardAccess".to_string(),
            }],
            card_access_check: Some(CardAccessCheckReport {
                status: "matches".to_string(),
                sources: vec!["DG14".to_string()],
                exempt: vec![],
                unconfirmed: vec![],
                missing_from_card_access: vec![],
            }),
            document: Some(DocumentReport {
                surname: Some("MUSTERMANN".to_string()),
                ..Default::default()
            }),
            files: vec![FileReport {
                name: "EF.DG1".to_string(),
                description: "Details recorded in MRZ".to_string(),
                file_id: "0x0101".to_string(),
                present: true,
                size: 93,
                hash_status: "matches".to_string(),
                expected_hash: None,
                actual_hash: None,
                dumped: vec!["x-EF_DG1.bin".to_string()],
                images: vec![],
                details: vec![Detail::new("MRZ", "P<UTO...")],
            }],
            portraits: vec!["x-EF_DG2-pic1.jpeg".to_string()],
            warnings: vec![],
            log: vec!["INFO  Selecting EF.DG1".to_string()],
            error: None,
        };

        let json = serde_json::to_string(&report).unwrap();
        for key in [
            "\"ok\"",
            "\"authentication\"",
            "\"paceOffered\"",
            "\"chipAuthentication\"",
            "\"offered\"",
            "\"activeAuthentication\":{\"status\":\"passed\",\"key\":\"RSA, 1024-bit\",\"hash\":\"SHA-256\"}",
            "\"terminalAuthentication\":{\"status\":\"passed\",\"terminal\":\"UTIS00001\"}",
            "\"method\":\"mapping\"",
            "\"integrity\"",
            "\"securityObjectRead\"",
            "\"hashAlgorithm\"",
            "\"missingFromEfCom\"",
            "\"uncovered\"",
            "\"cardAccessCheck\"",
            "\"cryptography\"",
            "\"mechanism\"",
            "\"missingFromCardAccess\"",
            "\"document\"",
            "\"surname\"",
            "\"files\"",
            "\"fileId\"",
            "\"hashStatus\"",
            "\"dumped\"",
            "\"images\"",
            "\"details\"",
            "\"portraits\"",
            "\"warnings\"",
            "\"log\"",
        ] {
            assert!(json.contains(key), "{} missing from {}", key, json);
        }
        // Absent optionals are left out rather than sent as null.
        assert!(!json.contains("\"error\""));
        println!("{}", json);
    }

    /// A face image whose format the record failed to name is dumped as
    /// .image_bin, and calling that "not an image" is what hid it from the app.
    #[test]
    fn an_unnamed_image_format_is_still_an_image() {
        assert!(is_extracted_image("x-EF_DG2-pic1.jp2"));
        assert!(is_extracted_image("x-EF_DG2-pic1.jpeg"));
        assert!(is_extracted_image("x-EF_DG2-pic1.image_bin"));
        assert!(is_extracted_image("x-EF_DG12-front.jpeg"));
        // The file's own contents are not one of its images.
        assert!(!is_extracted_image("x-EF_DG2.bin"));
        assert!(!is_extracted_image("x-EF_DG1.bin"));
        assert!(!is_extracted_image("no-extension"));
    }

    /// The certificate in EF.SOD could sign from January to April 2024, so nobody in a
    /// document it signed was born in May.
    #[test]
    fn the_signer_settles_the_century_of_a_birth() {
        let ber = crate::helpers::encode_ber;
        let sha256 = [
            &[0x30, 0x0D, 0x06, 0x09][..],
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            &[0x05, 0x00],
        ]
        .concat();
        let hash = [&[0x02, 0x01, 0x01][..], &ber(&[0x04], &[0; 32])].concat();
        let hashes = ber(&[0x30], &ber(&[0x30], &hash));
        let security_object = [&[0x02, 0x01, 0x00][..], &sha256, &hashes].concat();
        let sod =
            crate::dg_parsers::certificates::tests::signed_sod(&ber(&[0x30], &security_object));

        let born = |birth: &str, sod: Option<&Vec<u8>>| {
            let mrz = format!(
                "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\
                 L898902C36UTO{}2F3401019ZE184226B<<<<<10",
                birth
            );
            let dg1 = ber(&[0x61], &ber(&[0x5F, 0x1F], mrz.as_bytes()));
            let mut files = vec![("x-EF_DG1.bin".to_string(), dg1)];
            files.extend(sod.map(|sod| ("x-EF_SOD.bin".to_string(), sod.clone())));
            let report = super::build(&crate::session::read_from_files(&files), vec![]);
            let born = report.document.unwrap().date_of_birth.unwrap();
            // The file's own page says the same.
            assert!(report
                .files
                .iter()
                .flat_map(|file| &file.details)
                .any(|detail| detail.label == "Date of birth" && detail.value == born));
            return born;
        };
        assert_eq!(born("240501", Some(&sod)), "1924-05-01");
        assert_eq!(born("240301", Some(&sod)), "2024-03-01");
        assert_eq!(born("240501", None), "2024-05-01");
    }

    /// The app shows dates as ISO and formats them itself, so a two-digit year
    /// has to have been resolved by the time it gets there.
    #[test]
    fn renders_dates_the_app_can_parse() {
        assert_eq!(
            iso_date_from_mrz(&"030201".to_string(), DateKind::Past),
            Some("2003-02-01".to_string())
        );
        assert_eq!(
            iso_date_from_mrz(&"850201".to_string(), DateKind::Past),
            Some("1985-02-01".to_string())
        );
        assert_eq!(
            iso_date_from_data_group(&"20030201".to_string()),
            Some("2003-02-01".to_string())
        );
        // A field the document filled with something else must not become a
        // wrong-looking date.
        assert_eq!(iso_date_from_mrz(&"".to_string(), DateKind::Past), None);
        assert_eq!(
            iso_date_from_mrz(&"AB0201".to_string(), DateKind::Past),
            None
        );
        // But it is still shown, as written.
        assert_eq!(raw_date(&"8501<<".to_string()), Some("8501<<".to_string()));
        assert_eq!(raw_date(&"".to_string()), None);
    }

    /// EF.COM lists tags, and a tag means nothing to someone reading the screen.
    #[test]
    fn names_the_data_groups_ef_com_lists() {
        assert_eq!(
            data_group_names(&[0x61, 0x75, 0x6e]),
            vec!["EF.DG1", "EF.DG2", "EF.DG14"]
        );
        // An unknown tag still has to show up rather than vanish.
        assert_eq!(data_group_names(&[0x01]), vec!["0x01"]);
    }

    /// The MRZ splits names on `<<`, which is not how anyone wants to read them.
    #[test]
    fn splits_the_holders_name() {
        let mut document = DocumentReport::default();
        // The specimen from ICAO 9303 p4, Appendix B.
        let mrz = types::MRZ::deserialize(
            &"P<UTOMUSTERMANN<<ERIKA<<<<<<<<<<<<<<<<<<<<<<\
              L898902C36UTO7408122F1204159ZE184226B<<<<<10"
                .to_string(),
        )
        .unwrap();
        fill_from_mrz(&mut document, &mrz, None);

        assert_eq!(document.surname, Some("MUSTERMANN".to_string()));
        assert_eq!(document.given_names, Some("ERIKA".to_string()));
        assert_eq!(document.document_number, Some("L898902C3".to_string()));
        assert_eq!(document.date_of_birth, Some("1974-08-12".to_string()));
        assert_eq!(document.date_of_expiry, Some("2012-04-15".to_string()));
        assert_eq!(document.sex, Some("Female".to_string()));
        assert_eq!(document.mrz_format, Some("TD3 (passport)".to_string()));
        // Utopia is 9303's own specimen state, and saying so is the point: a
        // document claiming it is a sample rather than anybody's passport.
        assert_eq!(
            document.issuing_state,
            Some("Utopia (specimen) (UTO)".to_string())
        );
    }

    /// TD1 is the card and TD3 is the book, and it is easy to say it backwards.
    ///
    /// Three rows of thirty fit an ID-1 card (9303 Part 5); two rows of
    /// forty-four fit a passport page (Part 4). The numbers give no hint which
    /// way round that goes, so the one thing this row is for is the one thing
    /// worth pinning down.
    #[test]
    fn says_which_layout_goes_on_which_document() {
        assert_eq!(describe_mrz_format("TD1"), "TD1 (ID card)");
        assert_eq!(describe_mrz_format("TD3"), "TD3 (passport)");
        // A layout passauf does not parse yet must not acquire a guess.
        assert_eq!(describe_mrz_format("TD2"), "TD2");
    }

    /// Germany's code is one letter, and the whole path has to survive it.
    ///
    /// The MRZ prints `D<<` and the filler comes off before anything else sees
    /// it, so the code that reaches the table is `D` and not `DEU`. Every other
    /// state in the world is three characters, which is exactly how a lookup
    /// that assumes three characters gets written and never noticed.
    #[test]
    fn names_the_state_whose_code_is_one_letter() {
        let mut document = DocumentReport::default();
        let mrz = types::MRZ::deserialize(
            &"P<D<<MUSTERMANN<<ERIKA<<<<<<<<<<<<<<<<<<<<<<\
              C01X00T478D<<6408125F2702283<<<<<<<<<<<<<<04"
                .to_string(),
        )
        .unwrap();
        fill_from_mrz(&mut document, &mrz, None);

        assert_eq!(document.issuing_state, Some("Germany (D)".to_string()));
        assert_eq!(document.nationality, Some("Germany (D)".to_string()));
        assert_eq!(document.mrz_checksums_valid, Some(true));
    }

    /// A DG11 carrying nothing but the two name fields.
    fn named(full_name: &str, other_names: Option<Vec<String>>) -> types::EFDG11 {
        return types::EFDG11 {
            full_name: Some(full_name.to_string()),
            other_names,
            personal_number: None,
            full_date_of_birth: None,
            place_of_birth: None,
            permanent_address: None,
            telephone: None,
            profession: None,
            title: None,
            personal_summary: None,
            proof_of_citizenship: None,
            other_valid_td_numbers: None,
            custody_information: None,
        };
    }

    /// The other-names group belongs on the heading with the name.
    ///
    /// Some issuers file the family name there rather than in 5F0E, and from
    /// outside the document that is indistinguishable from a name the holder is
    /// also known by. Bracketing it reads correctly either way; leaving it off
    /// drops a family name for the issuers that do the first thing.
    #[test]
    fn heads_the_result_with_every_name_the_document_gave() {
        assert_eq!(
            dg11_display_name(&named("MUSTERMANN<<ERIKA", None)),
            Some("ERIKA MUSTERMANN".to_string())
        );
        // The family name filed in the other-names group.
        assert_eq!(
            dg11_display_name(&named("GENOVEVA", Some(vec!["BAUER".to_string()]))),
            Some("GENOVEVA (BAUER)".to_string())
        );
        // And the same shape when the group means what 9303 says it means.
        assert_eq!(
            dg11_display_name(&named(
                "MUSTERMANN<<ERIKA",
                Some(vec!["SCHMIDT".to_string(), "VON HOFFMANN".to_string()]),
            )),
            Some("ERIKA MUSTERMANN (SCHMIDT, VON HOFFMANN)".to_string())
        );
        // An empty group must not leave an empty pair of brackets behind.
        assert_eq!(
            dg11_display_name(&named("MUSTERMANN<<ERIKA", Some(vec![]))),
            Some("ERIKA MUSTERMANN".to_string())
        );

        // The details card keeps them apart, since it has a row for each.
        let dg11 = named("GENOVEVA", Some(vec!["BAUER".to_string()]));
        let details = personal_details(&dg11);
        assert_eq!(details[0].label, "Full name");
        assert_eq!(details[0].value, "GENOVEVA");
        assert_eq!(details[1].label, "Other names");
        assert_eq!(details[1].value, "BAUER");
    }

    /// EF.DG1 shows the zone and what was read out of it, side by side.
    #[test]
    fn spells_out_what_the_zone_says() {
        let mrz = types::MRZ::deserialize(
            &"P<UTOMUSTERMANN<<ERIKA<<<<<<<<<<<<<<<<<<<<<<\
              L898902C36UTO7408122F1204159ZE184226B<<<<<10"
                .to_string(),
        )
        .unwrap();
        let details = mrz_details(&mrz, None);
        let row = |label: &str| {
            details
                .iter()
                .find(|detail| detail.label == label)
                .map(|detail| detail.value.clone())
        };

        assert_eq!(row("Document number"), Some("L898902C3".to_string()));
        assert_eq!(row("Surname"), Some("MUSTERMANN".to_string()));
        assert_eq!(row("Given names"), Some("ERIKA".to_string()));
        assert_eq!(row("Date of birth"), Some("1974-08-12".to_string()));
        assert_eq!(row("Check digits"), Some("All 5 valid".to_string()));
        // The zone itself is not one of these rows; the caller adds it above them.
        assert_eq!(row("MRZ"), None);
    }

    /// Germany's eID card for EU citizens, whose DG1 names the card and stops there.
    #[test]
    fn a_blank_zone_shows_what_it_says_and_nothing_it_does_not() {
        let raw_mrz = format!("{:<<90}", "UBD");
        let mrz = types::MRZ::deserialize(&raw_mrz).unwrap();
        let mut document = DocumentReport::default();
        fill_from_mrz(&mut document, &mrz, None);
        assert_eq!(document.mrz_checksums_valid, None);
        assert_eq!(document.document_number, None);
        assert_eq!(document.sex, None);

        let rows = details(
            &ParsedDataGroup::EFDG1(types::EFDG1 {
                raw_mrz,
                mrz: Some(mrz),
            }),
            None,
        );
        let filler = "<".repeat(30);
        let first = format!("{:<<30}", "UBD");
        let zone = [first.as_str(), filler.as_str(), filler.as_str()].join("\n");
        assert_eq!(
            rows.iter()
                .map(|row| (row.label.as_str(), row.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("MRZ", zone.as_str()),
                ("Format", "TD1 (ID card)"),
                ("Document code", "UB"),
                ("Document type", "eID Card for EU Citizens"),
                ("Issuing state", "Germany (D)"),
                ("Check digits", "Not present"),
            ]
        );
    }

    #[test]
    fn a_zone_that_did_not_parse_is_shown_anyway() {
        let rows = details(
            &ParsedDataGroup::EFDG1(types::EFDG1 {
                raw_mrz: "NOT AN MRZ".to_string(),
                mrz: None,
            }),
            None,
        );
        assert_eq!(rows[0].value, "NOT AN MRZ");
        assert_eq!(rows[1].value, "Could not be parsed");
    }

    /// The app names the protocol next to every outcome that has one.
    #[test]
    fn says_which_chip_authentication_ran() {
        use ChipAuthenticationMethod::{Mapping, Standalone};
        let method = |outcome| super::chip_authentication(&outcome, true).method;
        for (sent, expected) in [(Mapping, "mapping"), (Standalone, "standalone")] {
            let failed = ChipAuthentication::Failed { method: sent };
            assert_eq!(method(failed).as_deref(), Some(expected));
        }
        let no_key = method(ChipAuthentication::NoKeyAvailable);
        assert_eq!(no_key.as_deref(), Some("mapping"));
        let incomplete = method(ChipAuthentication::Incomplete);
        assert_eq!(incomplete.as_deref(), Some("standalone"));
        assert_eq!(method(ChipAuthentication::NotAttempted), None);
    }

    /// EF.SOD hashes the LDS1 data groups and nothing else, so the files outside
    /// it are not "unchecked" — there was never a check for them to have missed.
    #[test]
    fn does_not_claim_a_check_was_skipped_for_files_it_never_covers() {
        let uncoverable = [
            "EF.COM",
            "EF.SOD",
            "EF.CardAccess",
            "EF.CardSecurity",
            "EF.DIR",
            "EF.ATR/INFO",
        ];
        for dg_info in types::DATA_GROUPS.iter() {
            let file = FileRead {
                name: dg_info.name,
                description: dg_info.description,
                file_id: dg_info.file_id,
                data: Some(vec![]),
                parsed: None,
                hash: HashCheck::NotCovered,
                dumped: vec![],
            };
            let expected = if uncoverable.contains(&dg_info.name) {
                "notApplicable"
            } else {
                "notCovered"
            };
            assert_eq!(
                super::file(&file, None).hash_status,
                expected,
                "{} reported the wrong hash status",
                dg_info.name
            );
        }
    }
}
