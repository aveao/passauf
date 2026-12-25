use iso7816_tlv::ber;
#[cfg(feature = "cli")]
use simplelog::info;
use simplelog::warn;
#[cfg(feature = "cli")]
use std::cmp::max;
use std::collections::HashMap;

use crate::{helpers, types};

#[cfg(feature = "cli")]
pub(crate) const SECTION_TITLE_PAD_TO_LEN: usize = 56;
#[cfg(feature = "cli")]
const PRINT_TITLE_PAD_TO_LEN: usize = 25;

pub(crate) fn tlv_get_string_value(tlvs: &HashMap<u32, &ber::Tlv>, tag: &u32) -> Option<String> {
    match tlvs.get(tag) {
        Some(data) => {
            let value_bytes = helpers::get_tlv_value_bytes(data);
            Some(decode_text(value_bytes))
        }
        None => None,
    }
}

/// Text from a data group, which ICAO 9303 p10 says is UTF-8.
///
/// Older documents and some issuers wrote Latin-1 instead. Those bytes are not valid
/// UTF-8, but every one of them is a Latin-1 character, so they still come out as the
/// text the issuer meant rather than as nothing.
pub(crate) fn decode_text(bytes: Vec<u8>) -> String {
    return match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            warn!("Text in a data group is not UTF-8, reading it as Latin-1.");
            error
                .into_bytes()
                .iter()
                .map(|byte| char::from(*byte))
                .collect()
        }
    };
}

/// The names in DG11's and DG12's lists of other people or names, tagged `name_tag`.
///
/// 9303 does not repeat that tag at the top level the way every other field of these
/// files appears. It wraps them in an A0 group holding a count and then one object per
/// name, which makes them invisible to a lookup over the file's own tags, so they were
/// read as absent no matter what a document put there.
///
/// One at the top level is picked up as well. Nothing in 9303 puts it there, but it
/// costs a line, and a name that a document went to the trouble of recording is worth
/// more than a point about where it belongs.
pub(crate) fn counted_names(
    tlvs: &Vec<ber::Tlv>,
    name_tag: u32,
    file_name: &str,
) -> Option<Vec<String>> {
    let mut names = read_names(&helpers::get_tlvs_by_tag(tlvs, name_tag));

    for group in helpers::get_tlvs_by_tag(tlvs, 0xA0) {
        let inside = helpers::get_tlv_constructed_value(group);
        let entries = helpers::get_tlvs_by_tag(&inside, name_tag);

        // The count the group opens with, so a document that disagrees with
        // itself says so somewhere rather than quietly coming up short.
        let claimed = tlv_get_byte(&helpers::sort_tlvs_by_tag(&inside), &0x02);
        if let Some(claimed) = claimed {
            if usize::from(claimed) != entries.len() {
                warn!(
                    "{} says it carries {} other name(s) but holds {}.",
                    file_name,
                    claimed,
                    entries.len()
                );
            }
        }
        names.append(&mut read_names(&entries));
    }

    if names.is_empty() {
        return None;
    }
    return Some(names);
}

/// Each of those TLVs as a name, with the MRZ's filler turned back into spaces.
fn read_names(tlvs: &[&ber::Tlv]) -> Vec<String> {
    return tlvs
        .iter()
        .map(|tlv| decode_text(helpers::get_tlv_value_bytes(tlv)))
        .map(|name| name.replace('<', " ").trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
}

pub(crate) fn tlv_get_bytes(tlvs: &HashMap<u32, &ber::Tlv>, tag: &u32) -> Option<Vec<u8>> {
    match tlvs.get(tag) {
        Some(data) => Some(helpers::get_tlv_value_bytes(data)),
        None => None,
    }
}

pub(crate) fn tlv_get_byte(tlvs: &HashMap<u32, &ber::Tlv>, tag: &u32) -> Option<u8> {
    match tlvs.get(tag) {
        Some(data) => helpers::get_tlv_value_bytes(data).first().copied(),
        None => None,
    }
}

/// Remove the < characters at the end of the given string.
pub fn remove_mrz_padding(text: &String) -> String {
    return text.trim_end_matches('<').to_string();
}

/// Formats a name from an MRZ.
///
/// Returns (first_name, last_name).
/// If no last name is present, returns (full_name, empty).
pub fn format_mrz_name(text: &String) -> (String, String) {
    let name_with_spaces = text.replace("<", " ");
    // Last name is separated by <<.
    let last_name_index = text.find("<<");
    match last_name_index {
        Some(index) => {
            return (
                // + 2 here for the length of <<
                name_with_spaces[index + 2..].to_string(),
                name_with_spaces[0..index].to_string(),
            );
        }
        None => {
            return (name_with_spaces.to_string(), "".to_string());
        }
    }
}

/// Converts an UTF-8/ASCII text to its number representations.
///
/// All values in text must be in ASCII 0-9 range (48-57), else it returns None.
pub fn text_to_numeric(text: &String) -> Option<Vec<u8>> {
    let mut result_vec: Vec<u8> = vec![];
    for character in text.as_bytes() {
        match character {
            b'0'..=b'9' => {
                result_vec.push(character - b'0');
            }
            _ => {
                return None;
            }
        }
    }
    return Some(result_vec);
}

/// Which way a two-digit year leans.
///
/// An MRZ writes YYMMDD, so the century has to be guessed, and the right guess depends
/// on what the date is of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DateKind<'a> {
    /// Something that has already happened, such as a date of issue. The latest century
    /// that does not put it in the future.
    Past,
    /// A date of birth, which is in the past as well, and not after the date of expiry
    /// (YYMMDD) in the same document: 20 on one that expired in 2010 is 1920. Not after
    /// the document was signed either, when that is known.
    Birth {
        expiry: &'a str,
        signed: Option<SigningPeriod>,
    },
    /// A date of expiry, from [`FIRST_EXPIRY_YEAR`] on, and from when the document can
    /// have been signed.
    Expiry { signed: Option<SigningPeriod> },
}

/// Year, month and day, in the order that compares.
pub type YearMonthDay = (u16, u8, u8);

/// When a document can have been signed, by the certificate of the key that signed it.
///
/// Nothing has verified that certificate. That is enough for choosing between two
/// centuries, and for nothing else.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SigningPeriod {
    /// The certificate's first day.
    pub from: YearMonthDay,
    /// The last day its key may sign on. ICAO 9303 p12 has every Document Signer
    /// certificate say so, and recommends three months at the most.
    pub until: Option<YearMonthDay>,
}

/// The first year a document with a chip can have expired in.
///
/// The first passports made to ICAO's specification for the chip were issued in 2004, and
/// none expired before it was issued. A hundred years from there make every two digits
/// mean one year, so 99 is 2099, however unlikely that is, and not 1999.
const FIRST_EXPIRY_YEAR: u16 = 2004;

/// Parses a date from a DG. YYYYMMDD, as 9303 has it.
///
/// Six digits are taken as the MRZ's YYMMDD and read the same way. Issuers do
/// write them: a data group gives four year digits precisely so that nobody has
/// to guess the century, and one that fills the field with the MRZ's format
/// instead has thrown that away. Reading it anyway beats dropping a date of
/// birth on the floor, but it inherits the MRZ's guess along with its format.
/// The dates a data group holds this way are birth and issue, both in the past.
///
/// Returns (DD, MM, YYYY) if it is in either format and a real date, else None.
pub fn parse_dg_date(text: &String) -> Option<(u8, u8, u16)> {
    if text.len() == 6 {
        return parse_mrz_date(text, DateKind::Past);
    }
    if text.len() != 8 {
        return None;
    }
    let date_numbers = text_to_numeric(text)?;
    return checked_date(
        date_numbers[6] * 10 + date_numbers[7],
        date_numbers[4] * 10 + date_numbers[5],
        (date_numbers[0] as u16 * 1000)
            + (date_numbers[1] as u16 * 100)
            + (date_numbers[2] as u16 * 10)
            + (date_numbers[3] as u16),
    );
}

/// Parses a date from MRZ. Must be in YYMMDD format.
///
/// Returns (DD, MM, YYYY) if it is in correct format and a real date, else None.
pub fn parse_mrz_date(text: &String, kind: DateKind) -> Option<(u8, u8, u16)> {
    return parse_mrz_date_in(text, kind, current_year());
}

/// [`parse_mrz_date`], as if it were `this_year`.
pub(crate) fn parse_mrz_date_in(
    text: &String,
    kind: DateKind,
    this_year: u16,
) -> Option<(u8, u8, u16)> {
    if text.len() != 6 {
        return None;
    }
    let date_numbers = text_to_numeric(text)?;
    let short_year = ((date_numbers[0] * 10) + date_numbers[1]) as u16;
    let month = date_numbers[2] * 10 + date_numbers[3];
    let day = date_numbers[4] * 10 + date_numbers[5];
    // The year ending in these two digits in the same century as `year`.
    let near = |year: u16| year - year % 100 + short_year;

    let year = if let DateKind::Expiry { signed } = kind {
        let mut earliest = (FIRST_EXPIRY_YEAR, 1, 1);
        if let Some(signed) = signed {
            earliest = earliest.max(signed.from);
        }
        let year = near(earliest.0);
        if (year, month, day) < earliest {
            year + 100
        } else {
            year
        }
    } else {
        let mut latest = (this_year, 12, 31);
        if let DateKind::Birth { expiry, signed } = kind {
            let expiry = expiry.to_string();
            let expiry = parse_mrz_date_in(&expiry, DateKind::Expiry { signed }, this_year);
            if let Some((day, month, year)) = expiry {
                latest = latest.min((year, month, day));
            }
            if let Some(until) = signed.and_then(|signed| signed.until) {
                latest = latest.min(until);
            }
        }
        let year = near(latest.0);
        if (year, month, day) > latest {
            year - 100
        } else {
            year
        }
    };
    return checked_date(day, month, year);
}

/// (DD, MM, YYYY), if that day exists. Some issuers write 00 for a day or month
/// nobody knows, and that is not a date to show as one.
fn checked_date(day: u8, month: u8, year: u16) -> Option<(u8, u8, u16)> {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days_in_month {
        return None;
    }
    return Some((day, month, year));
}

/// The current year, by the system clock.
fn current_year() -> u16 {
    return year_from_days((helpers::unix_time() / 86_400) as i64);
}

/// The year a day falls in, counting days from 1970-01-01. Howard Hinnant's
/// civil_from_days, cut down to the year.
fn year_from_days(days: i64) -> u16 {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    // The year starts in March here, so January and February belong to the next one.
    let year = year_of_era + era * 400 + if month_index >= 10 { 1 } else { 0 };
    return year as u16;
}

/// Formats a date. Must be in (DD, MM, YYYY) format.
///
/// Returns "DD.MM.YYYY (YYYY-MM-DD)".
pub fn format_date(dd: u8, mm: u8, yyyy: u16) -> String {
    return format!(
        "{dd:02}.{mm:02}.{yyyy:04} ({yyyy:04}-{mm:02}-{dd:02})",
        dd = dd,
        mm = mm,
        yyyy = yyyy
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_section_intro(datagroup: &types::DataGroup) {
    info!("");
    info!("{}", pad_section_title(datagroup.name));
    info!("{}", pad_section_subtitle(datagroup.description));
    info!("");
}

#[cfg(feature = "cli")]
/// Pads a section title with =s up to 56 characters.
pub(crate) fn pad_section_title(text: &str) -> String {
    let text_to_pad = format!(" <blue>{}</> ", text);
    // + 9 here to account for the color tags
    return format!(
        "<b>{:=^pad_len$}</>",
        text_to_pad,
        pad_len = SECTION_TITLE_PAD_TO_LEN + 9
    );
}

#[cfg(feature = "cli")]
/// Pads a section subtitle with spaces up to 56 characters.
pub(crate) fn pad_section_subtitle(text: &str) -> String {
    let text_to_pad = format!("({})", text);
    return format!(
        "{:^pad_len$}",
        text_to_pad,
        pad_len = SECTION_TITLE_PAD_TO_LEN
    );
}

#[cfg(feature = "cli")]
fn pad_with_ellipses(text: &str) -> String {
    // max here is to avoid overflowing
    let pad_len = max(PRINT_TITLE_PAD_TO_LEN, text.len()) - text.len();
    return format!("<b>{}</>{:.<pad_len$}", text, "");
}

pub fn parse_mrz_sex(sex: char) -> String {
    // https://www.youtube.com/watch?v=HNy_retSME0
    return match sex {
        'M' => "Male".to_string(),
        'F' => "Female".to_string(),
        // ICAO gives the filler for "unspecified", and issuers that print a marker for
        // it print X. The two are not distinguishable here and do not always mean the
        // same thing, so neither reading is asserted over the other.
        'X' | '<' => "X (or unspecified)".to_string(),
        _ => sex.to_string(),
    };
}

/// Document codes that mean something particular to the state that issued them.
///
/// The second character is the issuer's to choose, so the same two letters land on
/// different documents depending on who printed them: PS is a 1954 Convention travel
/// document from Belgium, a travel document for foreigners from Italy, and a passport
/// for foreigners from Switzerland. Nothing but the pair decides it, which is why this
/// is a table of pairs rather than a rule.
///
/// Anything not listed falls through to the general rules below, so an unknown PS is
/// still reported as a passport rather than as nothing at all.
///
/// Every pair that depends on the issuer lives here, cards as much as passports, and
/// the lookup runs before any of the general rules. That makes this the one place to
/// add another: a code that means something particular to one state is a row, not a
/// condition buried in the match below, where it is invisible next to the rules that
/// hold everywhere.
const ISSUER_SPECIFIC_CODES: &[(&str, &str, &str)] = &[
    ("AUT", "PE", "Emergency Passport"),
    ("AUT", "PF", "Alien's Passport"),
    ("BEL", "ID", "ID or Residence Permit Card"),
    ("BEL", "PO", "Official Passport"),
    ("BEL", "PS", "1954 Convention Travel Document"),
    ("BGR", "IX", "Residence Permit Card"),
    ("CAN", "CA", "Permanent Resident Card"),
    ("CAN", "CR", "Permanent Resident Card"),
    ("CHE", "PA", "Passport"),
    ("CHE", "PB", "Diplomatic Passport"),
    ("CHE", "PC", "Service Passport"),
    ("CHE", "PD", "Temporary Passport"),
    ("CHE", "PE", "Diplomatic Passport"),
    ("CHE", "PF", "Service Passport"),
    ("CHE", "PM", "Passport"),
    ("CHE", "PN", "Diplomatic Passport"),
    ("CHE", "PO", "Service Passport"),
    ("CHE", "PS", "Passport for Foreigners"),
    ("CZE", "PC", "Alien's Passport"),
    ("CZE", "PU", "1951 Convention Travel Document"),
    // Germany is D and not DEU. 9303 Part 3 gives it a one letter code, the MRZ pads it
    // to D<<, and the filler comes off before this sees it. A row filed under DEU would
    // never match anything.
    ("D", "PC", "Child Passport"),
    ("D", "PO", "Official Passport"),
    // UB for Unionsbürger. Not a travel document: its DG1 is this code, the state and
    // nothing else, and no MRZ is printed on the card.
    ("D", "UB", "eID Card for EU Citizens"),
    ("DNK", "ID", "ID or Residence Permit Card"),
    ("ESP", "DV", "Travel Document"),
    ("ESP", "IX", "Residence Permit Card"),
    // Not a state. The European Union issues travel documents of its own and has a code
    // for it, and this table asks who issued a document rather than which country.
    ("EUE", "PL", "Laissez-Passer"),
    ("FRA", "CF", "Border Worker Card"),
    // Agrees with the general rule for PT. Kept as a row because the United
    // Kingdom's use of it is recorded, not inferred from the letters.
    ("GBR", "PT", "Travel Document"),
    // Croatia uses AD for residence permit cards, which is the general meaning of AD
    // anyway. AB is a different document.
    ("HRV", "AB", "Residence Card"),
    ("HRV", "IO", "ID Card"),
    ("HRV", "PI", "Travel Document"),
    ("HUN", "PH", "Seaman's Service Passport"),
    ("HUN", "PS", "Foreign Service Passport"),
    ("HUN", "PZ", "Service Passport"),
    ("IRL", "PB", "Travel Document"),
    ("ISL", "PA", "Passport"),
    ("ISL", "PF", "1951 Convention Travel Document"),
    ("ISL", "PU", "Alien's Passport"),
    ("ITA", "C<", "ID Card"),
    ("ITA", "CI", "ID Card"),
    ("ITA", "PA", "1954 Convention Travel Document"),
    ("ITA", "PS", "Travel Document for Foreigners"),
    ("LTU", "AM", "Status Certificate"),
    ("LTU", "JK", "Seaman's Book"),
    ("LTU", "PA", "1954 Convention Travel Document"),
    ("LTU", "PE", "Emergency Passport"),
    ("LTU", "PP", "1951 Convention Travel Document"),
    ("LTU", "PT", "Service Passport"),
    ("LTU", "PU", "Alien's Passport"),
    ("LVA", "IE", "ID Card for EEA Citizens"),
    ("LVA", "IN", "ID Card for Foreigners"),
    (
        "LVA",
        "PA",
        "Travel Document (Subsidiary Protection Status)",
    ),
    ("LVA", "PB", "Stateless Person Travel Document"),
    ("LVA", "PJ", "Seaman's Discharge Book"),
    ("LVA", "PN", "Alien's Passport"),
    ("LVA", "PP", "Refugee Travel Document"),
    ("NLD", "IW", "W-Type Asylum Seeker ID Card"),
    ("NLD", "PE", "Emergency Passport"),
    ("NLD", "PO", "Service Passport"),
    ("NOR", "CA", "ID Card (eMRTD-variant)"),
    ("NOR", "PU", "Alien's Passport"),
    ("NOR", "PV", "Passport"),
    ("NOR", "XA", "ID Card (non-eMRTD-variant)"),
    // Poland spells out what its residence documents are for, down to whether the
    // holder is the family member of an EEA or a UK citizen. Every one of these was a
    // flat "Residence Permit Card" until the distinctions arrived.
    (
        "POL",
        "IB",
        "Document Certifying Permanent Residence (UK Citizen)",
    ),
    ("POL", "IE", "Residence Card (EEA Family Member)"),
    ("POL", "IF", "Residence Card (UK Family Member)"),
    ("POL", "IK", "Permanent Residence Card (UK Family Member)"),
    ("POL", "IO", "Foreigner ID Document"),
    ("POL", "IR", "Residence Permit"),
    ("POL", "IS", "Permanent Residence Card (EEA Family Member)"),
    (
        "POL",
        "IT",
        "Foreigner's Temporary ID Document (International Protection Applicant)",
    ),
    (
        "POL",
        "IW",
        "Certificate of Registration of Stay (UK Citizen)",
    ),
    ("POL", "IZ", "Temporary Foreigner ID Certificate"),
    ("POL", "PC", "1951 Convention Travel Document"),
    ("POL", "PG", "1951 Convention Travel Document"),
    ("POL", "PM", "Seaman's Book"),
    ("POL", "PP", "Travel Document for an Alien"),
    ("POL", "PT", "Temporary Passport"),
    ("ROU", "PE", "Passport"),
    ("ROU", "PT", "Temporary Passport"),
    ("SVK", "PA", "1954 Convention Travel Document"),
    ("SVK", "PB", "1951 Convention Travel Document"),
    ("SVK", "PC", "Alien's Passport"),
    ("SWE", "CR", "EU (Permanent) Residence Card"),
    ("SWE", "PE", "Emergency Passport"),
    ("SWE", "S<", "Seaman's Discharge Book"),
    // 9303 Part 5 says a card code starts with A, C or I, and V is not to be used
    // at all. The United States issues a border crossing card as VB regardless,
    // which the general rules would otherwise report as disallowed rather than as
    // the document somebody is holding.
    ("USA", "C1", "Permanent Resident Card (Green Card)"),
    ("USA", "VB", "Border Crossing Card"),
];

/// A nationality or issuing state code as something readable, code included.
///
/// Both parts, always. The name is what the field means and three letters are
/// not, but the code is what the document actually says, and it is the form
/// every other system and every standard refers to — so dropping it would make
/// the screen harder to check the document against, not easier. The same
/// reasoning the protocol identifiers get.
///
/// A code nothing defines is returned alone. Issuers do print codes that no
/// standard lists, and inventing a name for one would be worse than three
/// letters that can be looked up.
pub fn format_country_code(code: &String) -> String {
    return match types::describe_country_code(code) {
        Some(name) => format!("{} ({})", name, code),
        None => code.to_string(),
    };
}

pub fn parse_mrz_document_code(document_code: &String, country_code: &String) -> String {
    // https://ave.zone/tech/emrtd-data-quirks see document type codes
    if document_code.len() != 2 {
        return document_code.to_string();
    }
    // Who printed it settles it, where the pair is known.
    if let Some((_, _, description)) = ISSUER_SPECIFIC_CODES
        .iter()
        .find(|(state, code, _)| *state == country_code && *code == document_code)
    {
        return description.to_string();
    }

    // ICAO 9303 part 5, edition 8, 4.2.2.3 Note k:
    // "The first character shall be A, C or I. Historically these three characters were chosen for their ease of
    // recognition in the OCR-B character set. The second character shall be at the discretion of the issuing State or
    // organization except that i) V shall not be used, ii) I shall not be used after A (i.e. AI), and iii) C shall not be used
    // after A (i.e. AC) except in the crew member certificate."

    // What follows holds wherever the document came from. Anything that does not is a
    // row in ISSUER_SPECIFIC_CODES above, which has already had its turn.
    match document_code.as_str() {
        "I<" | "ID" => {
            return "ID Card".to_string();
        }
        "IP" => {
            return "Passport Card".to_string();
        }
        "PD" => {
            return "Diplomatic Passport".to_string();
        }
        "PS" => {
            return "Service Passport".to_string();
        }
        "PT" => {
            return "Travel Document".to_string();
        }
        "PR" => {
            return "1951 Convention Travel Document".to_string();
        }
        "AD" | "AR" | "AT" | "CR" | "IR" | "IT" | "RP" | "RT" => {
            return "Residence Permit Card".to_string();
        }
        "AI" | "CV" | "AC" => {
            return format!("{} (Disallowed by ICAO 9303, Part 5)", document_code);
        }
        _ => {}
    }

    match document_code.chars().nth(0).unwrap() {
        'P' => {
            return "Passport".to_string();
        }
        'I' | 'C' => {
            return "ID Card (likely)".to_string();
        }
        'V' => {
            return format!("{} (Disallowed by ICAO 9303, Part 5)", document_code);
        }
        _ => {}
    }
    return format!(
        "Unknown document {} (please open an issue on https://github.com/aveao/passauf )",
        document_code
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_string_element(title: &str, value: &String) {
    info!(
        "{} <yellow>{}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(value)
    );
}

/// Print whether the MRZ's check digits hold, in the color that goes with it.
///
/// Its own function because everything else printed comes from the document, and has
/// its markup escaped.
#[cfg(feature = "cli")]
pub(crate) fn print_checksum_result(all_valid: bool) {
    let title = pad_with_ellipses("MRZ Checksums");
    if all_valid {
        info!("{} <green>All valid!</>", title);
    } else {
        info!("{} <red>Mismatches found!</>", title);
    }
}

#[cfg(feature = "cli")]
pub(crate) fn print_option_string_element(title: &str, value: &Option<String>) {
    if value.is_none() {
        return;
    }
    info!(
        "{} <yellow>{}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(&value.clone().unwrap())
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_option_string_element_as_name(title: &str, value: &Option<String>) {
    if value.is_none() {
        return;
    }
    let text = value.clone().unwrap();
    let (first_name, last_name) = format_mrz_name(&text);
    info!(
        "{} <yellow>{} {}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(&first_name),
        helpers::for_terminal(&last_name)
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_string_element_as_name(title: &str, value: &String) {
    let (first_name, last_name) = format_mrz_name(value);
    info!(
        "{} <yellow>{} {}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(&first_name),
        helpers::for_terminal(&last_name)
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_string_element_as_mrz_date(title: &str, value: &String, kind: DateKind) {
    // ICAO allows fillers for a part of a date nobody knows, such as 8501<<, so a
    // date that does not parse is still printed as it stands.
    let date_str = match parse_mrz_date(&value, kind) {
        Some((dd, mm, yyyy)) => format_date(dd, mm, yyyy),
        None => value.clone(),
    };
    info!(
        "{} <yellow>{}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(&date_str)
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_option_string_element_as_dg_date(title: &str, value: &Option<String>) {
    if value.is_none() {
        return;
    }
    let text = value.clone().unwrap();
    let date_str = match parse_dg_date(&text) {
        Some((dd, mm, yyyy)) => format_date(dd, mm, yyyy),
        None => text,
    };
    info!(
        "{} <yellow>{}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(&date_str)
    );
}

#[cfg(feature = "cli")]
pub(crate) fn print_option_binary_element<T>(title: &str, value: &Option<T>)
where
    T: IntoIterator + Clone + std::fmt::Debug,
    T::IntoIter: ExactSizeIterator,
{
    // "baby's first generic"
    if value.is_none() {
        return;
    }
    // needing to clone sucks here, can we do better?
    let data = value.clone().unwrap();
    let data_iter = data.clone().into_iter();
    // magic number
    if data_iter.len() > 128 {
        info!(
            "{} <yellow>[Binary File of {} bytes]</>",
            pad_with_ellipses(title),
            data_iter.len()
        );
    } else {
        info!("{} <yellow>{:02x?}</>", pad_with_ellipses(title), data);
    }
}

#[cfg(feature = "cli")]
pub(crate) fn print_option_debug_element<T>(title: &str, value: &Option<T>)
where
    T: std::fmt::Debug + Clone,
{
    // "baby's second generic"
    if value.is_none() {
        return;
    }
    // Debug formatting already escapes control characters, but not markup.
    info!(
        "{} <yellow>{}</>",
        pad_with_ellipses(title),
        helpers::for_terminal(&format!("{:02x?}", value.clone().unwrap()))
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_value_has_no_first_byte() {
        let parsed = ber::Tlv::parse(&[0xA1, 0x02, 0x82, 0x00]).0.unwrap();
        let children = helpers::get_tlv_constructed_value(&parsed);
        let tlvs = helpers::sort_tlvs_by_tag(&children);
        assert_eq!(tlv_get_byte(&tlvs, &0x82), None);
    }

    #[test]
    fn a_date_of_birth_is_never_in_the_future() {
        let date = |text: &str| parse_mrz_date_in(&text.to_string(), DateKind::Past, 2026);
        assert_eq!(date("350101"), Some((1, 1, 1935)));
        assert_eq!(date("260101"), Some((1, 1, 2026)));
        assert_eq!(date("270101"), Some((1, 1, 1927)));
        assert_eq!(date("850201"), Some((1, 2, 1985)));
        assert_eq!(date("030201"), Some((1, 2, 2003)));
    }

    #[test]
    fn an_expiry_date_can_lie_ahead() {
        let date = |text: &str| {
            parse_mrz_date_in(&text.to_string(), DateKind::Expiry { signed: None }, 2026)
        };
        assert_eq!(date("360101"), Some((1, 1, 2036)));
        assert_eq!(date("470101"), Some((1, 1, 2047)));
    }

    /// Nothing with a chip expired before there were documents with one.
    #[test]
    fn an_expiry_date_is_not_before_the_first_chips() {
        for this_year in [2026, 2060] {
            let date = |text: &str| {
                parse_mrz_date_in(
                    &text.to_string(),
                    DateKind::Expiry { signed: None },
                    this_year,
                )
            };
            assert_eq!(date("990909"), Some((9, 9, 2099)));
            assert_eq!(date("040101"), Some((1, 1, 2004)));
            assert_eq!(date("031231"), Some((31, 12, 2103)));
        }
    }

    #[test]
    fn nobody_is_born_after_their_document_expires() {
        let date = |text: &str, expiry: &str| {
            parse_mrz_date_in(
                &text.to_string(),
                DateKind::Birth {
                    expiry,
                    signed: None,
                },
                2026,
            )
        };
        assert_eq!(date("200301", "100301"), Some((1, 3, 1920)));
        assert_eq!(date("200301", "200228"), Some((1, 3, 1920)));
        assert_eq!(date("200301", "300301"), Some((1, 3, 2020)));
        assert_eq!(date("260301", "990909"), Some((1, 3, 2026)));
        // An expiry that is not a date says nothing about the birth.
        assert_eq!(date("200301", "<<<<<<"), Some((1, 3, 2020)));
    }

    /// Somebody of 95 whose document runs to 2025 was not born in 2020, which only when it
    /// was signed can tell.
    #[test]
    fn the_signer_says_when_a_document_can_have_been_issued() {
        let signed = Some(SigningPeriod {
            from: (2015, 6, 1),
            until: Some((2015, 9, 1)),
        });
        let birth = |text: &str| {
            let kind = DateKind::Birth {
                expiry: "250701",
                signed,
            };
            return parse_mrz_date_in(&text.to_string(), kind, 2026);
        };
        assert_eq!(birth("200301"), Some((1, 3, 1920)));
        assert_eq!(birth("150902"), Some((2, 9, 1915)));
        // A child a few weeks old.
        assert_eq!(birth("150801"), Some((1, 8, 2015)));

        let expiry =
            |text: &str| parse_mrz_date_in(&text.to_string(), DateKind::Expiry { signed }, 2026);
        assert_eq!(expiry("250701"), Some((1, 7, 2025)));
        assert_eq!(expiry("150601"), Some((1, 6, 2015)));
        assert_eq!(expiry("150531"), Some((31, 5, 2115)));
    }

    #[test]
    fn days_that_do_not_exist_are_not_dates() {
        let date = |text: &str| parse_mrz_date_in(&text.to_string(), DateKind::Past, 2026);
        assert_eq!(date("001399"), None);
        assert_eq!(date("850000"), None);
        assert_eq!(date("850231"), None);
        assert_eq!(date("000229"), Some((29, 2, 2000)));
        assert_eq!(date("010229"), None);
        assert_eq!(parse_dg_date(&"19850431".to_string()), None);
        assert_eq!(parse_dg_date(&"19740812".to_string()), Some((12, 8, 1974)));
    }

    #[test]
    fn counts_years_from_days_since_1970() {
        assert_eq!(year_from_days(0), 1970);
        assert_eq!(year_from_days(-1), 1969);
        // 2000-01-01 and the day before it.
        assert_eq!(year_from_days(10_957), 2000);
        assert_eq!(year_from_days(10_956), 1999);
        // 2026-12-31 and 2027-01-01.
        assert_eq!(year_from_days(20_818), 2026);
        assert_eq!(year_from_days(20_819), 2027);
    }

    fn code(document_code: &str, country_code: &str) -> String {
        return parse_mrz_document_code(&document_code.to_string(), &country_code.to_string());
    }

    /// PT and PR mean the same thing wherever they come from.
    #[test]
    fn some_codes_do_not_depend_on_who_issued_them() {
        assert_eq!(code("PT", "D"), "Travel Document");
        assert_eq!(code("PT", "UTO"), "Travel Document");
        assert_eq!(code("PR", "D"), "1951 Convention Travel Document");
        assert_eq!(code("PR", "SVK"), "1951 Convention Travel Document");
        // An ordinary passport is still an ordinary passport.
        assert_eq!(code("P<", "D"), "Passport");
    }

    /// The second character belongs to the issuer, so the same pair of letters is three
    /// different documents depending on who printed them.
    #[test]
    fn the_same_code_means_different_things_by_issuer() {
        assert_eq!(code("PS", "BEL"), "1954 Convention Travel Document");
        assert_eq!(code("PS", "ITA"), "Travel Document for Foreigners");
        assert_eq!(code("PS", "CHE"), "Passport for Foreigners");
        // PS means a service passport wherever it has not been claimed, which is
        // still a passport if the general rules ever have to guess.
        assert_eq!(code("PS", "UTO"), "Service Passport");

        assert_eq!(code("PA", "ITA"), "1954 Convention Travel Document");
        assert_eq!(
            code("PA", "LVA"),
            "Travel Document (Subsidiary Protection Status)"
        );
        assert_eq!(code("PU", "CZE"), "1951 Convention Travel Document");
        assert_eq!(code("PU", "NOR"), "Alien's Passport");
    }

    /// A state and a code can only mean one document.
    ///
    /// The lookup takes the first row it matches, so a second row for a pair it has
    /// already seen is dead code that quietly disagrees with the live one. This caught
    /// a real collision while the table was being filled in, which is the only reason
    /// anyone would have noticed. Sortedness is only for whoever reads the file next,
    /// but it is free to check while we are here.
    #[test]
    fn no_issuer_claims_the_same_code_twice() {
        for pair in ISSUER_SPECIFIC_CODES.windows(2) {
            let ((state, code, first), (next_state, next_code, second)) = (pair[0], pair[1]);
            assert!(
                (state, code) != (next_state, next_code),
                "{}/{} is listed twice, as {:?} and {:?}",
                state,
                code,
                first,
                second
            );
            assert!(
                (state, code) < (next_state, next_code),
                "{}/{} is out of order, before {}/{}",
                state,
                code,
                next_state,
                next_code
            );
        }
    }

    /// Spain's is the one entry that does not begin with P, so it would reach none of
    /// the general rules on its own.
    #[test]
    fn an_issuer_code_that_is_not_a_passport_still_resolves() {
        assert_eq!(code("DV", "ESP"), "Travel Document");
    }

    /// A code the standard forbids is still on a document somebody is holding.
    ///
    /// 9303 Part 5 says a card code begins with A, C or I and that V is not to be used.
    /// The United States prints VB on a border crossing card anyway, and reporting that
    /// as "disallowed" would be telling a reader about the standard when they asked
    /// about the card in their hand. The table gets there first; the complaint is still
    /// waiting for anyone who prints a V that nobody has claimed.
    #[test]
    fn a_code_the_standard_forbids_is_still_named_where_it_is_known() {
        assert_eq!(code("VB", "USA"), "Border Crossing Card");
        assert_eq!(code("VB", "UTO"), "VB (Disallowed by ICAO 9303, Part 5)");
        // A digit for the second character is nobody's rule but it parses fine.
        assert_eq!(code("C1", "USA"), "Permanent Resident Card (Green Card)");
        assert_eq!(code("C1", "UTO"), "ID Card (likely)");
    }

    /// The card codes that belong to one issuer, now that they are rows rather than
    /// conditions inside the general rules.
    ///
    /// Same answers as before the move, which is the whole point of checking: the table
    /// is consulted first, so a pair listed there never reaches the rules below, and a
    /// pair that is not listed reaches them untouched.
    #[test]
    fn card_codes_can_belong_to_one_issuer_too() {
        // C< is an Italian ID card and, anywhere else, a guess from its first letter.
        assert_eq!(code("C<", "ITA"), "ID Card");
        assert_eq!(code("C<", "UTO"), "ID Card (likely)");

        // Two states put residence permits on the same code as their ID cards.
        assert_eq!(code("ID", "BEL"), "ID or Residence Permit Card");
        assert_eq!(code("ID", "DNK"), "ID or Residence Permit Card");
        // Poland's own residence codes say what each document is, so its ID is just
        // an ID card and reaches the general rule like anyone else's.
        assert_eq!(code("ID", "POL"), "ID Card");
        assert_eq!(code("ID", "ITA"), "ID Card");
    }

    /// A marker of X and an unfilled field arrive as different characters and mean
    /// different things, but neither can be told apart from the other here.
    #[test]
    fn an_unfilled_sex_field_reads_the_same_as_an_x() {
        assert_eq!(parse_mrz_sex('M'), "Male");
        assert_eq!(parse_mrz_sex('F'), "Female");
        assert_eq!(parse_mrz_sex('<'), "X (or unspecified)");
        assert_eq!(parse_mrz_sex('X'), "X (or unspecified)");
    }

    /// Poland is POL. PLN is the currency, and while it was in here these two branches
    /// could not be reached by any document.
    #[test]
    fn polish_codes_use_the_country_not_the_currency() {
        assert_eq!(
            parse_mrz_document_code(&"IO".to_string(), &"POL".to_string()),
            "Foreigner ID Document"
        );
        assert_eq!(
            parse_mrz_document_code(&"IB".to_string(), &"POL".to_string()),
            "Document Certifying Permanent Residence (UK Citizen)"
        );
        // Elsewhere the same codes mean what they meant before.
        assert_eq!(
            parse_mrz_document_code(&"IO".to_string(), &"UTO".to_string()),
            "ID Card (likely)"
        );
        assert_eq!(
            parse_mrz_document_code(&"IB".to_string(), &"UTO".to_string()),
            "ID Card (likely)"
        );
    }

    fn country(code: &str) -> String {
        return format_country_code(&code.to_string());
    }

    /// The codes that are not ISO 3166, which is the whole reason for the table.
    ///
    /// Germany's is a single letter, and arrives as one because the MRZ's filler
    /// is stripped before anything sees it. A lookup that assumes three
    /// characters misses the country next door.
    #[test]
    fn names_the_codes_iso_3166_does_not_have() {
        assert_eq!(country("D"), "Germany (D)");
        assert_eq!(country("DEU"), "Germany (DEU)");
        assert_eq!(country("RKS"), "Kosovo (RKS)");
        assert_eq!(country("EUE"), "European Union (EUE)");
        // Deprecated in ISO 3166 and still printed on documents.
        assert_eq!(country("ANT"), "Netherlands Antilles (ANT)");
        // Not an issued code at all: a document claiming it is a sample.
        assert_eq!(country("UTO"), "Utopia (specimen) (UTO)");
    }

    /// The British codes are nationality classes, not countries.
    ///
    /// Calling any of them "United Kingdom" would be inventing a status the
    /// document does not claim, and the difference is the holder's right to
    /// live there.
    #[test]
    fn does_not_flatten_the_british_codes_into_one_country() {
        assert_eq!(country("GBR"), "United Kingdom (GBR)");
        assert_eq!(country("GBN"), "British National (Overseas) (GBN)");
        assert_eq!(country("GBD"), "British Overseas Territories Citizen (GBD)");
        assert_eq!(country("GBO"), "British Overseas Citizen (GBO)");
        assert_eq!(country("GBP"), "British Protected Person (GBP)");
        assert_eq!(country("GBS"), "British Subject (GBS)");
    }

    /// Nationality is not always a nationality.
    ///
    /// These four say the holder has none to state, and they are the codes where
    /// three letters hide the most: nobody reads XXB as "refugee" unprompted.
    #[test]
    fn says_what_the_codes_for_no_nationality_mean() {
        assert_eq!(country("XXA"), "Stateless person (1954 Convention) (XXA)");
        assert_eq!(country("XXB"), "Refugee (1951 Convention) (XXB)");
        assert_eq!(country("XXC"), "Refugee, other than under XXB (XXC)");
        assert_eq!(country("XXX"), "Unspecified nationality (XXX)");
    }

    /// A code no standard defines still has to reach the screen.
    #[test]
    fn leaves_an_unknown_code_alone() {
        assert_eq!(country("ZZZ"), "ZZZ");
        assert_eq!(country(""), "");
        // Lowercase is not a code. An MRZ is upper case by construction, so this
        // would mean something upstream mangled it, and guessing would hide that.
        assert_eq!(country("tur"), "tur");
    }

    /// The table is searched by halving it, so the generator must sort it and
    /// must not emit the same code twice.
    #[test]
    fn the_generated_table_is_ordered_and_unique() {
        for pair in types::COUNTRY_CODES.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "{} is not before {} in the table",
                pair[0].0,
                pair[1].0
            );
        }
        // And every entry is reachable through the search, which is the property
        // the ordering is for.
        for (code, name) in types::COUNTRY_CODES.iter() {
            assert_eq!(types::describe_country_code(code), Some(*name));
        }
    }
}
