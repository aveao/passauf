//! The files of the LDS2 applications (ICAO 9303 p10 section 5).
//!
//! Travel and visa records are record files, and passauf keeps one as its records one
//! after the other. Every record starts with the same tag, so that is where they part.

use iso7816_tlv::ber;
use simplelog::warn;

use crate::active_authentication::Key;
use crate::dg_parsers::certificates::{parse_certificate, CertificateSummary};
use crate::dg_parsers::helpers as dg_helpers;
use crate::dg_parsers::public_keys::PublicKeyKind;
use crate::helpers;
use crate::types::{self, ParsedDataGroup};

/// A travel record, a visa record or a set of biometrics, with the signature of whoever
/// put it on the chip.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedRecord {
    /// What it says, as rows to show. Dates are YYYY-MM-DD.
    pub fields: Vec<(String, String)>,
    /// The object the signature is over, as the chip sent it.
    pub signed: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    /// Which record of the application's EF.Certificates has the signer's certificate.
    pub certificate: Option<u8>,
    pub check: SignatureCheck,
}

/// What holding a record against its signer's certificate established.
///
/// The certificate comes from the same chip, so a match shows that the record was not
/// changed after it was signed, and not that a border authority signed it. That would take
/// the certificate of whoever issued it, which is Passive Authentication.
#[derive(Debug, Clone, PartialEq)]
pub enum SignatureCheck {
    /// For this reason.
    NotChecked(String),
    Matches,
    Mismatch,
}

/// One record of an application's EF.Certificates.
#[derive(Debug, Clone, PartialEq)]
pub struct SignerCertificate {
    /// The country code and the serial number, as the records are searched by.
    pub reference: Option<Vec<u8>>,
    pub certificate: Option<CertificateSummary>,
}

/// An object of a file, and the bytes it was read from. A signature is over the latter,
/// which encoding the object again may not give back.
struct Object<'a> {
    tag: u32,
    tlv: ber::Tlv,
    bytes: &'a [u8],
}

fn objects(data: &[u8]) -> Vec<Object<'_>> {
    let mut found = vec![];
    let mut rest = data;
    while let Some((tlv, after)) = helpers::parse_first_tlv(rest) {
        found.push(Object {
            tag: helpers::get_tlv_tag(&tlv),
            tlv,
            bytes: &rest[..rest.len() - after.len()],
        });
        rest = after;
    }
    return found;
}

/// How much of a record is objects and not padding.
pub fn record_length(record: &[u8]) -> usize {
    return objects(record)
        .iter()
        .map(|object| object.bytes.len())
        .sum();
}

/// Split a file into its records, each of which starts with `first_tag`.
fn records<'a>(objects: &'a [Object<'a>], first_tag: u32) -> Vec<&'a [Object<'a>]> {
    let starts: Vec<usize> = (0..objects.len())
        .filter(|index| objects[*index].tag == first_tag)
        .collect();
    return starts
        .iter()
        .enumerate()
        .map(|(number, start)| {
            let end = starts.get(number + 1).copied().unwrap_or(objects.len());
            &objects[*start..end]
        })
        .collect();
}

/// How a field is written.
enum Kind {
    Text,
    Country,
    /// YYYYMMDD
    Date,
    Number,
    /// Days, months and years, a byte for each.
    Duration,
    Sex,
    TravelMode,
    Name,
    Bytes,
}

/// Table 86
const TRAVEL_FIELDS: &[(u32, &str, Kind)] = &[
    (0x5F44, "State", Kind::Country),
    (0x5F45, "Date", Kind::Date),
    (0x5F46, "Location", Kind::Text),
    (0x5F49, "Travelled by", Kind::TravelMode),
    (0x5F4B, "Inspection authority", Kind::Text),
    (0x5F4A, "Inspector", Kind::Text),
    (0x5F4D, "Inspection result", Kind::Text),
    (0x5F48, "Days allowed", Kind::Number),
    (0x5F4E, "Conditions", Kind::Text),
    (0x5F4C, "Visa decisions", Kind::Text),
];

/// Table 90
const VISA_FIELDS: &[(u32, &str, Kind)] = &[
    (0x5F28, "Issued by", Kind::Country),
    (0x49, "Place of issue", Kind::Text),
    (0x43, "Document type", Kind::Text),
    (0x5A, "Visa number", Kind::Text),
    (0x5F76, "Class", Kind::Bytes),
    (0x5F25, "Valid from", Kind::Date),
    (0x5F24, "Valid until", Kind::Date),
    (0x5F73, "Entries allowed", Kind::Number),
    (0x5F74, "Length of stay", Kind::Duration),
    (0x5F77, "Territory", Kind::Bytes),
    (0x5F32, "Additional information", Kind::Text),
    (0x5B, "Holder", Kind::Name),
    (0x5F33, "Surname", Kind::Name),
    (0x5F34, "Given names", Kind::Name),
    (0x5F35, "Sex", Kind::Sex),
    (0x5F2B, "Date of birth", Kind::Date),
    (0x5F2C, "Nationality", Kind::Country),
    (0x5F75, "Passport number", Kind::Text),
    (0x5F71, "MRZ (type A visa)", Kind::Text),
    (0x5F72, "MRZ (type B visa)", Kind::Text),
    (0x5F1F, "MRZ", Kind::Text),
    (0x5F40, "Biometrics file", Kind::Bytes),
];

fn describe(kind: &Kind, value: Vec<u8>) -> String {
    let hex = || crate::session::hex(&value).to_uppercase();
    let text = |value: &Vec<u8>| dg_helpers::decode_text(value.clone());
    return match kind {
        Kind::Text => text(&value),
        Kind::Country => dg_helpers::format_country_code(&text(&value)),
        Kind::Date => match dg_helpers::parse_dg_date(&text(&value)) {
            Some((day, month, year)) => format!("{:04}-{:02}-{:02}", year, month, day),
            None => text(&value),
        },
        Kind::Number if value.len() <= 8 => value
            .iter()
            .fold(0u64, |number, byte| number << 8 | u64::from(*byte))
            .to_string(),
        Kind::Duration => match value.as_slice() {
            [0xFF, 0xFF, 0xFF] | [0, 0, 0] => hex(),
            [days, months, years] => [(days, "day"), (months, "month"), (years, "year")]
                .iter()
                .filter(|(count, _)| **count > 0)
                .map(|(count, unit)| {
                    let plural = if **count == 1 { "" } else { "s" };
                    format!("{} {}{}", count, unit, plural)
                })
                .collect::<Vec<_>>()
                .join(", "),
            _ => hex(),
        },
        Kind::Sex => text(&value)
            .chars()
            .next()
            .map_or_else(String::new, dg_helpers::parse_mrz_sex),
        Kind::TravelMode => match value.as_slice() {
            b"A" => "Air".to_string(),
            b"S" => "Sea".to_string(),
            b"L" => "Land".to_string(),
            _ => text(&value),
        },
        Kind::Name => text(&value).replace('<', " ").trim().to_string(),
        Kind::Number | Kind::Bytes => hex(),
    };
}

/// Read a record: a signed template, a signature, and the number of a certificate.
fn read_record(
    record: &[Object],
    template: u32,
    fields: impl Fn(&ber::Tlv) -> Vec<(String, String)>,
) -> Option<SignedRecord> {
    let find = |tag: u32| record.iter().find(|object| object.tag == tag);
    let value = |tag: u32| find(tag).map(|object| helpers::get_tlv_value_bytes(&object.tlv));
    let signed = find(template)?;
    return Some(SignedRecord {
        fields: fields(&signed.tlv),
        signed: signed.bytes.to_vec(),
        signature: value(0x5F37),
        certificate: value(0x5F38).and_then(|number| number.last().copied()),
        check: SignatureCheck::NotChecked("its certificate was not read".to_string()),
    });
}

fn record_file(
    data: &[u8],
    name: &str,
    first_tag: u32,
    template: u32,
    fields: &[(u32, &str, Kind)],
) -> Option<ParsedDataGroup> {
    let objects = objects(data);
    let records = records(&objects, first_tag);
    let read: Vec<SignedRecord> = records
        .iter()
        .filter_map(|record| {
            return read_record(record, template, |signed| {
                let contents = helpers::get_tlv_constructed_value(signed);
                return fields
                    .iter()
                    .filter_map(|(tag, label, kind)| {
                        let field = helpers::get_tlv_by_tag(&contents, *tag)?;
                        let text = describe(kind, helpers::get_tlv_value_bytes(field));
                        return Some((label.to_string(), text))
                            .filter(|(_, text)| !text.is_empty());
                    })
                    .collect();
            });
        })
        .collect();
    if read.len() != records.len() {
        warn!(
            "{} of the {} records in {} could not be read.",
            records.len() - read.len(),
            records.len(),
            name
        );
    }
    if read.is_empty() {
        return None;
    }
    return Some(ParsedDataGroup::SignedRecords(read));
}

pub fn travel_records(
    data: &Vec<u8>,
    file: &types::DataGroup,
    _print_data: bool,
) -> Option<ParsedDataGroup> {
    return record_file(data, file.name, 0x5F44, 0x73, TRAVEL_FIELDS);
}

pub fn visa_records(
    data: &Vec<u8>,
    file: &types::DataGroup,
    _print_data: bool,
) -> Option<ParsedDataGroup> {
    return record_file(data, file.name, 0x5F28, 0x71, VISA_FIELDS);
}

/// Table 93. What is inside the biometric data is up to whoever issued it.
pub fn biometrics(
    data: &Vec<u8>,
    _file: &types::DataGroup,
    _print_data: bool,
) -> Option<ParsedDataGroup> {
    let outer = objects(data);
    let outer = outer.first().filter(|object| object.tag == 0x7F2E)?;
    let (length_field, _) = helpers::asn1_parse_len(outer.bytes.get(2..)?)?;
    let objects = objects(outer.bytes.get(2 + usize::from(length_field)..)?);
    let record = read_record(&objects, 0x5F2E, |signed| {
        let size = helpers::get_tlv_value_bytes(signed).len();
        return vec![("Biometric data".to_string(), format!("{} bytes", size))];
    })?;
    return Some(ParsedDataGroup::SignedRecords(vec![record]));
}

/// Table 83
pub fn certificates(
    data: &Vec<u8>,
    _file: &types::DataGroup,
    _print_data: bool,
) -> Option<ParsedDataGroup> {
    let objects = objects(data);
    let certificates: Vec<SignerCertificate> = records(&objects, 0x5F3A)
        .iter()
        .map(|record| SignerCertificate {
            reference: Some(helpers::get_tlv_value_bytes(&record[0].tlv)),
            certificate: record
                .iter()
                .find(|object| object.tag == 0x72)
                .and_then(|object| {
                    // One whole X.509 certificate, whose own SEQUENCE may or may not be
                    // there: 72 already says where it ends.
                    let inside = helpers::get_tlv_constructed_value(&object.tlv);
                    if let [certificate] = inside.as_slice() {
                        return parse_certificate(certificate);
                    }
                    return parse_certificate(&object.tlv);
                }),
        })
        .collect();
    if certificates.is_empty() {
        return None;
    }
    return Some(ParsedDataGroup::SignerCertificates(certificates));
}

impl SignedRecord {
    /// Hold the signature against the certificate it names, one of its application's.
    pub fn check_signature(&mut self, certificates: &[SignerCertificate]) {
        self.check = match self.signature_matches(certificates) {
            Ok(true) => SignatureCheck::Matches,
            Ok(false) => SignatureCheck::Mismatch,
            Err(reason) => SignatureCheck::NotChecked(reason),
        };
    }

    fn signature_matches(&self, certificates: &[SignerCertificate]) -> Result<bool, String> {
        let signature = self.signature.as_ref().ok_or("it has no signature")?;
        let number = self
            .certificate
            .ok_or("it does not say which certificate")?;
        // Records are numbered from 1.
        let certificate = usize::from(number)
            .checked_sub(1)
            .and_then(|index| certificates.get(index))
            .ok_or_else(|| format!("there is no certificate {}", number))?;
        let public_key = certificate
            .certificate
            .as_ref()
            .and_then(|certificate| certificate.public_key.as_ref())
            .ok_or_else(|| format!("certificate {} could not be read", number))?;
        // Part 12 section 4.1.7 has every one of these signed with ECDSA.
        if public_key.kind != PublicKeyKind::Ec {
            return Err(format!(
                "the key in certificate {} is not for ECDSA",
                number
            ));
        }
        let key = Key::from_public_key(public_key)
            .map_err(|reason| format!("of certificate {}: {}", number, reason))?;
        return Ok(key.verify(&self.signed, signature).is_some());
    }

    fn describe_check(&self) -> String {
        let number = self.certificate.unwrap_or_default();
        return match &self.check {
            SignatureCheck::Matches => format!(
                "Matches certificate {} (who issued that was not checked)",
                number
            ),
            SignatureCheck::Mismatch => format!("Does not match certificate {}", number),
            SignatureCheck::NotChecked(reason) => format!("Not checked: {}", reason),
        };
    }
}

/// The rows a parsed LDS2 file comes to, or None for any other file.
pub fn rows(parsed: &ParsedDataGroup) -> Option<Vec<(String, String)>> {
    return match parsed {
        ParsedDataGroup::SignedRecords(records) => Some(
            records
                .iter()
                .enumerate()
                .flat_map(|(index, record)| {
                    let several = records.len() > 1;
                    let check = ("Signature".to_string(), record.describe_check());
                    let fields = record.fields.iter().cloned().chain([check]);
                    fields.map(move |(label, value)| {
                        let label = if several {
                            format!("{}. {}", index + 1, label)
                        } else {
                            label
                        };
                        (label, value)
                    })
                })
                .collect(),
        ),
        ParsedDataGroup::SignerCertificates(certificates) => Some(
            certificates
                .iter()
                .enumerate()
                .map(|(index, certificate)| {
                    let description = match &certificate.certificate {
                        Some(certificate) => format!(
                            "{}, issued by {}, {} to {}",
                            certificate.subject,
                            certificate.issuer,
                            certificate.not_before.as_deref().unwrap_or("?"),
                            certificate.not_after.as_deref().unwrap_or("?")
                        ),
                        None => "Could not be read".to_string(),
                    };
                    (format!("Certificate {}", index + 1), description)
                })
                .collect(),
        ),
        _ => None,
    };
}

#[cfg(feature = "cli")]
pub fn fancy_print(file: &types::DataGroup, parsed: &ParsedDataGroup) {
    dg_helpers::print_section_intro(file);
    for (label, value) in rows(parsed).unwrap_or_default() {
        dg_helpers::print_string_element(&label, &value);
    }
    simplelog::info!("");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::helpers::encode_ber;

    fn template(tag: u8, fields: &[(u32, &[u8])]) -> Vec<u8> {
        let fields: Vec<Vec<u8>> = fields
            .iter()
            .map(|(tag, value)| {
                let tag = tag.to_be_bytes();
                let start = tag.iter().position(|byte| *byte != 0).unwrap();
                return encode_ber(&tag[start..], value);
            })
            .collect();
        return encode_ber(&[tag], &fields.concat());
    }

    /// The example in table 86.
    pub fn travel_template(date: &[u8]) -> Vec<u8> {
        return template(
            0x73,
            &[
                (0x5F44, b"USA"),
                (0x5F45, date),
                (0x5F4B, b"CBP"),
                (0x5F46, b"SFO"),
                (0x5F4A, b"SFO00001234"),
                (0x5F49, b"A"),
                (0x5F48, &[0x00, 0xFF]),
            ],
        );
    }

    pub fn travel_record(signed: &[u8], signature: &[u8], certificate: u8) -> Vec<u8> {
        return [
            encode_ber(&[0x5F, 0x44], b"USA"),
            signed.to_vec(),
            encode_ber(&[0x5F, 0x37], signature),
            encode_ber(&[0x5F, 0x38], &[certificate]),
        ]
        .concat();
    }

    fn parse(data: Vec<u8>, name: &str) -> Vec<SignedRecord> {
        let file = &crate::lds2::files()
            .iter()
            .find(|file| file.info.name == name)
            .unwrap()
            .info;
        match (file.parser)(&data, file, false) {
            Some(ParsedDataGroup::SignedRecords(records)) => return records,
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn reads_travel_records() {
        let (first, second) = (travel_template(b"20120814"), travel_template(b"2012<<<<"));
        let file = [
            travel_record(&first, &[1; 64], 1),
            travel_record(&second, &[2; 64], 2),
        ]
        .concat();
        let records = parse(file, "EF.EntryRecords");
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].signed, second);
        assert_eq!(records[1].signature, Some(vec![2; 64]));
        assert_eq!(records[1].certificate, Some(2));
        let rows = rows(&ParsedDataGroup::SignedRecords(records)).unwrap();
        for row in [
            ("1. Date", "2012-08-14"),
            ("1. Location", "SFO"),
            ("1. Travelled by", "Air"),
            ("1. Days allowed", "255"),
            // Not a date, so as it was written.
            ("2. Date", "2012<<<<"),
        ] {
            assert!(
                rows.contains(&(row.0.to_string(), row.1.to_string())),
                "{:?}",
                rows
            );
        }
    }

    #[test]
    fn reads_a_visa_record() {
        let signed = template(
            0x71,
            &[
                (0x5F28, b"NLD"),
                (0x43, b"VS"),
                (0x5F73, &[2]),
                (0x5F74, &[1, 3, 0]),
                (0x49, b"NEW YORK"),
                (0x5F25, b"20120826"),
                (0x5F24, b"20130826"),
                (0x5B, b"VAN DER STEEN MARIANNE LOUISE"),
                (0x5F35, b"F"),
                (0x5F40, &[0x02, 0x01]),
            ],
        );
        let file = [encode_ber(&[0x5F, 0x28], b"NLD"), signed].concat();
        let records = parse(file, "EF.VisaRecords");
        let find = |label: &str| {
            let field = records[0].fields.iter().find(|(name, _)| name == label);
            return field.unwrap().1.clone();
        };
        assert_eq!(find("Valid until"), "2013-08-26");
        assert_eq!(find("Length of stay"), "1 day, 3 months");
        assert_eq!(find("Sex"), "Female");
        assert_eq!(find("Biometrics file"), "0201");
        assert_eq!(
            (&records[0].signature, records[0].certificate),
            (&None, None)
        );
    }

    /// An EF.Certificates record, for a key on BrainpoolP256r1.
    pub fn certificate_record(public_key: &[u8]) -> Vec<u8> {
        let name = |text: &str| {
            let common_name = [
                encode_ber(&[0x06], &[0x55, 0x04, 0x03]),
                encode_ber(&[0x0C], text.as_bytes()),
            ];
            let attribute = encode_ber(&[0x30], &common_name.concat());
            return encode_ber(&[0x30], &encode_ber(&[0x31], &attribute));
        };
        // ecdsa-with-SHA256
        let algorithm = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
        let algorithm = encode_ber(&[0x30], &encode_ber(&[0x06], &algorithm));
        // id-ecPublicKey, brainpoolP256r1
        let key_algorithm = [
            encode_ber(&[0x06], &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            encode_ber(
                &[0x06],
                &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            ),
        ];
        let bits = |bytes: &[u8]| encode_ber(&[0x03], &[&[0x00], bytes].concat());
        let key = [
            encode_ber(&[0x30], &key_algorithm.concat()),
            bits(public_key),
        ];
        let validity = [
            encode_ber(&[0x17], b"260101000000Z"),
            encode_ber(&[0x17], b"271231235959Z"),
        ];
        let body = [
            vec![0x02, 0x01, 0x07],
            algorithm.clone(),
            name("UTCSCA001"),
            encode_ber(&[0x30], &validity.concat()),
            name("SFO000001"),
            encode_ber(&[0x30], &key.concat()),
        ];
        let certificate = [
            encode_ber(&[0x30], &body.concat()),
            algorithm,
            bits(&[0; 64]),
        ];
        return [
            encode_ber(&[0x5F, 0x3A], b"UT\x07"),
            encode_ber(&[0x72], &encode_ber(&[0x30], &certificate.concat())),
        ]
        .concat();
    }

    #[test]
    fn holds_a_record_against_the_certificate_it_names() {
        use crate::icao9303::DocumentHashAlgorithm;
        use crate::pace::{domain::EcCurve, ecdh};
        let curve = EcCurve::BrainpoolP256r1;
        let (secret, public) = crate::test_document::key_pair(curve);
        let (_, other) = crate::test_document::key_pair(curve);
        let file = [certificate_record(&other), certificate_record(&public)].concat();
        let info = &crate::lds2::files()[2].info;
        let Some(ParsedDataGroup::SignerCertificates(certificates)) =
            certificates(&file, info, false)
        else {
            panic!("Expected certificates");
        };
        let summary = certificates[1].certificate.as_ref().unwrap();
        assert_eq!(summary.subject, "CN=SFO000001");

        let signed = travel_template(b"20120814");
        let digest = DocumentHashAlgorithm::Sha256.hash(&signed);
        let signature = ecdh::ops_for(curve).sign_ecdsa(&secret, &digest).unwrap();
        let altered = travel_template(b"20120815");
        for (signed, signature, certificate, expected) in [
            (&signed, &signature[..], 2, SignatureCheck::Matches),
            (&altered, &signature[..], 2, SignatureCheck::Mismatch),
            (&signed, &signature[..], 1, SignatureCheck::Mismatch),
            (&signed, &[][..], 2, SignatureCheck::Mismatch),
            (
                &signed,
                &signature[..],
                3,
                SignatureCheck::NotChecked("there is no certificate 3".to_string()),
            ),
        ] {
            let file = travel_record(signed, signature, certificate);
            let mut record = parse(file, "EF.ExitRecords").remove(0);
            record.check_signature(&certificates);
            assert_eq!(record.check, expected);
        }
    }

    #[test]
    fn survives_garbage() {
        for file in crate::lds2::files().iter() {
            for data in [
                vec![],
                vec![0x5F],
                vec![0x5F, 0x44, 0x7F],
                vec![0x5F, 0x44, 0x01, 0x41],
                vec![0x7F, 0x2E, 0x00],
                vec![0x7F, 0x2E, 0x03, 0x5F, 0x2E, 0x05],
                vec![0x5F, 0x3A, 0x00, 0x72, 0x00],
                vec![0xFF; 40],
            ] {
                (file.info.parser)(&data, &file.info, false);
            }
        }
    }

    #[test]
    fn padding_is_not_part_of_a_record() {
        let record = travel_record(&travel_template(b"20120814"), &[1; 64], 1);
        assert_eq!(
            record_length(&[&record[..], &[0; 20]].concat()),
            record.len()
        );
    }
}
