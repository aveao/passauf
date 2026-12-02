///! The Document Signer certificate and signature in EF.SOD
///
/// EF.SOD is a CMS SignedData ([RFC 5652]). Besides the hashes, it carries the
/// Document Signer's certificate and the Document Signer's signature over the
/// hashes:
///
/// ```text
/// SignedData ::= SEQUENCE {
///     version, digestAlgorithms SET, encapContentInfo,
///     certificates [0] IMPLICIT SET OF Certificate OPTIONAL,
///     crls         [1] IMPLICIT ... OPTIONAL,
///     signerInfos  SET OF SignerInfo }
///
/// SignerInfo ::= SEQUENCE {
///     version, sid, digestAlgorithm,
///     signedAttrs [0] IMPLICIT ... OPTIONAL,
///     signatureAlgorithm, signature OCTET STRING,
///     unsignedAttrs [1] IMPLICIT ... OPTIONAL }
/// ```
///
/// The Country Signing CA's certificate is not on the chip; only its name, as
/// the Document Signer certificate's issuer, and its signature over that
/// certificate are. The signature's size is what tells how large its key is.
///
/// This reads what the certificate and signatures say. It verifies neither,
/// which is Passive Authentication and needs the CSCA certificates passauf
/// does not hold.
use iso7816_tlv::ber;

use crate::dg_parsers::public_keys::{
    parse_subject_public_key_info, summarize_signature, PublicKey, SignatureSummary,
};
use crate::dg_parsers::security_infos::{
    TAG_BIT_STRING, TAG_INTEGER, TAG_OBJECT_IDENTIFIER, TAG_OCTET_STRING, TAG_SEQUENCE, TAG_SET,
};
use crate::helpers;
use crate::types::ef_cardaccess::format_oid;

/// id-signedData, `1.2.840.113549.1.7.2`.
const OID_SIGNED_DATA: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// The context tag of SignedData's certificates and ContentInfo's content.
const TAG_CONTEXT_0: u16 = 0xA0;

/// A certificate, as far as telling who signed what with which key goes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertificateSummary {
    /// The subject's distinguished name, e.g. "CN=..., O=..., C=DE".
    pub subject: String,
    /// The issuer's, which for a Document Signer is the Country Signing CA.
    pub issuer: String,
    /// YYYY-MM-DD.
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub public_key: Option<PublicKey>,
    /// The issuer's signature over this certificate.
    pub signature: SignatureSummary,
}

/// What EF.SOD says about who signed it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SodSigner {
    /// The Document Signer's certificate, when EF.SOD carries it. ICAO 9303
    /// p10 has it carried; a few issuers leave it out.
    pub certificate: Option<CertificateSummary>,
    /// The Document Signer's signature over the hashes.
    pub signature: Option<SignatureSummary>,
}

/// A TLV's children, or none for a primitive.
fn children(tlv: &ber::Tlv) -> Vec<ber::Tlv> {
    return match tlv.value() {
        ber::Value::Constructed(children) => children.clone(),
        ber::Value::Primitive(_) => vec![],
    };
}

fn primitive_bytes(tlv: &ber::Tlv) -> Option<&Vec<u8>> {
    return match tlv.value() {
        ber::Value::Primitive(bytes) => Some(bytes),
        ber::Value::Constructed(_) => None,
    };
}

fn tag(tlv: &ber::Tlv) -> u16 {
    return helpers::get_tlv_tag(tlv);
}

/// Whether a TLV is an AlgorithmIdentifier: a SEQUENCE opening with an OID.
fn is_algorithm_identifier(tlv: &ber::Tlv) -> bool {
    return tag(tlv) == TAG_SEQUENCE
        && children(tlv)
            .first()
            .is_some_and(|first| tag(first) == TAG_OBJECT_IDENTIFIER);
}

/// Find SignedData's fields, wherever the ContentInfo sits.
///
/// EF.SOD wraps the ContentInfo in its own tag 0x77, so this searches rather
/// than assuming the depth.
fn find_signed_data(tlv: &ber::Tlv) -> Option<Vec<ber::Tlv>> {
    let fields = children(tlv);
    let is_content_info = tag(tlv) == TAG_SEQUENCE
        && fields.first().is_some_and(|first| {
            tag(first) == TAG_OBJECT_IDENTIFIER
                && primitive_bytes(first).is_some_and(|oid| *oid == OID_SIGNED_DATA)
        });
    if is_content_info {
        let content = fields.iter().find(|field| tag(field) == TAG_CONTEXT_0)?;
        let signed_data = children(content)
            .into_iter()
            .find(|field| tag(field) == TAG_SEQUENCE)?;
        return Some(children(&signed_data));
    }
    return fields.iter().find_map(find_signed_data);
}

/// Short names for the attributes a distinguished name is usually made of.
fn attribute_name(oid: &str) -> Option<&'static str> {
    return Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        _ => return None,
    });
}

/// Decode a directory string, whichever of the string types it uses.
fn decode_string(tlv: &ber::Tlv) -> Option<String> {
    let bytes = primitive_bytes(tlv)?;
    return Some(match tag(tlv) {
        // BMPString, UTF-16 big-endian.
        0x1E => {
            let units: Vec<u16> = bytes
                .chunks(2)
                .filter(|pair| pair.len() == 2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        // UTF8String, PrintableString, IA5String, TeletexString and the rest.
        _ => String::from_utf8_lossy(bytes).into_owned(),
    });
}

/// Format a Name as "CN=..., O=..., C=..".
fn format_name(name: &ber::Tlv) -> String {
    let mut parts: Vec<String> = vec![];
    for relative_name in children(name).iter().filter(|rdn| tag(rdn) == TAG_SET) {
        for attribute in children(relative_name)
            .iter()
            .filter(|attribute| tag(attribute) == TAG_SEQUENCE)
        {
            let fields = children(attribute);
            let (oid, value) = match fields.as_slice() {
                [oid, value, ..] if tag(oid) == TAG_OBJECT_IDENTIFIER => (oid, value),
                _ => continue,
            };
            let oid = format_oid(primitive_bytes(oid).map_or(&[][..], |bytes| bytes));
            let value = match decode_string(value) {
                Some(value) => value,
                None => continue,
            };
            let name = attribute_name(&oid).map_or(oid.clone(), |name| name.to_string());
            parts.push(format!("{}={}", name, value));
        }
    }
    return parts.join(", ");
}

/// Format a UTCTime or GeneralizedTime as YYYY-MM-DD.
fn format_time(tlv: &ber::Tlv) -> Option<String> {
    let text = String::from_utf8(primitive_bytes(tlv)?.clone()).ok()?;
    let digits = |range: std::ops::Range<usize>| -> Option<&str> {
        let part = text.get(range)?;
        return part.chars().all(|c| c.is_ascii_digit()).then_some(part);
    };
    return match tag(tlv) {
        // UTCTime, YYMMDD...: RFC 5280 reads 50 to 99 as the 1900s.
        0x17 => {
            let year: u32 = digits(0..2)?.parse().ok()?;
            let year = if year >= 50 { 1900 + year } else { 2000 + year };
            Some(format!("{}-{}-{}", year, digits(2..4)?, digits(4..6)?))
        }
        // GeneralizedTime, YYYYMMDD...
        0x18 => Some(format!(
            "{}-{}-{}",
            digits(0..4)?,
            digits(4..6)?,
            digits(6..8)?
        )),
        _ => None,
    };
}

/// Read a Certificate.
///
/// ```text
/// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }
/// TBSCertificate ::= SEQUENCE {
///     version [0] EXPLICIT OPTIONAL, serialNumber, signature,
///     issuer, validity, subject, subjectPublicKeyInfo, ... }
/// ```
pub fn parse_certificate(certificate: &ber::Tlv) -> Option<CertificateSummary> {
    let fields = children(certificate);
    let (tbs, signature_algorithm, signature_value) = match fields.as_slice() {
        [tbs, algorithm, value, ..] if tag(tbs) == TAG_SEQUENCE && tag(value) == TAG_BIT_STRING => {
            (tbs, algorithm, value)
        }
        _ => return None,
    };

    // Skip the explicit version, then the fields come in a fixed order.
    let tbs_fields: Vec<ber::Tlv> = children(tbs)
        .into_iter()
        .filter(|field| tag(field) != TAG_CONTEXT_0)
        .collect();
    let (issuer, validity, subject, spki) = match tbs_fields.as_slice() {
        [serial, _signature, issuer, validity, subject, spki, ..] if tag(serial) == TAG_INTEGER => {
            (issuer, validity, subject, spki)
        }
        _ => return None,
    };

    let times = children(validity);
    let signature = primitive_bytes(signature_value)
        .filter(|bytes| bytes.first() == Some(&0x00))
        .map(|bytes| bytes[1..].to_vec())
        .unwrap_or_default();

    return Some(CertificateSummary {
        subject: format_name(subject),
        issuer: format_name(issuer),
        not_before: times.first().and_then(format_time),
        not_after: times.get(1).and_then(format_time),
        public_key: parse_subject_public_key_info(spki),
        signature: summarize_signature(signature_algorithm, None, &signature),
    });
}

/// Read a SignerInfo's signature.
fn parse_signer_info(signer_info: &ber::Tlv) -> Option<SignatureSummary> {
    let fields = children(signer_info);
    // digestAlgorithm and signatureAlgorithm are the two AlgorithmIdentifiers;
    // sid is a SEQUENCE too, but it opens with a Name rather than an OID.
    let algorithms: Vec<&ber::Tlv> = fields
        .iter()
        .filter(|field| is_algorithm_identifier(field))
        .collect();
    let (digest_algorithm, signature_algorithm) = match algorithms.as_slice() {
        [digest, signature, ..] => (*digest, *signature),
        _ => return None,
    };
    let signature = fields
        .iter()
        .find(|field| tag(field) == TAG_OCTET_STRING)
        .and_then(primitive_bytes)?;
    return Some(summarize_signature(
        signature_algorithm,
        Some(digest_algorithm),
        signature,
    ));
}

/// Read who signed an EF.SOD, from the TLV of the whole file.
pub fn parse_sod_signer(sod: &ber::Tlv) -> SodSigner {
    let signed_data = match find_signed_data(sod) {
        Some(signed_data) => signed_data,
        None => return SodSigner::default(),
    };

    let certificate = signed_data
        .iter()
        .find(|field| tag(field) == TAG_CONTEXT_0)
        .map(children)
        .and_then(|certificates| certificates.iter().find_map(parse_certificate));

    // signerInfos is the last SET, digestAlgorithms the first.
    let signature = signed_data
        .iter()
        .filter(|field| tag(field) == TAG_SET)
        .last()
        .map(children)
        .and_then(|signer_infos| signer_infos.iter().find_map(parse_signer_info));

    return SodSigner {
        certificate,
        signature,
    };
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::helpers::encode_ber;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    fn name(country: &str, common_name: &str) -> Vec<u8> {
        let attribute = |oid: &str, tag: u8, value: &str| {
            encode_ber(
                &[0x31],
                &encode_ber(
                    &[0x30],
                    &vec![
                        encode_ber(&[0x06], &hex(oid)),
                        encode_ber(&[tag], value.as_bytes()),
                    ]
                    .concat(),
                ),
            )
        };
        return encode_ber(
            &[0x30],
            &vec![
                attribute("550406", 0x13, country),
                attribute("550403", 0x0C, common_name),
            ]
            .concat(),
        );
    }

    /// A Document Signer certificate with an RSA-2048 key, signed by a CSCA
    /// with ECDSA over a 384-bit curve.
    pub(crate) fn document_signer_certificate() -> Vec<u8> {
        let mut modulus = vec![0x00, 0x80];
        modulus.extend(vec![0x01; 255]);
        let rsa_public_key = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &modulus),
                encode_ber(&[0x02], &hex("010001")),
            ]
            .concat(),
        );
        let spki = encode_ber(
            &[0x30],
            &vec![
                hex("300D 0609 2A864886F70D010101 0500"),
                encode_ber(&[0x03], &vec![vec![0x00], rsa_public_key].concat()),
            ]
            .concat(),
        );
        let ecdsa_sha384 = hex("300A 0608 2A8648CE3D040303");
        let tbs = encode_ber(
            &[0x30],
            &vec![
                hex("A003 020102"),
                hex("020101"),
                ecdsa_sha384.clone(),
                name("UT", "CSCA Utopia"),
                encode_ber(
                    &[0x30],
                    &vec![
                        encode_ber(&[0x17], b"240101000000Z"),
                        encode_ber(&[0x18], b"20341231235959Z"),
                    ]
                    .concat(),
                ),
                name("UT", "Document Signer 7"),
                spki,
            ]
            .concat(),
        );
        let signature = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &vec![0x11; 48]),
                encode_ber(&[0x02], &vec![0x22; 48]),
            ]
            .concat(),
        );
        return encode_ber(
            &[0x30],
            &vec![
                tbs,
                ecdsa_sha384,
                encode_ber(&[0x03], &vec![vec![0x00], signature].concat()),
            ]
            .concat(),
        );
    }

    /// An EF.SOD around a certificate and a SignerInfo with an RSA signature.
    pub(crate) fn signed_sod(e_content: &[u8]) -> Vec<u8> {
        let signer_info = encode_ber(
            &[0x30],
            &vec![
                hex("020101"),
                // sid: issuerAndSerialNumber
                encode_ber(
                    &[0x30],
                    &vec![name("UT", "CSCA Utopia"), hex("020101")].concat(),
                ),
                hex("300D 0609 608648016503040201 0500"),
                // signedAttrs, which hold OIDs and SEQUENCEs of their own
                encode_ber(&[0xA0], &hex("3009 0603 550403 3102 0500")),
                hex("300D 0609 2A864886F70D010101 0500"),
                encode_ber(&[0x04], &vec![0x5A; 256]),
            ]
            .concat(),
        );
        let signed_data = encode_ber(
            &[0x30],
            &vec![
                hex("020103"),
                encode_ber(&[0x31], &hex("300D 0609 608648016503040201 0500")),
                encode_ber(
                    &[0x30],
                    &vec![
                        encode_ber(&[0x06], &crate::dg_parsers::cms::OID_LDS_SECURITY_OBJECT),
                        encode_ber(&[0xA0], &encode_ber(&[0x04], e_content)),
                    ]
                    .concat(),
                ),
                encode_ber(&[0xA0], &document_signer_certificate()),
                encode_ber(&[0x31], &signer_info),
            ]
            .concat(),
        );
        let content_info = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x06], &OID_SIGNED_DATA),
                encode_ber(&[0xA0], &signed_data),
            ]
            .concat(),
        );
        return encode_ber(&[0x77], &content_info);
    }

    #[test]
    fn reads_the_document_signer_and_its_issuer() {
        let sod = signed_sod(&hex("3000"));
        let signer = parse_sod_signer(&ber::Tlv::parse(&sod).0.unwrap());

        let certificate = signer.certificate.unwrap();
        assert_eq!(certificate.subject, "C=UT, CN=Document Signer 7");
        assert_eq!(certificate.issuer, "C=UT, CN=CSCA Utopia");
        assert_eq!(certificate.not_before.as_deref(), Some("2024-01-01"));
        assert_eq!(certificate.not_after.as_deref(), Some("2034-12-31"));
        assert_eq!(
            crate::dg_parsers::public_keys::describe_public_key(
                certificate.public_key.as_ref().unwrap()
            ),
            "RSA, 2048-bit"
        );
        // The CSCA's key, known only by its signature.
        assert_eq!(certificate.signature.algorithm, "ECDSA with SHA-384");
        assert_eq!(certificate.signature.signer_key_bits, Some(384));

        // The Document Signer's own signature over the hashes.
        let signature = signer.signature.unwrap();
        assert_eq!(signature.algorithm, "RSA with SHA-256");
        assert_eq!(signature.signer_key_bits, Some(2048));
    }

    #[test]
    fn a_sod_without_a_certificate_still_yields_its_signature() {
        let sod = signed_sod(&hex("3000"));
        // Swap the certificates' [0] tag for something that is not one.
        let certificate = document_signer_certificate();
        let position = sod
            .windows(certificate.len())
            .position(|window| window == certificate.as_slice())
            .unwrap();
        let mut sod = sod;
        // The [0] tag sits before the certificate and its length bytes.
        let tag_position = (0..position).rev().find(|i| sod[*i] == 0xA0).unwrap();
        sod[tag_position] = 0xA2;
        let signer = parse_sod_signer(&ber::Tlv::parse(&sod).0.unwrap());
        assert!(signer.certificate.is_none());
        assert!(signer.signature.is_some());
    }

    #[test]
    fn survives_garbage() {
        for der in ["3000", "0400", "3003 020101", "77 02 3000"] {
            let tlv = ber::Tlv::parse(&hex(der)).0.unwrap();
            assert_eq!(parse_sod_signer(&tlv), SodSigner::default());
            let _ = parse_certificate(&tlv);
        }
    }

    #[test]
    fn formats_both_kinds_of_time() {
        let utc = ber::Tlv::parse(&encode_ber(&[0x17], b"491231235959Z"))
            .0
            .unwrap();
        assert_eq!(format_time(&utc).as_deref(), Some("2049-12-31"));
        let utc = ber::Tlv::parse(&encode_ber(&[0x17], b"500101000000Z"))
            .0
            .unwrap();
        assert_eq!(format_time(&utc).as_deref(), Some("1950-01-01"));
        let bad = ber::Tlv::parse(&encode_ber(&[0x17], b"ab0101000000Z"))
            .0
            .unwrap();
        assert_eq!(format_time(&bad), None);
    }
}
