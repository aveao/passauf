///! Public keys and signature algorithms, as X.509 and CMS write them
///
/// DG15 holds the Active Authentication key as a bare SubjectPublicKeyInfo,
/// and EF.SOD carries the Document Signer's certificate and a signature. This
/// is what reads the algorithm and size out of each, so a document's
/// cryptography can be listed without anything being verified.
///
/// Nothing here checks a signature or trusts a key. It describes them.
use iso7816_tlv::ber;

use crate::dg_parsers::security_infos::{
    describe_domain_parameters, parse_domain_parameters, TAG_BIT_STRING, TAG_INTEGER,
    TAG_OBJECT_IDENTIFIER, TAG_SEQUENCE,
};
use crate::helpers;
use crate::icao9303::DocumentHashAlgorithm;
use crate::types::ef_cardaccess::{format_oid, DomainParameters};

/// The kind of key a SubjectPublicKeyInfo holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyKind {
    Rsa {
        modulus_bits: usize,
    },
    Ec,
    Dh,
    /// An algorithm we have no name for, by its dotted object identifier.
    Unrecognized(String),
}

/// A SubjectPublicKeyInfo, as far as its algorithm and size go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub kind: PublicKeyKind,
    /// The curve or group, for EC and DH keys.
    pub domain_parameters: DomainParameters,
    /// The subjectPublicKey BIT STRING's contents, without the unused-bits byte.
    pub key: Vec<u8>,
}

/// The family a signature algorithm belongs to, which decides how its size can
/// be read off a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureFamily {
    Rsa,
    /// X9.62 ECDSA, whose signature is a DER SEQUENCE of r and s.
    Ecdsa,
    /// TR-03111's plain ECDSA, whose signature is r and s concatenated.
    EcdsaPlain,
    Unrecognized,
}

/// A signature algorithm, named, and the size of the key that made a signature
/// with it, when that can be told from the signature.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignatureSummary {
    /// E.g. "ECDSA with SHA-256", or the dotted OID.
    pub algorithm: String,
    /// The signing key's size in bits, read off the signature: an RSA signature
    /// is as long as the modulus, and ECDSA's r and s are as long as the curve's
    /// order. Exact for RSA, the nearest standard curve size for ECDSA.
    pub signer_key_bits: Option<usize>,
    /// "RSA" or "EC", for the size above.
    pub signer_key_kind: Option<&'static str>,
}

/// id-ecPublicKey, `1.2.840.10045.2.1`.
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// rsaEncryption, `1.2.840.113549.1.1.1`.
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
/// id-RSASSA-PSS, `1.2.840.113549.1.1.10`, also used as a key algorithm.
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
/// dhpublicnumber (X9.42) and dhKeyAgreement (PKCS #3).
const OID_DH: [&str; 2] = ["1.2.840.10046.2.1", "1.2.840.113549.1.3.1"];
/// standardizedDomainParameters, which TR-03110 also puts in key algorithms.
const OID_STANDARDIZED_DOMAIN_PARAMETERS: &str = "0.4.0.127.0.7.1.2";

/// Signature algorithms by dotted OID: name, family, and whether the hash is
/// named separately (in the digestAlgorithm or the PSS parameters).
const SIGNATURE_ALGORITHMS: &[(&str, &str, SignatureFamily)] = &[
    (
        "1.2.840.113549.1.1.5",
        "RSA with SHA-1",
        SignatureFamily::Rsa,
    ),
    (
        "1.2.840.113549.1.1.14",
        "RSA with SHA-224",
        SignatureFamily::Rsa,
    ),
    (
        "1.2.840.113549.1.1.11",
        "RSA with SHA-256",
        SignatureFamily::Rsa,
    ),
    (
        "1.2.840.113549.1.1.12",
        "RSA with SHA-384",
        SignatureFamily::Rsa,
    ),
    (
        "1.2.840.113549.1.1.13",
        "RSA with SHA-512",
        SignatureFamily::Rsa,
    ),
    (
        "1.2.840.10045.4.1",
        "ECDSA with SHA-1",
        SignatureFamily::Ecdsa,
    ),
    (
        "1.2.840.10045.4.3.1",
        "ECDSA with SHA-224",
        SignatureFamily::Ecdsa,
    ),
    (
        "1.2.840.10045.4.3.2",
        "ECDSA with SHA-256",
        SignatureFamily::Ecdsa,
    ),
    (
        "1.2.840.10045.4.3.3",
        "ECDSA with SHA-384",
        SignatureFamily::Ecdsa,
    ),
    (
        "1.2.840.10045.4.3.4",
        "ECDSA with SHA-512",
        SignatureFamily::Ecdsa,
    ),
    (
        "0.4.0.127.0.7.1.1.4.1.1",
        "ECDSA (plain) with SHA-1",
        SignatureFamily::EcdsaPlain,
    ),
    (
        "0.4.0.127.0.7.1.1.4.1.2",
        "ECDSA (plain) with SHA-224",
        SignatureFamily::EcdsaPlain,
    ),
    (
        "0.4.0.127.0.7.1.1.4.1.3",
        "ECDSA (plain) with SHA-256",
        SignatureFamily::EcdsaPlain,
    ),
    (
        "0.4.0.127.0.7.1.1.4.1.4",
        "ECDSA (plain) with SHA-384",
        SignatureFamily::EcdsaPlain,
    ),
    (
        "0.4.0.127.0.7.1.1.4.1.5",
        "ECDSA (plain) with SHA-512",
        SignatureFamily::EcdsaPlain,
    ),
    (
        "0.4.0.127.0.7.1.1.4.1.6",
        "ECDSA (plain) with RIPEMD-160",
        SignatureFamily::EcdsaPlain,
    ),
];

/// A TLV's children, or none for a primitive.
fn children(tlv: &ber::Tlv) -> Vec<ber::Tlv> {
    return match tlv.value() {
        ber::Value::Constructed(children) => children.clone(),
        ber::Value::Primitive(_) => vec![],
    };
}

/// A primitive TLV's bytes, or None for a constructed one.
fn primitive_bytes(tlv: &ber::Tlv) -> Option<&Vec<u8>> {
    return match tlv.value() {
        ber::Value::Primitive(bytes) => Some(bytes),
        ber::Value::Constructed(_) => None,
    };
}

fn first_with_tag(fields: &[ber::Tlv], tag: u16) -> Option<&ber::Tlv> {
    return fields.iter().find(|tlv| helpers::get_tlv_tag(tlv) == tag);
}

/// How many bits a big-endian unsigned value needs.
fn bit_length(bytes: &[u8]) -> usize {
    let first_nonzero = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let significant = &bytes[first_nonzero..];
    return match significant.first() {
        Some(first) => significant.len() * 8 - first.leading_zeros() as usize,
        None => 0,
    };
}

/// The dotted OID an AlgorithmIdentifier opens with.
pub fn algorithm_oid(algorithm_identifier: &ber::Tlv) -> Option<String> {
    let fields = children(algorithm_identifier);
    let oid = fields.first()?;
    if helpers::get_tlv_tag(oid) != TAG_OBJECT_IDENTIFIER {
        return None;
    }
    return Some(format_oid(primitive_bytes(oid)?));
}

/// Parse a SubjectPublicKeyInfo.
///
/// ```text
/// SubjectPublicKeyInfo ::= SEQUENCE {
///     algorithm        AlgorithmIdentifier,
///     subjectPublicKey BIT STRING
/// }
/// ```
pub fn parse_subject_public_key_info(spki: &ber::Tlv) -> Option<PublicKey> {
    let fields = children(spki);
    let algorithm_identifier = first_with_tag(&fields, TAG_SEQUENCE)?;
    let bit_string = primitive_bytes(first_with_tag(&fields, TAG_BIT_STRING)?)?;
    // The first byte counts unused trailing bits, zero for any key in whole octets.
    if bit_string.is_empty() || bit_string[0] != 0x00 {
        return None;
    }
    let key = bit_string[1..].to_vec();
    let algorithm = algorithm_oid(algorithm_identifier)?;

    let kind = if algorithm == OID_RSA_ENCRYPTION || algorithm == OID_RSASSA_PSS {
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        let rsa_public_key = ber::Tlv::parse(&key).0.ok()?;
        let modulus = children(&rsa_public_key)
            .iter()
            .find(|tlv| helpers::get_tlv_tag(tlv) == TAG_INTEGER)
            .and_then(|tlv| primitive_bytes(tlv).cloned())?;
        PublicKeyKind::Rsa {
            modulus_bits: bit_length(&modulus),
        }
    } else if algorithm == OID_EC_PUBLIC_KEY {
        PublicKeyKind::Ec
    } else if OID_DH.contains(&algorithm.as_str()) {
        PublicKeyKind::Dh
    } else if algorithm == OID_STANDARDIZED_DOMAIN_PARAMETERS {
        // The ID says which: 0 to 2 are MODP groups, the rest curves.
        match parse_domain_parameters(algorithm_identifier).parameter_id() {
            Some(0..=2) => PublicKeyKind::Dh,
            Some(_) => PublicKeyKind::Ec,
            None => PublicKeyKind::Unrecognized(algorithm),
        }
    } else {
        PublicKeyKind::Unrecognized(algorithm)
    };

    let domain_parameters = match kind {
        PublicKeyKind::Ec | PublicKeyKind::Dh => parse_domain_parameters(algorithm_identifier),
        _ => DomainParameters::Unrecognized,
    };

    return Some(PublicKey {
        kind,
        domain_parameters,
        key,
    });
}

/// Describe a public key by algorithm and size, e.g. "RSA, 2048-bit".
pub fn describe_public_key(public_key: &PublicKey) -> String {
    return match &public_key.kind {
        PublicKeyKind::Rsa { modulus_bits } => format!("RSA, {}-bit", modulus_bits),
        PublicKeyKind::Ec => format!(
            "EC, {}",
            describe_domain_parameters(&public_key.domain_parameters, Some(&public_key.key))
        ),
        PublicKeyKind::Dh => format!(
            "DH, {}",
            describe_domain_parameters(&public_key.domain_parameters, None)
        ),
        PublicKeyKind::Unrecognized(oid) => format!("unrecognized key algorithm {}", oid),
    };
}

/// Name a signature algorithm from its OID's DER value bytes, falling back to
/// the dotted form.
pub fn describe_signature_algorithm(oid_bytes: &[u8]) -> String {
    let oid = format_oid(oid_bytes);
    return match SIGNATURE_ALGORITHMS
        .iter()
        .find(|(known, _, _)| *known == oid)
    {
        Some((_, name, _)) => name.to_string(),
        None => oid,
    };
}

/// Name a digest from an AlgorithmIdentifier.
fn digest_name(algorithm_identifier: Option<&ber::Tlv>) -> Option<String> {
    let fields = children(algorithm_identifier?);
    let oid = primitive_bytes(first_with_tag(&fields, TAG_OBJECT_IDENTIFIER)?)?;
    return DocumentHashAlgorithm::from_oid_bytes(oid).map(|digest| digest.to_string());
}

/// The nearest standard curve size for a scalar of this many bytes.
fn curve_bits_for_scalar_bytes(scalar_bytes: usize) -> Option<usize> {
    return [
        (24, 192),
        (28, 224),
        (32, 256),
        (40, 320),
        (48, 384),
        (64, 512),
        (66, 521),
    ]
    .into_iter()
    .find(|(bytes, _)| scalar_bytes <= *bytes)
    .map(|(_, bits)| bits);
}

/// Read the signing key's size off a signature.
///
/// RSA signatures are exactly as long as the modulus. ECDSA's r and s are
/// numbers below the curve's order, so their length gives the curve's size;
/// either can come out a byte short by chance, which is why the larger is
/// taken and rounded up to a standard size.
fn signer_key_bits(family: SignatureFamily, signature: &[u8]) -> Option<usize> {
    let strip = |bytes: &[u8]| {
        let first_nonzero = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        bytes.len() - first_nonzero
    };
    return match family {
        SignatureFamily::Rsa if !signature.is_empty() => Some(signature.len() * 8),
        SignatureFamily::Ecdsa => {
            let sequence = ber::Tlv::parse(signature).0.ok()?;
            let scalars: Vec<usize> = children(&sequence)
                .iter()
                .filter(|tlv| helpers::get_tlv_tag(tlv) == TAG_INTEGER)
                .filter_map(primitive_bytes)
                .map(|bytes| strip(bytes))
                .collect();
            if scalars.len() != 2 {
                return None;
            }
            curve_bits_for_scalar_bytes(*scalars.iter().max()?)
        }
        SignatureFamily::EcdsaPlain if !signature.is_empty() && signature.len() % 2 == 0 => {
            curve_bits_for_scalar_bytes(signature.len() / 2)
        }
        _ => None,
    };
}

/// Describe a signature: its algorithm, and the size of the key behind it.
///
/// `digest_algorithm` is the CMS SignerInfo's, which names the hash when the
/// signature algorithm is plain rsaEncryption, as many EF.SODs have it.
pub fn summarize_signature(
    signature_algorithm: &ber::Tlv,
    digest_algorithm: Option<&ber::Tlv>,
    signature: &[u8],
) -> SignatureSummary {
    let oid = algorithm_oid(signature_algorithm).unwrap_or_default();

    let (algorithm, family) = if oid == OID_RSA_ENCRYPTION {
        let name = match digest_name(digest_algorithm) {
            Some(digest) => format!("RSA with {}", digest),
            None => "RSA".to_string(),
        };
        (name, SignatureFamily::Rsa)
    } else if oid == OID_RSASSA_PSS {
        // RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] AlgorithmIdentifier
        // DEFAULT sha1, ... }
        let parameters = children(signature_algorithm);
        let hash = parameters
            .get(1)
            .map(children)
            .and_then(|fields| fields.first().cloned())
            .filter(|tlv| helpers::get_tlv_tag(tlv) == 0xA0)
            .and_then(|tagged| children(&tagged).first().cloned());
        let digest = match hash {
            Some(hash) => digest_name(Some(&hash)),
            None => Some("SHA-1".to_string()),
        };
        let name = match digest {
            Some(digest) => format!("RSASSA-PSS with {}", digest),
            None => "RSASSA-PSS".to_string(),
        };
        (name, SignatureFamily::Rsa)
    } else {
        match SIGNATURE_ALGORITHMS
            .iter()
            .find(|(known, _, _)| *known == oid)
        {
            Some((_, name, family)) => (name.to_string(), *family),
            None => (oid, SignatureFamily::Unrecognized),
        }
    };

    let signer_key_kind = match family {
        SignatureFamily::Rsa => Some("RSA"),
        SignatureFamily::Ecdsa | SignatureFamily::EcdsaPlain => Some("EC"),
        SignatureFamily::Unrecognized => None,
    };

    return SignatureSummary {
        algorithm,
        signer_key_bits: signer_key_bits(family, signature),
        signer_key_kind,
    };
}

/// Describe the key behind a signature, e.g. "RSA, 4096-bit (from the signature)".
pub fn describe_signer_key(summary: &SignatureSummary) -> Option<String> {
    let bits = summary.signer_key_bits?;
    let kind = summary.signer_key_kind?;
    let approximate = if kind == "EC" { "about " } else { "" };
    return Some(format!(
        "{}, {}{}-bit (read off the signature)",
        kind, approximate, bits
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::encode_ber;
    use crate::pace::domain::EcCurve;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    fn tlv(bytes: &[u8]) -> ber::Tlv {
        return ber::Tlv::parse(bytes).0.unwrap();
    }

    /// An RSA SubjectPublicKeyInfo with a modulus of the given size.
    fn rsa_spki(modulus_bits: usize) -> Vec<u8> {
        let mut modulus = vec![0x00, 0x80];
        modulus.extend(vec![0x01; modulus_bits / 8 - 1]);
        let rsa_public_key = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &modulus),
                encode_ber(&[0x02], &hex("010001")),
            ]
            .concat(),
        );
        return encode_ber(
            &[0x30],
            &vec![
                hex("300D 0609 2A864886F70D010101 0500"),
                encode_ber(&[0x03], &vec![vec![0x00], rsa_public_key].concat()),
            ]
            .concat(),
        );
    }

    #[test]
    fn measures_an_rsa_key() {
        for bits in [1024, 2048, 3072] {
            let key = parse_subject_public_key_info(&tlv(&rsa_spki(bits))).unwrap();
            assert_eq!(key.kind, PublicKeyKind::Rsa { modulus_bits: bits });
            assert_eq!(describe_public_key(&key), format!("RSA, {}-bit", bits));
        }
    }

    #[test]
    fn names_an_ec_key_on_a_named_curve() {
        // id-ecPublicKey on secp384r1, with a stand-in point.
        let spki = encode_ber(
            &[0x30],
            &vec![
                hex("3010 0607 2A8648CE3D0201 0605 2B81040022"),
                encode_ber(&[0x03], &hex("00 04")),
            ]
            .concat(),
        );
        let key = parse_subject_public_key_info(&tlv(&spki)).unwrap();
        assert_eq!(key.kind, PublicKeyKind::Ec);
        assert_eq!(
            key.domain_parameters,
            DomainParameters::NamedCurve(EcCurve::NistP384)
        );
        assert_eq!(describe_public_key(&key), "EC, NIST P-384 (named curve)");
    }

    #[test]
    fn reads_the_signer_key_size_off_an_rsa_signature() {
        let algorithm = tlv(&hex("300D 0609 2A864886F70D01010B 0500"));
        let summary = summarize_signature(&algorithm, None, &vec![0x5A; 512]);
        assert_eq!(summary.algorithm, "RSA with SHA-256");
        assert_eq!(summary.signer_key_bits, Some(4096));
        assert_eq!(
            describe_signer_key(&summary).unwrap(),
            "RSA, 4096-bit (read off the signature)"
        );
    }

    /// Plain rsaEncryption leaves the hash to the SignerInfo's digestAlgorithm.
    #[test]
    fn takes_the_hash_from_the_digest_algorithm_for_plain_rsa() {
        let algorithm = tlv(&hex("300D 0609 2A864886F70D010101 0500"));
        let digest = tlv(&hex("300D 0609 608648016503040202 0500"));
        let summary = summarize_signature(&algorithm, Some(&digest), &vec![0x5A; 256]);
        assert_eq!(summary.algorithm, "RSA with SHA-384");
        assert_eq!(summary.signer_key_bits, Some(2048));
    }

    #[test]
    fn names_the_hash_inside_pss_parameters() {
        // RSASSA-PSS with hashAlgorithm [0] SHA-1 spelled out.
        let algorithm = tlv(&hex(
            "3018 0609 2A864886F70D01010A 300B A009 3007 0605 2B0E03021A",
        ));
        assert_eq!(
            summarize_signature(&algorithm, None, &[0; 256]).algorithm,
            "RSASSA-PSS with SHA-1"
        );
        // No hashAlgorithm at all, which defaults to SHA-1.
        let algorithm = tlv(&hex("300D 0609 2A864886F70D01010A 3000"));
        assert_eq!(
            summarize_signature(&algorithm, None, &[0; 256]).algorithm,
            "RSASSA-PSS with SHA-1"
        );
        // hashAlgorithm [0] SHA-256.
        let algorithm = tlv(&hex(
            "301E 0609 2A864886F70D01010A 3011 A00F 300D 0609 608648016503040201 0500",
        ));
        assert_eq!(
            summarize_signature(&algorithm, None, &[0; 256]).algorithm,
            "RSASSA-PSS with SHA-256"
        );
    }

    /// r and s can each come out a byte short; the larger one gives the size.
    #[test]
    fn reads_the_curve_size_off_an_ecdsa_signature() {
        let algorithm = tlv(&hex("300A 0608 2A8648CE3D040303"));
        let r = vec![0x7F; 48];
        let mut s = vec![0x00];
        s.extend(vec![0x7F; 47]);
        let signature = encode_ber(
            &[0x30],
            &vec![encode_ber(&[0x02], &r), encode_ber(&[0x02], &s)].concat(),
        );
        let summary = summarize_signature(&algorithm, None, &signature);
        assert_eq!(summary.algorithm, "ECDSA with SHA-384");
        assert_eq!(summary.signer_key_bits, Some(384));

        // A 256-bit curve whose r happened to start with a zero byte.
        let signature = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &vec![0x7F; 31]),
                encode_ber(&[0x02], &vec![0x7F; 32]),
            ]
            .concat(),
        );
        assert_eq!(
            summarize_signature(&algorithm, None, &signature).signer_key_bits,
            Some(256)
        );
        // P-521's scalars run to 66 bytes.
        let signature = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &vec![0x01; 66]),
                encode_ber(&[0x02], &vec![0x01; 65]),
            ]
            .concat(),
        );
        assert_eq!(
            summarize_signature(&algorithm, None, &signature).signer_key_bits,
            Some(521)
        );
    }

    #[test]
    fn reads_the_curve_size_off_a_plain_ecdsa_signature() {
        // ecdsa-plain-SHA256, r and s concatenated.
        let algorithm = tlv(&hex("300C 060A 04007F00070101040103"));
        let summary = summarize_signature(&algorithm, None, &[0x11; 64]);
        assert_eq!(summary.algorithm, "ECDSA (plain) with SHA-256");
        assert_eq!(summary.signer_key_bits, Some(256));
    }

    #[test]
    fn survives_garbage() {
        let algorithm = tlv(&hex("300A 0608 2A8648CE3D040302"));
        assert_eq!(
            summarize_signature(&algorithm, None, &hex("0400")).signer_key_bits,
            None
        );
        assert!(parse_subject_public_key_info(&tlv(&hex("3000"))).is_none());
        assert!(parse_subject_public_key_info(&tlv(&hex("0400"))).is_none());
        // An RSA key whose BIT STRING is not an RSAPublicKey.
        let spki = hex("3012 300D 0609 2A864886F70D010101 0500 0301 00");
        assert!(parse_subject_public_key_info(&tlv(&spki)).is_none());
    }
}
