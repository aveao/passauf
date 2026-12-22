//! Shared parsing for the SecurityInfos structure (ICAO 9303 p11 section 9.2)
//!
//! The same `SecurityInfos ::= SET OF SecurityInfo` turns up in three places:
//! bare in EF.CardAccess, wrapped in tag 0x6E in DG14, and inside the CMS
//! eContent of EF.CardSecurity. Only the wrapping differs, so the entry
//! parsing lives here, as does describing an entry for display, so the CLI and
//! the app say the same thing about it.
//!
//! Everything here reads data straight off a document, so nothing may panic on
//! malformed input: a field of the wrong shape makes the entry unknown rather
//! than taking the read down.

use iso7816_tlv::ber;
#[cfg(feature = "cli")]
use simplelog::info;
use simplelog::{debug, warn};

use crate::helpers::{self, parse_unsigned_integer};
use crate::pace::domain::{self, EcCurve};
use crate::pace::oids::{KeyAgreement, PaceAlgorithm, PACE_OID_PREFIX};
use crate::types::ef_cardaccess::{
    describe_protocol_oid, format_oid, ActiveAuthenticationInfo, ChipAuthenticationInfo,
    ChipAuthenticationPublicKeyInfo, DhParameters, DomainParameterInfo, DomainParameters, PaceInfo,
    SecurityInfo, SecurityInfoContent, TerminalAuthenticationInfo,
};

/// DER tags used inside SecurityInfos.
pub const TAG_SEQUENCE: u32 = 0x30;
pub const TAG_SET: u32 = 0x31;
pub const TAG_OBJECT_IDENTIFIER: u32 = 0x06;
pub const TAG_INTEGER: u32 = 0x02;
pub const TAG_BIT_STRING: u32 = 0x03;
pub const TAG_OCTET_STRING: u32 = 0x04;

/// bsi-de protocols(2) smartcard(2), under which every TR-03110 protocol sits.
const BSI_SMARTCARD_PREFIX: [u8; 7] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02];
/// The arc under that prefix for each family.
const ARC_PK: u8 = 0x01;
const ARC_TA: u8 = 0x02;
const ARC_CA: u8 = 0x03;
const ARC_PT: u8 = 0x08;
/// id-icao-mrtd-security-aaProtocolObject, `2.23.136.1.1.5`.
const OID_AA_PROTOCOL: [u8; 6] = [0x67, 0x81, 0x08, 0x01, 0x01, 0x05];
/// id-EFDIR, `2.23.136.1.1.13`.
const OID_EF_DIR: [u8; 6] = [0x67, 0x81, 0x08, 0x01, 0x01, 0x0D];

/// standardizedDomainParameters, `0.4.0.127.0.7.1.2` (TR-03110 Part 3 A.2.1.1).
const OID_STANDARDIZED_DOMAIN_PARAMETERS: [u8; 7] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x02];
/// id-ecPublicKey, `1.2.840.10045.2.1`.
const OID_EC_PUBLIC_KEY: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// prime-field, `1.2.840.10045.1.1`, the only field type the standards use.
const OID_PRIME_FIELD: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x01, 0x01];
/// dhpublicnumber, `1.2.840.10046.2.1` (X9.42).
const OID_DH_PUBLIC_NUMBER: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01];
/// dhKeyAgreement, `1.2.840.113549.1.3.1` (PKCS #3), which some issuers use instead.
const OID_DH_KEY_AGREEMENT: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01];

/// RFC 5480 and RFC 5639 names for the curves with a standardized parameter ID.
const NAMED_CURVES: &[(&str, EcCurve)] = &[
    ("1.2.840.10045.3.1.1", EcCurve::NistP192),
    ("1.3.132.0.33", EcCurve::NistP224),
    ("1.2.840.10045.3.1.7", EcCurve::NistP256),
    ("1.3.132.0.34", EcCurve::NistP384),
    ("1.3.132.0.35", EcCurve::NistP521),
    ("1.3.36.3.3.2.8.1.1.3", EcCurve::BrainpoolP192r1),
    ("1.3.36.3.3.2.8.1.1.5", EcCurve::BrainpoolP224r1),
    ("1.3.36.3.3.2.8.1.1.7", EcCurve::BrainpoolP256r1),
    ("1.3.36.3.3.2.8.1.1.9", EcCurve::BrainpoolP320r1),
    ("1.3.36.3.3.2.8.1.1.11", EcCurve::BrainpoolP384r1),
    ("1.3.36.3.3.2.8.1.1.13", EcCurve::BrainpoolP512r1),
];

/// A TLV's children, or none for a primitive.
///
/// `helpers::get_tlv_constructed_value` panics on a primitive, which a document
/// can hand us anywhere it likes.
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

/// The first child with a given tag.
fn first_with_tag(fields: &[ber::Tlv], tag: u32) -> Option<&ber::Tlv> {
    return fields.iter().find(|tlv| helpers::get_tlv_tag(tlv) == tag);
}

/// Every INTEGER among some fields, in order, each as its value or as None when
/// it is not one this can hold: negative, empty, or wider than 64 bits.
///
/// One that will not read keeps its place, because callers tell these INTEGERs
/// apart by position: the first is a version, the second an ID. Leaving it out
/// would move the next one up, and an entry would report its parameter ID as its
/// version.
fn small_integers(fields: &[ber::Tlv]) -> Vec<Option<u64>> {
    return fields
        .iter()
        .filter(|tlv| helpers::get_tlv_tag(tlv) == TAG_INTEGER)
        .map(parse_unsigned_integer)
        .collect();
}

/// The INTEGER at a position among those [`small_integers`] found, when it is
/// there and it read.
fn integer_at(integers: &[Option<u64>], position: usize) -> Option<u64> {
    return integers.get(position).copied().flatten();
}

/// Big-endian bytes without their leading zeros.
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    return &bytes[first_nonzero..];
}

/// How many bits a big-endian unsigned value needs.
fn bit_length(bytes: &[u8]) -> usize {
    let significant = strip_leading_zeros(bytes);
    return match significant.first() {
        Some(first) => significant.len() * 8 - first.leading_zeros() as usize,
        None => 0,
    };
}

/// Read the domain parameters an AlgorithmIdentifier names.
///
/// ```text
/// AlgorithmIdentifier ::= SEQUENCE {
///     algorithm  OBJECT IDENTIFIER,
///     parameters ANY DEFINED BY algorithm OPTIONAL
/// }
/// ```
pub fn parse_domain_parameters(algorithm_identifier: &ber::Tlv) -> DomainParameters {
    let fields = children(algorithm_identifier);
    let algorithm = match fields.first() {
        Some(tlv) if helpers::get_tlv_tag(tlv) == TAG_OBJECT_IDENTIFIER => {
            match primitive_bytes(tlv) {
                Some(bytes) => bytes.clone(),
                None => return DomainParameters::Unrecognized,
            }
        }
        _ => return DomainParameters::Unrecognized,
    };
    let parameters = fields.get(1);

    if algorithm == OID_STANDARDIZED_DOMAIN_PARAMETERS {
        return match parameters.and_then(parse_unsigned_integer) {
            Some(parameter_id) => DomainParameters::Standardized(parameter_id),
            None => DomainParameters::Unrecognized,
        };
    }

    if algorithm == OID_EC_PUBLIC_KEY {
        let parameters = match parameters {
            Some(parameters) => parameters,
            None => return DomainParameters::Unrecognized,
        };
        return match helpers::get_tlv_tag(parameters) {
            TAG_OBJECT_IDENTIFIER => {
                let oid = format_oid(primitive_bytes(parameters).map_or(&[][..], |b| b));
                match NAMED_CURVES.iter().find(|(name, _)| *name == oid) {
                    Some((_, curve)) => DomainParameters::NamedCurve(*curve),
                    None => DomainParameters::Unrecognized,
                }
            }
            TAG_SEQUENCE => parse_explicit_ec_parameters(parameters),
            _ => DomainParameters::Unrecognized,
        };
    }

    if algorithm == OID_DH_PUBLIC_NUMBER || algorithm == OID_DH_KEY_AGREEMENT {
        // Both open with the prime and the generator. After those X9.42's
        // DomainParameters has the subgroup's order, where PKCS #3's DHParameter may
        // have the length of a private key. ICAO 9303 p11 asks for the latter, and
        // section 8.5 warns of chips that use the former.
        //
        // The OID says which it is, except that ICAO 9303 p11 section 9.5.2 has X9.42's
        // stand for either. A length is a few bytes, and no order is that short.
        let integers: Vec<Vec<u8>> = parameters
            .map(children)
            .unwrap_or_default()
            .iter()
            .take_while(|tlv| helpers::get_tlv_tag(tlv) == TAG_INTEGER)
            .filter_map(|tlv| primitive_bytes(tlv).map(|bytes| strip_leading_zeros(bytes).to_vec()))
            .collect();
        return match integers.as_slice() {
            [prime, generator, rest @ ..] => DomainParameters::ExplicitDh(DhParameters {
                prime: prime.clone(),
                generator: generator.clone(),
                order: rest.first().filter(|order| order.len() > 8).cloned(),
            }),
            _ => DomainParameters::Unrecognized,
        };
    }

    // Some chips put the parameter ID beside an OID other than the one TR-03110
    // asks for. An INTEGER standing alone there can only be that ID.
    return match parameters {
        Some(tlv) if helpers::get_tlv_tag(tlv) == TAG_INTEGER => {
            match parse_unsigned_integer(tlv) {
                Some(parameter_id) => DomainParameters::Standardized(parameter_id),
                None => DomainParameters::Unrecognized,
            }
        }
        _ => DomainParameters::Unrecognized,
    };
}

/// Read spelled-out elliptic curve parameters.
///
/// ```text
/// ECParameters ::= SEQUENCE {
///     version  INTEGER { ecpVer1(1) },
///     fieldID  SEQUENCE { fieldType OBJECT IDENTIFIER, prime INTEGER },
///     curve    SEQUENCE { a OCTET STRING, b OCTET STRING, seed BIT STRING OPTIONAL },
///     base     OCTET STRING,
///     order    INTEGER,
///     cofactor INTEGER OPTIONAL
/// }
/// ```
///
/// The curve is named only when its prime, both coefficients and its base point
/// are those of a curve we hold the parameters for. Brainpool's twisted curves
/// share a prime with the untwisted ones, so the prime alone would not do, and the
/// same curve with another base point is a different set of domain parameters:
/// keys agreed over it are not keys over the curve the name promises. The order
/// and cofactor are not compared, since the curve and the base point fix them.
fn parse_explicit_ec_parameters(ec_parameters: &ber::Tlv) -> DomainParameters {
    let fields = children(ec_parameters);
    let sequences: Vec<&ber::Tlv> = fields
        .iter()
        .filter(|tlv| helpers::get_tlv_tag(tlv) == TAG_SEQUENCE)
        .collect();
    let (field_id, curve) = match sequences.as_slice() {
        [field_id, curve, ..] => (children(field_id), children(curve)),
        _ => return DomainParameters::Unrecognized,
    };

    let is_prime_field = field_id.first().is_some_and(|tlv| {
        helpers::get_tlv_tag(tlv) == TAG_OBJECT_IDENTIFIER
            && primitive_bytes(tlv).is_some_and(|oid| *oid == OID_PRIME_FIELD)
    });
    let prime = first_with_tag(&field_id, TAG_INTEGER).and_then(primitive_bytes);
    let prime = match (is_prime_field, prime) {
        (true, Some(prime)) => prime,
        _ => return DomainParameters::Unrecognized,
    };

    let coefficients: Vec<&Vec<u8>> = curve
        .iter()
        .filter(|tlv| helpers::get_tlv_tag(tlv) == TAG_OCTET_STRING)
        .filter_map(primitive_bytes)
        .collect();
    // base is the OCTET STRING beside the two SEQUENCEs, not one of those inside curve.
    let base = first_with_tag(&fields, TAG_OCTET_STRING).and_then(primitive_bytes);
    let identified = match (coefficients.as_slice(), base) {
        ([a, b, ..], Some(base)) => EcCurve::ALL.into_iter().find(|candidate| {
            candidate.parameters().is_some_and(|known| {
                strip_leading_zeros(known.p) == strip_leading_zeros(prime)
                    && strip_leading_zeros(known.a) == strip_leading_zeros(a)
                    && strip_leading_zeros(known.b) == strip_leading_zeros(b)
            }) && is_standard_generator(*candidate, base)
        }),
        _ => None,
    };

    return DomainParameters::ExplicitEc {
        curve: identified,
        field_bits: bit_length(prime),
    };
}

/// Whether an encoded point is a curve's standard generator.
///
/// SEC1 allows the point uncompressed, `04 || X || Y`, or compressed to `02 || X`
/// or `03 || X` by the parity of Y, and explicit parameters use either.
fn is_standard_generator(curve: EcCurve, base: &[u8]) -> bool {
    let generator = match crate::pace::ecdh::ops_for(curve) {
        Some(ops) => ops.generator(),
        None => return false,
    };
    if base == generator.as_slice() {
        return true;
    }
    let coordinate_length = (generator.len() - 1) / 2;
    let (x, y) = generator[1..].split_at(coordinate_length);
    return match base.split_first() {
        Some((marker @ (0x02 | 0x03), base_x)) => {
            base_x == x && y.last().is_some_and(|last| (last & 1) == (marker & 1))
        }
        _ => false,
    };
}

/// Parse a ChipAuthenticationPublicKeyInfo.
///
/// ```text
/// ChipAuthenticationPublicKeyInfo ::= SEQUENCE {
///     protocol                    OBJECT IDENTIFIER,
///     chipAuthenticationPublicKey SubjectPublicKeyInfo,
///     keyId                       INTEGER OPTIONAL
/// }
/// ```
///
/// The SubjectPublicKeyInfo holds an AlgorithmIdentifier naming the domain
/// parameters and a BIT STRING holding the key itself.
fn parse_chip_authentication_public_key(
    key_agreement: KeyAgreement,
    fields: &[ber::Tlv],
) -> Option<ChipAuthenticationPublicKeyInfo> {
    // chipAuthenticationPublicKey is the SubjectPublicKeyInfo sequence.
    let spki_fields = children(first_with_tag(fields, TAG_SEQUENCE)?);

    let domain_parameters = match first_with_tag(&spki_fields, TAG_SEQUENCE) {
        Some(algorithm_identifier) => parse_domain_parameters(algorithm_identifier),
        None => DomainParameters::Unrecognized,
    };

    let key_bytes = primitive_bytes(first_with_tag(&spki_fields, TAG_BIT_STRING)?)?;
    // A BIT STRING's first content byte counts the unused trailing bits, which
    // is always zero for a key encoded in whole octets.
    if key_bytes.is_empty() || key_bytes[0] != 0x00 {
        return None;
    }

    // keyId, when present, is the INTEGER sitting beside the SubjectPublicKeyInfo
    // rather than inside it.
    let key_id = integer_at(&small_integers(fields), 0);

    return Some(ChipAuthenticationPublicKeyInfo {
        key_agreement,
        domain_parameters,
        public_key: key_bytes[1..].to_vec(),
        key_id,
    });
}

/// Parse PACEDomainParameterInfo or ChipAuthenticationDomainParameterInfo.
///
/// ```text
/// SEQUENCE {
///     protocol        OBJECT IDENTIFIER,
///     domainParameter AlgorithmIdentifier,
///     parameterId     INTEGER OPTIONAL   -- keyId for Chip Authentication
/// }
/// ```
fn parse_domain_parameter_info(fields: &[ber::Tlv]) -> Option<DomainParameterInfo> {
    let algorithm_identifier = first_with_tag(fields, TAG_SEQUENCE)?;
    return Some(DomainParameterInfo {
        domain_parameters: parse_domain_parameters(algorithm_identifier),
        id: integer_at(&small_integers(fields), 0),
    });
}

/// Work out what an entry is from its protocol and read it accordingly.
///
/// Returns None for a recognized kind that did not parse, which the caller
/// keeps as unknown.
fn parse_content(protocol: &[u8], fields: &[ber::Tlv]) -> Option<SecurityInfoContent> {
    // Everything after the protocol.
    let rest = &fields[1..];

    if let Some(algorithm) = PaceAlgorithm::from_oid_bytes(protocol) {
        // requiredData is the version and optionalData the parameter ID.
        let integers = small_integers(rest);
        let version = match integer_at(&integers, 0) {
            Some(version) => version,
            None => {
                warn!(
                    "PACEInfo for {} has no readable version, skipping it.",
                    format_oid(protocol)
                );
                return None;
            }
        };
        return Some(SecurityInfoContent::Pace(PaceInfo {
            algorithm,
            version,
            parameter_id: integer_at(&integers, 1),
        }));
    }

    // id-PACE-DH-GM and the rest, which stop one arc short of a PACEInfo's.
    if protocol.len() == PACE_OID_PREFIX.len() + 1 && protocol.starts_with(&PACE_OID_PREFIX) {
        return parse_domain_parameter_info(rest).map(SecurityInfoContent::PaceDomainParameters);
    }

    if protocol == OID_AA_PROTOCOL {
        let version = integer_at(&small_integers(rest), 0)?;
        let signature_algorithm =
            primitive_bytes(first_with_tag(rest, TAG_OBJECT_IDENTIFIER)?)?.clone();
        return Some(SecurityInfoContent::ActiveAuthentication(
            ActiveAuthenticationInfo {
                version,
                signature_algorithm,
            },
        ));
    }

    if protocol == OID_EF_DIR {
        let contents = primitive_bytes(first_with_tag(rest, TAG_OCTET_STRING)?)?.clone();
        return Some(SecurityInfoContent::EfDir(contents));
    }

    if !protocol.starts_with(&BSI_SMARTCARD_PREFIX) {
        return None;
    }
    let arcs = &protocol[BSI_SMARTCARD_PREFIX.len()..];
    let key_agreement = |arc: u8| match arc {
        0x01 => Some(KeyAgreement::Dh),
        0x02 => Some(KeyAgreement::Ecdh),
        _ => None,
    };

    return match arcs {
        // id-PK-DH, id-PK-ECDH
        [ARC_PK, arc] => parse_chip_authentication_public_key(key_agreement(*arc)?, rest)
            .map(SecurityInfoContent::ChipAuthenticationPublicKey),
        // id-CA-DH, id-CA-ECDH
        [ARC_CA, arc] if key_agreement(*arc).is_some() => parse_domain_parameter_info(rest)
            .map(SecurityInfoContent::ChipAuthenticationDomainParameters),
        // id-CA-DH-3DES-CBC-CBC and the rest.
        [ARC_CA, arc, 0x01..=0x04] if key_agreement(*arc).is_some() => {
            let integers = small_integers(rest);
            Some(SecurityInfoContent::ChipAuthentication(
                ChipAuthenticationInfo {
                    version: integer_at(&integers, 0)?,
                    key_id: integer_at(&integers, 1),
                },
            ))
        }
        // id-PT, which wraps a SecurityInfos SET of its own.
        [ARC_PT] => {
            let set = first_with_tag(rest, TAG_SET)?;
            Some(SecurityInfoContent::PrivilegedTerminal(
                parse_security_infos(&children(set)),
            ))
        }
        // id-TA
        [ARC_TA] => {
            let version = integer_at(&small_integers(rest), 0)?;
            // TR-03110 wraps the file ID in a FileID SEQUENCE; older documents
            // carry the bare OCTET STRING.
            let ef_cvca = match rest
                .iter()
                .find(|tlv| matches!(helpers::get_tlv_tag(tlv), TAG_OCTET_STRING | TAG_SEQUENCE))
            {
                Some(tlv) if helpers::get_tlv_tag(tlv) == TAG_SEQUENCE => {
                    first_with_tag(&children(tlv), TAG_OCTET_STRING)
                        .and_then(primitive_bytes)
                        .cloned()
                }
                Some(tlv) => primitive_bytes(tlv).cloned(),
                None => None,
            };
            Some(SecurityInfoContent::TerminalAuthentication(
                TerminalAuthenticationInfo { version, ef_cvca },
            ))
        }
        _ => None,
    };
}

/// Parse one SecurityInfo entry.
///
/// Returns None only when the entry is not a SEQUENCE opening with an object
/// identifier, i.e. not a SecurityInfo at all. Anything that is one but that
/// we cannot read is kept as unknown.
pub fn parse_security_info(entry: &ber::Tlv) -> Option<SecurityInfo> {
    if helpers::get_tlv_tag(entry) != TAG_SEQUENCE {
        warn!(
            "Skipping a SecurityInfos entry with unexpected tag 0x{:02x}.",
            helpers::get_tlv_tag(entry)
        );
        return None;
    }
    let fields = children(entry);
    let protocol = match fields.first() {
        Some(tlv) if helpers::get_tlv_tag(tlv) == TAG_OBJECT_IDENTIFIER => {
            primitive_bytes(tlv)?.clone()
        }
        _ => return None,
    };

    let content = parse_content(&protocol, &fields).unwrap_or_else(|| {
        debug!("Keeping SecurityInfo {} as unknown.", format_oid(&protocol));
        SecurityInfoContent::Unknown
    });
    return Some(SecurityInfo {
        protocol,
        der: entry.to_vec(),
        content,
    });
}

/// Parse a SecurityInfos SET's children, i.e. one SEQUENCE per SecurityInfo.
pub fn parse_security_infos(entries: &[ber::Tlv]) -> Vec<SecurityInfo> {
    return entries.iter().filter_map(parse_security_info).collect();
}

/// Find the SecurityInfos SET among some TLVs and parse it.
pub fn parse_security_infos_set(tlvs: &[ber::Tlv]) -> Option<Vec<SecurityInfo>> {
    let set = first_with_tag(tlvs, TAG_SET)?;
    return Some(parse_security_infos(&children(set)));
}

/// Work out which curve a key sits on by testing the point against each one.
///
/// A chip that spells its curve out as explicit domain parameters names no
/// parameter ID, so the point itself is the only thing left to go on. Two
/// curves of the same size could in principle both accept a point, so this is
/// a good guess rather than a guarantee.
pub fn identify_curve(public_key: &[u8]) -> Option<EcCurve> {
    for curve in EcCurve::ALL {
        if crate::pace::ecdh::ops_for(curve).is_some_and(|ops| ops.validate_point(public_key)) {
            return Some(curve);
        }
    }
    return None;
}

/// Name a standardized domain parameter ID.
pub fn describe_parameter_id(parameter_id: u64) -> String {
    // TR-03110 Part 3 A.2.1.1: "Usage of the standardized domain parameter IDs
    // 0, 8 and 9 is deprecated."
    let deprecated = if matches!(parameter_id, 0 | 8 | 9) {
        ", deprecated"
    } else {
        ""
    };
    return match domain::from_parameter_id(parameter_id) {
        Some(parameter) => format!(
            "{} (domain parameter {}{})",
            parameter, parameter_id, deprecated
        ),
        None => format!("domain parameter {}, which is unassigned", parameter_id),
    };
}

/// Describe some domain parameters for display.
///
/// A key, when given, lets a curve the parameters do not name be identified
/// from the point instead, since saying only that a chip used explicit
/// parameters tells the reader nothing useful.
pub fn describe_domain_parameters(
    domain_parameters: &DomainParameters,
    public_key: Option<&[u8]>,
) -> String {
    let from_key = || public_key.and_then(identify_curve);
    return match domain_parameters {
        DomainParameters::Standardized(parameter_id) => describe_parameter_id(*parameter_id),
        DomainParameters::NamedCurve(curve) => format!("{} (named curve)", curve),
        DomainParameters::ExplicitEc {
            curve: Some(curve), ..
        } => format!("{} by explicit domain parameters", curve),
        DomainParameters::ExplicitEc {
            curve: None,
            field_bits,
        } => match from_key().filter(|curve| curve.field_bits() == *field_bits) {
            Some(curve) => format!("{} by explicit domain parameters", curve),
            None => format!(
                "explicit domain parameters, a {}-bit curve passauf does not recognize",
                field_bits
            ),
        },
        DomainParameters::ExplicitDh(parameters) => format!(
            "{}-bit MODP group by explicit domain parameters",
            parameters.modulus_bits()
        ),
        DomainParameters::Unrecognized => match from_key() {
            Some(curve) => format!("{}, identified from the key", curve),
            None => "unrecognized domain parameters".to_string(),
        },
    };
}

/// Format a file identifier the way the standards write them, e.g. `011C`.
fn format_file_id(bytes: &[u8]) -> String {
    return bytes.iter().map(|byte| format!("{:02X}", byte)).collect();
}

/// Describe one SecurityInfo as a label and a value, for the CLI and the app.
///
/// The label names the protocol as the standards do, so it can be looked up;
/// the value is what the entry says about it.
pub fn describe_security_info(security_info: &SecurityInfo) -> (String, String) {
    let oid = format_oid(&security_info.protocol);
    let label = describe_protocol_oid(&oid).unwrap_or_else(|| "Other".to_string());
    let with_id = |text: String, name: &str, id: Option<u64>| match id {
        Some(id) => format!("{}, {} {}", text, name, id),
        None => text,
    };

    let value = match &security_info.content {
        SecurityInfoContent::Pace(pace_info) => {
            let parameters = match pace_info.parameter_id {
                Some(parameter_id) => describe_parameter_id(parameter_id),
                None => "no domain parameter ID".to_string(),
            };
            format!("{}, version {}", parameters, pace_info.version)
        }
        SecurityInfoContent::PaceDomainParameters(info) => with_id(
            describe_domain_parameters(&info.domain_parameters, None),
            "parameter ID",
            info.id,
        ),
        SecurityInfoContent::ActiveAuthentication(info) => format!(
            "{}, version {}",
            crate::dg_parsers::public_keys::describe_signature_algorithm(&info.signature_algorithm),
            info.version
        ),
        SecurityInfoContent::ChipAuthentication(info) => {
            with_id(format!("version {}", info.version), "key", info.key_id)
        }
        SecurityInfoContent::ChipAuthenticationPublicKey(key) => format!(
            "{}, {} bytes",
            with_id(
                describe_domain_parameters(&key.domain_parameters, Some(&key.public_key)),
                "key",
                key.key_id
            ),
            key.public_key.len()
        ),
        SecurityInfoContent::ChipAuthenticationDomainParameters(info) => with_id(
            describe_domain_parameters(&info.domain_parameters, None),
            "key",
            info.id,
        ),
        SecurityInfoContent::TerminalAuthentication(info) => match &info.ef_cvca {
            Some(ef_cvca) => format!(
                "version {}, EF.CVCA at {}",
                info.version,
                format_file_id(ef_cvca)
            ),
            None => format!("version {}", info.version),
        },
        SecurityInfoContent::EfDir(contents) => {
            format!("signed copy of EF.DIR, {} bytes", contents.len())
        }
        SecurityInfoContent::PrivilegedTerminal(inner) if inner.is_empty() => {
            "no entries".to_string()
        }
        SecurityInfoContent::PrivilegedTerminal(inner) => inner
            .iter()
            .map(|info| {
                let (label, value) = describe_security_info(info);
                format!("{}: {}", label, value)
            })
            .collect::<Vec<_>>()
            .join("; "),
        SecurityInfoContent::Unknown => oid,
    };
    return (label, value);
}

/// Why we cannot run a PACEInfo, covering both the algorithm and its domain
/// parameters.
#[cfg(any(feature = "cli", test))]
pub fn unsupported_reason(pace_info: &PaceInfo) -> Option<String> {
    if let Some(reason) = pace_info.algorithm.unsupported_reason() {
        return Some(reason.to_string());
    }

    let parameter_id = pace_info.parameter_id?;
    let parameter = match domain::from_parameter_id(parameter_id) {
        Some(parameter) => parameter,
        None => {
            return Some(format!(
                "domain parameter {} is reserved for future use",
                parameter_id
            ))
        }
    };
    return parameter
        .unsupported_reason()
        .map(|reason| format!("{}: {}", parameter, reason));
}

/// Print every SecurityInfo, one line each.
///
/// `flag_unsupported_pace` marks the PACE variants passauf cannot run, which
/// only matters for the file PACE is chosen from.
#[cfg(feature = "cli")]
pub fn print_security_infos(security_infos: &[SecurityInfo], flag_unsupported_pace: bool) {
    if security_infos.is_empty() {
        info!(
            "{:>pad_len$} <yellow>none</>",
            "SecurityInfos",
            pad_len = 15
        );
    }
    for security_info in security_infos.iter() {
        let (label, value) = describe_security_info(security_info);
        // Say so up front rather than letting the user find out when
        // authentication fails.
        let support = match &security_info.content {
            SecurityInfoContent::Pace(pace_info) if flag_unsupported_pace => {
                match unsupported_reason(pace_info) {
                    Some(reason) => format!(" <red>(unsupported: {})</>", reason),
                    None => String::new(),
                }
            }
            _ => String::new(),
        };
        info!("  <yellow>{}</>: {}{}", label, value, support);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::encode_ber;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    fn parse_one(der: &[u8]) -> SecurityInfo {
        let tlv = ber::Tlv::parse(der).0.unwrap();
        return parse_security_info(&tlv).unwrap();
    }

    /// A curve's parameters as explicit ECParameters, around its own generator.
    fn explicit_ec_parameters(curve: EcCurve) -> Vec<u8> {
        let generator = crate::pace::ecdh::ops_for(curve).unwrap().generator();
        return explicit_ec_parameters_with_base(curve, &generator);
    }

    /// The prime, a and b of a curve, as explicit ECParameters around a base point.
    fn explicit_ec_parameters_with_base(curve: EcCurve, base: &[u8]) -> Vec<u8> {
        let known = curve.parameters().unwrap();
        // DER INTEGERs need a leading zero when the high bit is set.
        let prime = vec![vec![0x00], known.p.to_vec()].concat();
        return encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &[0x01]),
                encode_ber(
                    &[0x30],
                    &vec![
                        encode_ber(&[0x06], &OID_PRIME_FIELD),
                        encode_ber(&[0x02], &prime),
                    ]
                    .concat(),
                ),
                encode_ber(
                    &[0x30],
                    &vec![encode_ber(&[0x04], known.a), encode_ber(&[0x04], known.b)].concat(),
                ),
                encode_ber(&[0x04], base),
                // The order matters to nobody here.
                encode_ber(&[0x02], &[0x01]),
            ]
            .concat(),
        );
    }

    #[test]
    fn reads_a_standardized_parameter_id() {
        let algorithm_identifier = hex("300C 0607 04007F00070102 02010D");
        let tlv = ber::Tlv::parse(&algorithm_identifier).0.unwrap();
        assert_eq!(
            parse_domain_parameters(&tlv),
            DomainParameters::Standardized(13)
        );
    }

    /// A curve spelled out in full is still named when it is one we know.
    #[test]
    fn names_explicit_parameters_that_match_a_known_curve() {
        for curve in [
            EcCurve::BrainpoolP224r1,
            EcCurve::BrainpoolP256r1,
            EcCurve::BrainpoolP320r1,
            EcCurve::BrainpoolP384r1,
            EcCurve::BrainpoolP512r1,
            EcCurve::NistP224,
            EcCurve::NistP256,
            EcCurve::NistP384,
            EcCurve::NistP521,
        ] {
            let algorithm_identifier = encode_ber(
                &[0x30],
                &vec![
                    encode_ber(&[0x06], &OID_EC_PUBLIC_KEY),
                    explicit_ec_parameters(curve),
                ]
                .concat(),
            );
            let tlv = ber::Tlv::parse(&algorithm_identifier).0.unwrap();
            assert_eq!(
                parse_domain_parameters(&tlv),
                DomainParameters::ExplicitEc {
                    curve: Some(curve),
                    field_bits: curve.field_bits()
                },
                "{}",
                curve
            );
        }
    }

    /// The same prime with a different coefficient is a different curve, as
    /// Brainpool's twisted curves are.
    #[test]
    fn does_not_name_a_curve_by_its_prime_alone() {
        let mut ec_parameters = explicit_ec_parameters(EcCurve::BrainpoolP256r1);
        // Flip a bit in b, the last OCTET STRING before base. Behind it sit the
        // base point (a 65-byte point under a two-byte header) and the order.
        let b_end = ec_parameters.len() - 3 - (2 + 65);
        ec_parameters[b_end - 1] ^= 0x01;
        let algorithm_identifier = encode_ber(
            &[0x30],
            &vec![encode_ber(&[0x06], &OID_EC_PUBLIC_KEY), ec_parameters].concat(),
        );
        let tlv = ber::Tlv::parse(&algorithm_identifier).0.unwrap();
        assert_eq!(
            parse_domain_parameters(&tlv),
            DomainParameters::ExplicitEc {
                curve: None,
                field_bits: 256
            }
        );
    }

    /// The right curve around someone else's base point is not the named curve's
    /// domain parameters, whatever the rest says.
    #[test]
    fn does_not_name_a_curve_with_another_base_point() {
        let parse = |base: &[u8]| {
            let algorithm_identifier = encode_ber(
                &[0x30],
                &vec![
                    encode_ber(&[0x06], &OID_EC_PUBLIC_KEY),
                    explicit_ec_parameters_with_base(EcCurve::BrainpoolP256r1, base),
                ]
                .concat(),
            );
            return parse_domain_parameters(&ber::Tlv::parse(&algorithm_identifier).0.unwrap());
        };
        let unnamed = DomainParameters::ExplicitEc {
            curve: None,
            field_bits: 256,
        };
        let named = DomainParameters::ExplicitEc {
            curve: Some(EcCurve::BrainpoolP256r1),
            field_bits: 256,
        };

        let generator = crate::pace::ecdh::ops_for(EcCurve::BrainpoolP256r1)
            .unwrap()
            .generator();
        let mut moved = generator.clone();
        moved[40] ^= 0x01;
        assert_eq!(parse(&moved), unnamed);
        assert_eq!(parse(&[0xDE, 0xAD]), unnamed);
        assert_eq!(parse(&[]), unnamed);

        // The generator compressed is still the generator; its mirror image is not.
        let parity = generator[64] & 1;
        let compressed = vec![vec![0x02 | parity], generator[1..33].to_vec()].concat();
        assert_eq!(parse(&compressed), named);
        let mirrored = vec![vec![0x03 ^ parity], generator[1..33].to_vec()].concat();
        assert_eq!(parse(&mirrored), unnamed);
    }

    #[test]
    fn reads_a_named_curve() {
        // id-ecPublicKey with brainpoolP384r1.
        let algorithm_identifier = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x06], &OID_EC_PUBLIC_KEY),
                encode_ber(&[0x06], &hex("2B240303020801010B")),
            ]
            .concat(),
        );
        let tlv = ber::Tlv::parse(&algorithm_identifier).0.unwrap();
        assert_eq!(
            parse_domain_parameters(&tlv),
            DomainParameters::NamedCurve(EcCurve::BrainpoolP384r1)
        );
    }

    #[test]
    fn reads_explicit_dh_parameters() {
        // A 2048-bit prime: high bit set, so DER pads it with a zero.
        let mut prime = vec![0x00, 0x80];
        prime.extend(vec![0x01; 255]);
        let integer = |bytes: &[u8]| encode_ber(&[0x02], bytes);
        let order = [0x55; 28];
        for (oid, third, expected_order) in [
            // X9.42, with an order. Then PKCS #3, without and with a private key length.
            (
                OID_DH_PUBLIC_NUMBER.as_slice(),
                integer(&order),
                Some(order.to_vec()),
            ),
            (OID_DH_KEY_AGREEMENT.as_slice(), vec![], None),
            (
                OID_DH_KEY_AGREEMENT.as_slice(),
                integer(&[0x00, 0xE0]),
                None,
            ),
            (
                OID_DH_PUBLIC_NUMBER.as_slice(),
                integer(&[0x00, 0xE0]),
                None,
            ),
        ] {
            let fields = [integer(&prime), integer(&[0x02]), third].concat();
            let algorithm_identifier = encode_ber(
                &[0x30],
                &[encode_ber(&[0x06], oid), encode_ber(&[0x30], &fields)].concat(),
            );
            let tlv = ber::Tlv::parse(&algorithm_identifier).0.unwrap();
            let DomainParameters::ExplicitDh(parameters) = parse_domain_parameters(&tlv) else {
                panic!("not read as DH parameters");
            };
            assert_eq!(parameters.modulus_bits(), 2048);
            assert_eq!(parameters.prime, prime[1..]);
            assert_eq!(parameters.generator, [0x02]);
            assert_eq!(parameters.order, expected_order);
        }
    }

    #[test]
    fn reads_chip_authentication_info() {
        // id-CA-ECDH-AES-CBC-CMAC-128, version 1, keyId 13.
        let info = parse_one(&hex("3012 060A 04007F00070202030202 020101 02010D"));
        match info.content {
            SecurityInfoContent::ChipAuthentication(info) => {
                assert_eq!(info.version, 1);
                assert_eq!(info.key_id, Some(13));
            }
            other => panic!("Expected ChipAuthenticationInfo, got {:?}", other),
        }
    }

    #[test]
    fn reads_chip_authentication_domain_parameter_info() {
        // id-CA-ECDH, standardized parameter 13, keyId 2.
        let info = parse_one(&hex(
            "301C 0609 04007F000702020302 300C 0607 04007F00070102 02010D 020102",
        ));
        match info.content {
            SecurityInfoContent::ChipAuthenticationDomainParameters(info) => {
                assert_eq!(info.domain_parameters, DomainParameters::Standardized(13));
                assert_eq!(info.id, Some(2));
            }
            other => panic!(
                "Expected ChipAuthenticationDomainParameterInfo, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn reads_pace_domain_parameter_info() {
        // id-PACE-ECDH-GM, explicit BrainpoolP256r1, parameter ID 32.
        let entry = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x06], &hex("04007F000702020402")),
                encode_ber(
                    &[0x30],
                    &vec![
                        encode_ber(&[0x06], &OID_EC_PUBLIC_KEY),
                        explicit_ec_parameters(EcCurve::BrainpoolP256r1),
                    ]
                    .concat(),
                ),
                encode_ber(&[0x02], &[0x20]),
            ]
            .concat(),
        );
        let info = parse_one(&entry);
        match info.content {
            SecurityInfoContent::PaceDomainParameters(info) => {
                assert_eq!(
                    info.domain_parameters,
                    DomainParameters::ExplicitEc {
                        curve: Some(EcCurve::BrainpoolP256r1),
                        field_bits: 256
                    }
                );
                assert_eq!(info.id, Some(32));
            }
            other => panic!("Expected PACEDomainParameterInfo, got {:?}", other),
        }
    }

    #[test]
    fn reads_active_authentication_info() {
        // aaProtocolObject, version 1, ecdsa-with-SHA256.
        let info = parse_one(&hex("3015 0606 678108010105 020101 0608 2A8648CE3D040302"));
        match &info.content {
            SecurityInfoContent::ActiveAuthentication(aa) => {
                assert_eq!(aa.version, 1);
                assert_eq!(
                    crate::dg_parsers::public_keys::describe_signature_algorithm(
                        &aa.signature_algorithm
                    ),
                    "ECDSA with SHA-256"
                );
            }
            other => panic!("Expected ActiveAuthenticationInfo, got {:?}", other),
        }
        assert_eq!(
            describe_security_info(&info),
            (
                "Active Authentication (id-icao-mrtd-security-aaProtocolObject)".to_string(),
                "ECDSA with SHA-256, version 1".to_string()
            )
        );
    }

    /// Both spellings of EF.CVCA's file ID: TR-03110's FileID SEQUENCE and the
    /// bare OCTET STRING older documents carry.
    #[test]
    fn reads_terminal_authentication_info() {
        let bare = parse_one(&hex("3011 0608 04007F0007020202 020101 0402 011C"));
        let wrapped = parse_one(&hex("3013 0608 04007F0007020202 020101 3004 0402 011C"));
        for info in [bare, wrapped] {
            assert_eq!(
                describe_security_info(&info).1,
                "version 1, EF.CVCA at 011C"
            );
        }
        let without = parse_one(&hex("300D 0608 04007F0007020202 020101"));
        assert_eq!(describe_security_info(&without).1, "version 1");
    }

    #[test]
    fn reads_ef_dir_info() {
        let info = parse_one(&hex("300E 0606 67810801010D 0404 61024F00"));
        assert!(
            matches!(info.content, SecurityInfoContent::EfDir(ref contents) if contents.len() == 4)
        );
    }

    /// A DH key is read and shown, even though PACE-CAM has no use for it.
    #[test]
    fn reads_a_dh_chip_authentication_public_key() {
        let entry = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x06], &hex("04007F000702020101")),
                encode_ber(
                    &[0x30],
                    &vec![
                        hex("300C 0607 04007F00070102 020102"),
                        encode_ber(&[0x03], &hex("00 0203 010001")),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        let info = parse_one(&entry);
        match &info.content {
            SecurityInfoContent::ChipAuthenticationPublicKey(key) => {
                assert_eq!(key.key_agreement, KeyAgreement::Dh);
                assert_eq!(key.parameter_id(), Some(2));
            }
            other => panic!("Expected a public key, got {:?}", other),
        }
        assert!(ecdh_keys(&[info]).is_empty());
    }

    fn ecdh_keys(infos: &[SecurityInfo]) -> Vec<ChipAuthenticationPublicKeyInfo> {
        return crate::types::ef_cardaccess::ecdh_chip_authentication_public_keys(infos);
    }

    /// Malformed entries must not take the read down. Every one of these has
    /// the right protocol and the wrong shape after it.
    #[test]
    fn survives_malformed_entries() {
        for der in [
            // ChipAuthenticationPublicKeyInfo whose SubjectPublicKeyInfo is primitive.
            "300D 0609 04007F000702020102 3000",
            // ... and one with a primitive where the AlgorithmIdentifier goes.
            "3013 0609 04007F000702020102 3006 0400 03020000",
            // ActiveAuthenticationInfo with no signature algorithm.
            "300B 0606 678108010105 020101",
            // TerminalAuthenticationInfo with no version.
            "300A 0608 04007F0007020202",
            // PACEDomainParameterInfo with an empty AlgorithmIdentifier.
            "300D 0609 04007F000702020402 3000",
        ] {
            let info = parse_one(&hex(der));
            let _ = describe_security_info(&info);
        }
        // Not a SecurityInfo at all.
        let tlv = ber::Tlv::parse(&hex("0400")).0.unwrap();
        assert!(parse_security_info(&tlv).is_none());
        let tlv = ber::Tlv::parse(&hex("3003 040100")).0.unwrap();
        assert!(parse_security_info(&tlv).is_none());
    }

    /// PrivilegedTerminalInfo wraps SecurityInfos of its own, which are read
    /// and shown like any others.
    /// An INTEGER that will not read must not let the next one take its place: a
    /// version of 0x80 (negative, as DER has it) beside parameter ID 13 is not
    /// version 13, and a key ID after a bad version is not the version either.
    #[test]
    fn an_unreadable_integer_does_not_shift_the_next_one() {
        let pace = parse_one(&hex("3012 060A 04007F00070202040202 020180 02010D"));
        assert!(matches!(pace.content, SecurityInfoContent::Unknown));

        let chip_authentication = parse_one(&hex("3012 060A 04007F00070202030202 0201FF 020102"));
        assert!(matches!(
            chip_authentication.content,
            SecurityInfoContent::Unknown
        ));
    }

    #[test]
    fn reads_privileged_terminal_info() {
        // id-PT around a ChipAuthenticationInfo (id-CA-ECDH-AES-CBC-CMAC-128,
        // version 2, keyId 2).
        let info = parse_one(&hex(
            "3020 0608 04007F0007020208 3114 3012 060A 04007F00070202030202 020102 020102",
        ));
        match &info.content {
            SecurityInfoContent::PrivilegedTerminal(inner) => {
                assert_eq!(inner.len(), 1);
                assert!(matches!(
                    inner[0].content,
                    SecurityInfoContent::ChipAuthentication(_)
                ));
            }
            other => panic!("Expected PrivilegedTerminalInfo, got {:?}", other),
        }
        assert_eq!(
            describe_security_info(&info),
            (
                "Privileged terminal (id-PT)".to_string(),
                "Chip Authentication (id-CA-ECDH-AES-CBC-CMAC-128): version 2, key 2".to_string()
            )
        );
    }

    /// An entry keeps its exact encoding, which is what files are compared by.
    #[test]
    fn keeps_the_entry_encoding() {
        let der = hex("3012 060A 04007F00070202040202 020102 02010D");
        assert_eq!(parse_one(&der).der, der);
    }

    #[test]
    fn flags_deprecated_parameter_ids() {
        assert_eq!(
            describe_parameter_id(8),
            "NIST P-192 (domain parameter 8, deprecated)"
        );
        assert_eq!(
            describe_parameter_id(13),
            "BrainpoolP256r1 (domain parameter 13)"
        );
    }
}
