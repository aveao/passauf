//! SecurityInfos (ICAO 9303 p11 section 9.2)
//!
//! EF.CardAccess, EF.CardSecurity and DG14 all carry a
//! `SecurityInfos ::= SET OF SecurityInfo`, where each entry is a SEQUENCE
//! opening with an object identifier that decides how the rest of the entry is
//! read:
//!
//! ```text
//! SecurityInfo ::= SEQUENCE {
//!     protocol     OBJECT IDENTIFIER,
//!     requiredData ANY DEFINED BY protocol,
//!     optionalData ANY DEFINED BY protocol OPTIONAL
//! }
//! ```
//!
//! Every entry ICAO 9303 p11 and TR-03110 define for these files is modelled,
//! though passauf only acts on PACEInfo and the Chip Authentication public keys.
//! The rest are read so they can be shown: which algorithms and key sizes a
//! document relies on is worth knowing even where passauf does not run the
//! protocol. Anything else is kept as an unrecognized entry rather than being
//! dropped, so a file can still be displayed in full.

use std::fmt;

use crate::pace::domain::{EcCurve, ModpGroup};
use crate::pace::oids::{KeyAgreement, PaceAlgorithm};

/// One SecurityInfo, with what it was and what was made of it.
#[derive(Debug, Clone)]
pub struct SecurityInfo {
    /// The DER value bytes of the entry's object identifier.
    pub protocol: Vec<u8>,
    /// The whole entry as the document encoded it.
    ///
    /// Kept so entries can be compared between files exactly. ICAO 9303 p11
    /// section 9.2.11 has DG14 and EF.CardSecurity repeat EF.CardAccess's
    /// entries, and DER leaves only one way to encode each.
    pub der: Vec<u8>,
    pub content: SecurityInfoContent,
}

#[derive(Debug, Clone)]
pub enum SecurityInfoContent {
    /// PACEInfo (ICAO 9303 p11 section 9.2.1).
    Pace(PaceInfo),
    /// PACEDomainParameterInfo (section 9.2.2): explicit domain parameters for
    /// PACE, which a terminal must not use unless it knows them to be secure.
    PaceDomainParameters(DomainParameterInfo),
    /// ActiveAuthenticationInfo (section 9.2.4).
    ActiveAuthentication(ActiveAuthenticationInfo),
    /// ChipAuthenticationInfo (section 9.2.5).
    ChipAuthentication(ChipAuthenticationInfo),
    /// ChipAuthenticationPublicKeyInfo (section 9.2.6).
    ChipAuthenticationPublicKey(ChipAuthenticationPublicKeyInfo),
    /// ChipAuthenticationDomainParameterInfo (TR-03110 Part 3 A.1.1.2).
    ChipAuthenticationDomainParameters(DomainParameterInfo),
    /// TerminalAuthenticationInfo (section 9.2.8).
    TerminalAuthentication(TerminalAuthenticationInfo),
    /// EFDIRInfo (section 9.2.10): a signed copy of EF.DIR, which is unsigned
    /// itself and could otherwise hide an application from a reader.
    EfDir(Vec<u8>),
    /// PrivilegedTerminalInfo (TR-03110 Part 3 A.1.1.9): the SecurityInfos for
    /// Chip Authentication keys only privileged terminals may use. The only
    /// signed copy is in EF.ChipSecurity, which only those terminals can read.
    PrivilegedTerminal(Vec<SecurityInfo>),
    /// Something we have no model for, or a known kind that did not parse.
    Unknown,
}

/// A PACEInfo entry (ICAO 9303 p11 section 9.2.1).
#[derive(Debug, Clone)]
pub struct PaceInfo {
    pub algorithm: PaceAlgorithm,
    /// BSI TR-03110-3 says this SHOULD be 2.
    pub version: u64,
    /// The standardized domain parameter ID. Required when the document offers
    /// more than one set of domain parameters, which is why it is optional here.
    pub parameter_id: Option<u64>,
}

/// The domain parameters an AlgorithmIdentifier names.
///
/// TR-03110 Part 3 A.2.1 allows two forms: a standardized parameter ID, or the
/// parameters spelled out in full. RFC 5480's named curves are not allowed there,
/// but are understood anyway, since a chip that uses them is still saying
/// something about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainParameters {
    /// An ID from TR-03110 Part 3 Table 4.
    Standardized(u64),
    /// A curve named by its RFC 5480 object identifier.
    NamedCurve(EcCurve),
    /// ECParameters spelled out. The curve is named when its prime and
    /// coefficients are those of one we know.
    ExplicitEc {
        curve: Option<EcCurve>,
        field_bits: usize,
    },
    /// DH domain parameters spelled out.
    ExplicitDh(DhParameters),
    /// An AlgorithmIdentifier we could not make sense of, or none at all.
    Unrecognized,
}

/// A DH group, as big-endian integers without leading zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhParameters {
    /// Prime p.
    pub prime: Vec<u8>,
    /// Generator g.
    pub generator: Vec<u8>,
    /// Prime order q of g, which PKCS #3 has no field for.
    pub order: Option<Vec<u8>>,
}

impl DhParameters {
    /// The size of the prime, which is what a group is quoted by.
    pub fn modulus_bits(&self) -> usize {
        return match self.prime.first() {
            Some(first) => self.prime.len() * 8 - first.leading_zeros() as usize,
            None => 0,
        };
    }
}

impl From<&ModpGroup> for DhParameters {
    fn from(group: &ModpGroup) -> DhParameters {
        return DhParameters {
            prime: group.p.to_vec(),
            generator: group.g.to_vec(),
            order: Some(group.q.to_vec()),
        };
    }
}

impl DomainParameters {
    /// The standardized ID, if that is how the parameters were given.
    pub fn parameter_id(&self) -> Option<u64> {
        return match self {
            DomainParameters::Standardized(parameter_id) => Some(*parameter_id),
            _ => None,
        };
    }

    /// The curve these name, in whichever form, if it is one we know.
    pub fn curve(&self) -> Option<EcCurve> {
        return match self {
            DomainParameters::Standardized(parameter_id) => {
                match crate::pace::domain::from_parameter_id(*parameter_id) {
                    Some(crate::pace::domain::DomainParameter::Ec(curve)) => Some(curve),
                    _ => None,
                }
            }
            DomainParameters::NamedCurve(curve) => Some(*curve),
            DomainParameters::ExplicitEc { curve, .. } => *curve,
            _ => None,
        };
    }

    /// The DH group these give, in whichever form.
    pub fn dh_group(&self) -> Option<DhParameters> {
        return match self {
            DomainParameters::Standardized(parameter_id) => {
                match crate::pace::domain::from_parameter_id(*parameter_id) {
                    Some(crate::pace::domain::DomainParameter::Modp(group)) => Some(group.into()),
                    _ => None,
                }
            }
            DomainParameters::ExplicitDh(parameters) => Some(parameters.clone()),
            _ => None,
        };
    }
}

/// PACEDomainParameterInfo and ChipAuthenticationDomainParameterInfo, which
/// differ only in what their protocol names and what their identifier is for.
#[derive(Debug, Clone)]
pub struct DomainParameterInfo {
    pub domain_parameters: DomainParameters,
    /// A local parameter ID for PACE, a key ID for Chip Authentication.
    pub id: Option<u64>,
}

/// An ActiveAuthenticationInfo entry (ICAO 9303 p11 section 9.2.4).
///
/// Only present when Active Authentication uses ECDSA. The key itself is in DG15.
#[derive(Debug, Clone)]
pub struct ActiveAuthenticationInfo {
    pub version: u64,
    /// The DER value bytes of a TR-03111 signature algorithm identifier.
    pub signature_algorithm: Vec<u8>,
}

/// A ChipAuthenticationInfo entry (ICAO 9303 p11 section 9.2.5).
#[derive(Debug, Clone)]
pub struct ChipAuthenticationInfo {
    pub version: u64,
    /// Which ChipAuthenticationPublicKeyInfo this goes with, when there are several.
    pub key_id: Option<u64>,
}

/// A ChipAuthenticationPublicKeyInfo entry (ICAO 9303 p11 section 9.2.6).
///
/// This carries the chip's *static* Chip Authentication public key, which
/// PACE-CAM checks its mapping key against.
#[derive(Debug, Clone)]
pub struct ChipAuthenticationPublicKeyInfo {
    /// id-PK-DH or id-PK-ECDH. Only ECDH keys can be checked by PACE-CAM.
    pub key_agreement: KeyAgreement,
    pub domain_parameters: DomainParameters,
    /// The public key, SEC1 encoded for ECDH. For DH it is the DER INTEGER
    /// holding the public value.
    pub public_key: Vec<u8>,
    /// Distinguishes keys when the chip holds more than one.
    pub key_id: Option<u64>,
}

impl ChipAuthenticationPublicKeyInfo {
    /// The standardized domain parameter ID the key belongs to, if it names one.
    pub fn parameter_id(&self) -> Option<u64> {
        return self.domain_parameters.parameter_id();
    }
}

/// A TerminalAuthenticationInfo entry (ICAO 9303 p11 section 9.2.8).
///
/// Its presence says that the document only gives some of its files, such as DG3 and DG4,
/// to readers that pass Terminal Authentication.
#[derive(Debug, Clone)]
pub struct TerminalAuthenticationInfo {
    pub version: u64,
    /// The file ID of EF.CVCA, which names the CVCA keys the chip trusts. Only
    /// TR-03110's version 1 carries it, and only when it is not the default.
    pub ef_cvca: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct EFCardAccess {
    pub security_infos: Vec<SecurityInfo>,
}

/// Every PACEInfo among some SecurityInfos.
pub fn pace_infos(security_infos: &[SecurityInfo]) -> Vec<&PaceInfo> {
    return security_infos
        .iter()
        .filter_map(|security_info| match &security_info.content {
            SecurityInfoContent::Pace(pace_info) => Some(pace_info),
            _ => None,
        })
        .collect();
}

/// Every ECDH Chip Authentication public key among some SecurityInfos.
///
/// DH keys are left out: they share the structure, but PACE-CAM is ECDH-only,
/// so there is nothing to check one against.
pub fn ecdh_chip_authentication_public_keys(
    security_infos: &[SecurityInfo],
) -> Vec<ChipAuthenticationPublicKeyInfo> {
    return security_infos
        .iter()
        .filter_map(|security_info| match &security_info.content {
            SecurityInfoContent::ChipAuthenticationPublicKey(key)
                if key.key_agreement == KeyAgreement::Ecdh =>
            {
                Some(key.clone())
            }
            _ => None,
        })
        .collect();
}

impl EFCardAccess {
    /// Every PACEInfo entry the document offers.
    pub fn pace_infos(&self) -> Vec<&PaceInfo> {
        return pace_infos(&self.security_infos);
    }

    /// Whether the document offers PACE at all, regardless of whether we can
    /// actually run any of the variants it lists.
    pub fn supports_pace(&self) -> bool {
        return !self.pace_infos().is_empty();
    }
}

/// The object identifiers a document can name, with the names the standards give them.
///
/// EF.CardAccess is a set of SecurityInfos, and each one opens with one of these. Only
/// PACE is modelled in detail, because only PACE is something passauf can carry out —
/// but a document listing Chip Authentication or Restricted Identification is saying
/// something about itself, and printing a bare `0.4.0.127.0.7.2.2.2` at someone amounts
/// to withholding it.
///
/// Taken from the ASN.1 in the standards rather than typed out: TR-03110 Parts 2 and 3
/// for `bsi-de`, ICAO 9303 Part 11 for the PACE-CAM branch it adds to that tree, and
/// Doc 9303-10 for ICAO's own arc.
///
/// The standards do not write these consistently, which is worth knowing before trusting
/// any sweep of them. The Pseudonymous Signature hash variants name their parent without
/// its `id-` prefix — `{ PSA-ECDH-ECSchnorr 3 }` — and `id-PS-PK` reaches its arc by
/// spelling it out, `{ bsi-de protocols(2) smartcards(2) PK(1) 3 }`. Both forms slip
/// past a reader expecting the usual one.
///
/// Kept to what a document can name. TR-03110's auxiliary data identifiers under
/// `applications(3)` are left out, being what a terminal sends rather than what a chip
/// advertises.
const BSI_PROTOCOL_OIDS: &[(&str, &str)] = &[
    ("0.4.0.127.0.7.2.2.1", "id-PK"),
    ("0.4.0.127.0.7.2.2.1.1", "id-PK-DH"),
    ("0.4.0.127.0.7.2.2.1.2", "id-PK-ECDH"),
    // Written { bsi-de protocols(2) smartcards(2) PK(1) 3 } in Part 3, which names the
    // arc it passes through rather than reaching id-PK by name.
    ("0.4.0.127.0.7.2.2.1.3", "id-PS-PK"),
    ("0.4.0.127.0.7.2.2.1.3.2", "id-PS-PK-ECDH-ECSchnorr"),
    ("0.4.0.127.0.7.2.2.2", "id-TA"),
    ("0.4.0.127.0.7.2.2.2.1", "id-TA-RSA"),
    ("0.4.0.127.0.7.2.2.2.1.1", "id-TA-RSA-v1-5-SHA-1"),
    ("0.4.0.127.0.7.2.2.2.1.2", "id-TA-RSA-v1-5-SHA-256"),
    ("0.4.0.127.0.7.2.2.2.1.3", "id-TA-RSA-PSS-SHA-1"),
    ("0.4.0.127.0.7.2.2.2.1.4", "id-TA-RSA-PSS-SHA-256"),
    ("0.4.0.127.0.7.2.2.2.1.5", "id-TA-RSA-v1-5-SHA-512"),
    ("0.4.0.127.0.7.2.2.2.1.6", "id-TA-RSA-PSS-SHA-512"),
    ("0.4.0.127.0.7.2.2.2.2", "id-TA-ECDSA"),
    ("0.4.0.127.0.7.2.2.2.2.1", "id-TA-ECDSA-SHA-1"),
    ("0.4.0.127.0.7.2.2.2.2.2", "id-TA-ECDSA-SHA-224"),
    ("0.4.0.127.0.7.2.2.2.2.3", "id-TA-ECDSA-SHA-256"),
    ("0.4.0.127.0.7.2.2.2.2.4", "id-TA-ECDSA-SHA-384"),
    ("0.4.0.127.0.7.2.2.2.2.5", "id-TA-ECDSA-SHA-512"),
    ("0.4.0.127.0.7.2.2.3", "id-CA"),
    ("0.4.0.127.0.7.2.2.3.1", "id-CA-DH"),
    ("0.4.0.127.0.7.2.2.3.1.1", "id-CA-DH-3DES-CBC-CBC"),
    ("0.4.0.127.0.7.2.2.3.1.2", "id-CA-DH-AES-CBC-CMAC-128"),
    ("0.4.0.127.0.7.2.2.3.1.3", "id-CA-DH-AES-CBC-CMAC-192"),
    ("0.4.0.127.0.7.2.2.3.1.4", "id-CA-DH-AES-CBC-CMAC-256"),
    ("0.4.0.127.0.7.2.2.3.2", "id-CA-ECDH"),
    ("0.4.0.127.0.7.2.2.3.2.1", "id-CA-ECDH-3DES-CBC-CBC"),
    ("0.4.0.127.0.7.2.2.3.2.2", "id-CA-ECDH-AES-CBC-CMAC-128"),
    ("0.4.0.127.0.7.2.2.3.2.3", "id-CA-ECDH-AES-CBC-CMAC-192"),
    ("0.4.0.127.0.7.2.2.3.2.4", "id-CA-ECDH-AES-CBC-CMAC-256"),
    ("0.4.0.127.0.7.2.2.4", "id-PACE"),
    ("0.4.0.127.0.7.2.2.4.1", "id-PACE-DH-GM"),
    ("0.4.0.127.0.7.2.2.4.1.1", "id-PACE-DH-GM-3DES-CBC-CBC"),
    ("0.4.0.127.0.7.2.2.4.1.2", "id-PACE-DH-GM-AES-CBC-CMAC-128"),
    ("0.4.0.127.0.7.2.2.4.1.3", "id-PACE-DH-GM-AES-CBC-CMAC-192"),
    ("0.4.0.127.0.7.2.2.4.1.4", "id-PACE-DH-GM-AES-CBC-CMAC-256"),
    ("0.4.0.127.0.7.2.2.4.2", "id-PACE-ECDH-GM"),
    ("0.4.0.127.0.7.2.2.4.2.1", "id-PACE-ECDH-GM-3DES-CBC-CBC"),
    (
        "0.4.0.127.0.7.2.2.4.2.2",
        "id-PACE-ECDH-GM-AES-CBC-CMAC-128",
    ),
    (
        "0.4.0.127.0.7.2.2.4.2.3",
        "id-PACE-ECDH-GM-AES-CBC-CMAC-192",
    ),
    (
        "0.4.0.127.0.7.2.2.4.2.4",
        "id-PACE-ECDH-GM-AES-CBC-CMAC-256",
    ),
    ("0.4.0.127.0.7.2.2.4.3", "id-PACE-DH-IM"),
    ("0.4.0.127.0.7.2.2.4.3.1", "id-PACE-DH-IM-3DES-CBC-CBC"),
    ("0.4.0.127.0.7.2.2.4.3.2", "id-PACE-DH-IM-AES-CBC-CMAC-128"),
    ("0.4.0.127.0.7.2.2.4.3.3", "id-PACE-DH-IM-AES-CBC-CMAC-192"),
    ("0.4.0.127.0.7.2.2.4.3.4", "id-PACE-DH-IM-AES-CBC-CMAC-256"),
    ("0.4.0.127.0.7.2.2.4.4", "id-PACE-ECDH-IM"),
    ("0.4.0.127.0.7.2.2.4.4.1", "id-PACE-ECDH-IM-3DES-CBC-CBC"),
    (
        "0.4.0.127.0.7.2.2.4.4.2",
        "id-PACE-ECDH-IM-AES-CBC-CMAC-128",
    ),
    (
        "0.4.0.127.0.7.2.2.4.4.3",
        "id-PACE-ECDH-IM-AES-CBC-CMAC-192",
    ),
    (
        "0.4.0.127.0.7.2.2.4.4.4",
        "id-PACE-ECDH-IM-AES-CBC-CMAC-256",
    ),
    // ICAO 9303 p11 9.2.1 adds this branch to BSI's tree. It is absent from TR-03110
    // Part 3, which is why extracting that alone missed it — and it is the one variant
    // passauf actually carries out.
    ("0.4.0.127.0.7.2.2.4.6", "id-PACE-ECDH-CAM"),
    (
        "0.4.0.127.0.7.2.2.4.6.2",
        "id-PACE-ECDH-CAM-AES-CBC-CMAC-128",
    ),
    (
        "0.4.0.127.0.7.2.2.4.6.3",
        "id-PACE-ECDH-CAM-AES-CBC-CMAC-192",
    ),
    (
        "0.4.0.127.0.7.2.2.4.6.4",
        "id-PACE-ECDH-CAM-AES-CBC-CMAC-256",
    ),
    ("0.4.0.127.0.7.2.2.5", "id-RI"),
    ("0.4.0.127.0.7.2.2.5.1", "id-RI-DH"),
    ("0.4.0.127.0.7.2.2.5.1.1", "id-RI-DH-SHA-1"),
    ("0.4.0.127.0.7.2.2.5.1.2", "id-RI-DH-SHA-224"),
    ("0.4.0.127.0.7.2.2.5.1.3", "id-RI-DH-SHA-256"),
    ("0.4.0.127.0.7.2.2.5.1.4", "id-RI-DH-SHA-384"),
    ("0.4.0.127.0.7.2.2.5.1.5", "id-RI-DH-SHA-512"),
    ("0.4.0.127.0.7.2.2.5.2", "id-RI-ECDH"),
    ("0.4.0.127.0.7.2.2.5.2.1", "id-RI-ECDH-SHA-1"),
    ("0.4.0.127.0.7.2.2.5.2.2", "id-RI-ECDH-SHA-224"),
    ("0.4.0.127.0.7.2.2.5.2.3", "id-RI-ECDH-SHA-256"),
    ("0.4.0.127.0.7.2.2.5.2.4", "id-RI-ECDH-SHA-384"),
    ("0.4.0.127.0.7.2.2.5.2.5", "id-RI-ECDH-SHA-512"),
    ("0.4.0.127.0.7.2.2.6", "id-CI"),
    ("0.4.0.127.0.7.2.2.7", "id-eIDSecurity"),
    ("0.4.0.127.0.7.2.2.8", "id-PT"),
    ("0.4.0.127.0.7.2.2.11", "id-PS"),
    ("0.4.0.127.0.7.2.2.11.1", "id-PSA"),
    ("0.4.0.127.0.7.2.2.11.1.2", "id-PSA-ECDH-ECSchnorr"),
    (
        "0.4.0.127.0.7.2.2.11.1.2.3",
        "id-PSA-ECDH-ECSchnorr-SHA-256",
    ),
    (
        "0.4.0.127.0.7.2.2.11.1.2.4",
        "id-PSA-ECDH-ECSchnorr-SHA-384",
    ),
    (
        "0.4.0.127.0.7.2.2.11.1.2.5",
        "id-PSA-ECDH-ECSchnorr-SHA-512",
    ),
    ("0.4.0.127.0.7.2.2.11.2", "id-PSM"),
    ("0.4.0.127.0.7.2.2.11.2.2", "id-PSM-ECDH-ECSchnorr"),
    (
        "0.4.0.127.0.7.2.2.11.2.2.3",
        "id-PSM-ECDH-ECSchnorr-SHA-256",
    ),
    (
        "0.4.0.127.0.7.2.2.11.2.2.4",
        "id-PSM-ECDH-ECSchnorr-SHA-384",
    ),
    (
        "0.4.0.127.0.7.2.2.11.2.2.5",
        "id-PSM-ECDH-ECSchnorr-SHA-512",
    ),
    ("0.4.0.127.0.7.2.2.11.3", "id-PSC"),
    ("0.4.0.127.0.7.2.2.11.3.2", "id-PSC-ECDH-ECSchnorr"),
    (
        "0.4.0.127.0.7.2.2.11.3.2.3",
        "id-PSC-ECDH-ECSchnorr-SHA-256",
    ),
    (
        "0.4.0.127.0.7.2.2.11.3.2.4",
        "id-PSC-ECDH-ECSchnorr-SHA-384",
    ),
    (
        "0.4.0.127.0.7.2.2.11.3.2.5",
        "id-PSC-ECDH-ECSchnorr-SHA-512",
    ),
    ("0.4.0.127.0.7.2.2.12", "id-PasswordType"),
    ("0.4.0.127.0.7.2.2.12.1", "id-MRZ"),
    ("0.4.0.127.0.7.2.2.12.2", "id-CAN"),
    ("0.4.0.127.0.7.2.2.12.3", "id-PIN"),
    ("0.4.0.127.0.7.2.2.12.4", "id-PUK"),
    // ICAO's own arc (Doc 9303-10). Only aaProtocolObject is a SecurityInfo protocol —
    // it is what DG14 carries to say Active Authentication uses ECDSA — but the rest
    // name the signed objects around a document, and meeting one of those as bare
    // digits is no more useful than meeting a protocol that way.
    ("2.23.136", "id-icao"),
    ("2.23.136.1", "id-icao-mrtd"),
    ("2.23.136.1.1", "id-icao-mrtd-security"),
    ("2.23.136.1.1.1", "id-icao-mrtd-security-ldsSecurityObject"),
    ("2.23.136.1.1.2", "id-icao-mrtd-security-cscaMasterList"),
    (
        "2.23.136.1.1.3",
        "id-icao-mrtd-security-cscaMasterListSigningKey",
    ),
    ("2.23.136.1.1.4", "id-icao-mrtd-security-documentTypeList"),
    ("2.23.136.1.1.5", "id-icao-mrtd-security-aaProtocolObject"),
    ("2.23.136.1.1.6", "id-icao-mrtd-security-extensions"),
    (
        "2.23.136.1.1.6.1",
        "id-icao-mrtd-security-extensions-nameChange",
    ),
    (
        "2.23.136.1.1.6.2",
        "id-icao-mrtd-security-extensions-documentTypeList",
    ),
    ("2.23.136.1.1.7", "id-icao-mrtd-security-DeviationList"),
    (
        "2.23.136.1.1.8",
        "id-icao-mrtd-security-DeviationListSigningKey",
    ),
    ("2.23.136.1.1.9", "id-icao-lds2"),
    ("2.23.136.1.1.9.1", "id-icao-lds2-travelRecords"),
    (
        "2.23.136.1.1.9.1.1",
        "id-icao-lds2-travelRecords-application",
    ),
    ("2.23.136.1.1.9.1.3", "id-icao-lds2-travelRecords-access"),
    ("2.23.136.1.1.9.2", "id-icao-lds2-visaRecords"),
    ("2.23.136.1.1.9.2.1", "id-icao-lds2-visaRecords-application"),
    ("2.23.136.1.1.9.2.3", "id-icao-lds2-visaRecords-access"),
    ("2.23.136.1.1.9.3", "id-icao-lds2-additionalBiometrics"),
    (
        "2.23.136.1.1.9.3.1",
        "id-icao-lds2-additionalBiometrics-application",
    ),
    (
        "2.23.136.1.1.9.3.3",
        "id-icao-lds2-additionalBiometrics-access",
    ),
    ("2.23.136.1.1.9.8", "id-icao-lds2Signer"),
    ("2.23.136.1.1.9.8.1", "id-icao-tsSigner"),
    ("2.23.136.1.1.9.8.2", "id-icao-vSigner"),
    ("2.23.136.1.1.9.8.3", "id-icao-bSigner"),
    ("2.23.136.1.1.10", "id-icao-spoc"),
    ("2.23.136.1.1.10.1", "id-icao-spocClient"),
    ("2.23.136.1.1.10.2", "id-icao-spocServer"),
    ("2.23.136.1.1.13", "id-EFDIR"),
];

/// What each family of those identifiers is for, by prefix.
///
/// Longest prefix wins, so `id-PACE-ECDH-CAM` is Chip Authentication Mapping rather than
/// falling back to plain PACE.
const BSI_PROTOCOL_FAMILIES: &[(&str, &str)] = &[
    ("0.4.0.127.0.7.2.2.1", "Chip Authentication public key"),
    ("0.4.0.127.0.7.2.2.2", "Terminal Authentication"),
    ("0.4.0.127.0.7.2.2.3", "Chip Authentication"),
    ("0.4.0.127.0.7.2.2.4", "PACE"),
    ("0.4.0.127.0.7.2.2.5", "Restricted Identification"),
    ("0.4.0.127.0.7.2.2.6", "Card info locator"),
    ("0.4.0.127.0.7.2.2.7", "eID security"),
    ("0.4.0.127.0.7.2.2.8", "Privileged terminal"),
    ("0.4.0.127.0.7.2.2.11", "Pseudonymous signature"),
    ("0.4.0.127.0.7.2.2.12", "Password type"),
    (
        "0.4.0.127.0.7.2.2.4.6",
        "PACE with Chip Authentication Mapping",
    ),
    ("2.23.136.1.1.5", "Active Authentication"),
    ("2.23.136.1.1.9", "LDS2"),
    ("2.23.136", "ICAO"),
];

/// Name a SecurityInfo's protocol, given its object identifier in dotted form.
///
/// Returns the family it belongs to and the standard's own identifier, so it reads as
/// something and can still be looked up in TR-03110 exactly as written. None for
/// anything outside the tree, which is left to speak for itself as digits.
pub fn describe_protocol_oid(oid: &str) -> Option<String> {
    let name = BSI_PROTOCOL_OIDS
        .iter()
        .find(|(candidate, _)| *candidate == oid)
        .map(|(_, name)| *name)?;

    let family = BSI_PROTOCOL_FAMILIES
        .iter()
        .filter(|(prefix, _)| oid == *prefix || oid.starts_with(&format!("{}.", prefix)))
        .max_by_key(|(prefix, _)| prefix.len())
        .map(|(_, family)| *family);

    // "PACE (id-PACE)" says the same thing twice. Compared without the id- prefix,
    // which is the only difference in the cases where that happens.
    let repeats = family.is_some_and(|family| {
        family.eq_ignore_ascii_case(name.strip_prefix("id-").unwrap_or(name))
    });

    return Some(match family {
        // The readable one of the two, rather than the spelling with the prefix.
        Some(family) if repeats => family.to_string(),
        Some(family) => format!("{} ({})", family, name),
        None => name.to_string(),
    });
}

/// Render an object identifier's DER value bytes in dotted notation.
///
/// Every sub-identifier is base-128 with the high bit marking continuation. The
/// first one packs the first two arcs as `40 * first + second`, where the first
/// arc is 0, 1 or 2, so anything from 80 up belongs to arc 2 and can run past one
/// byte (X.690, 8.19).
///
/// Callers compare what this returns with dotted strings to recognise algorithms,
/// so two encodings must never come out as one name. DER has exactly one encoding
/// per identifier: a sub-identifier may not open with a padding byte of 0x80, and
/// the last one has to end. Bytes that break that are not an identifier and are
/// rendered as such, in hex, which matches nothing.
pub fn format_oid(oid_bytes: &[u8]) -> String {
    if oid_bytes.is_empty() {
        return String::new();
    }
    let malformed = || {
        let hex: String = oid_bytes
            .iter()
            .map(|byte| format!("{:02X}", byte))
            .collect();
        return format!("malformed OID {}", hex);
    };

    let mut sub_identifiers: Vec<u64> = vec![];
    let mut current: u64 = 0;
    let mut in_progress = false;
    for byte in oid_bytes {
        // A leading 0x80 adds nothing but a second spelling of the same number.
        if !in_progress && *byte == 0x80 {
            return malformed();
        }
        // Seven more bits would not fit.
        if current > (u64::MAX >> 7) {
            return malformed();
        }
        current = (current << 7) | u64::from(byte & 0x7F);
        in_progress = byte & 0x80 != 0;
        if !in_progress {
            sub_identifiers.push(current);
            current = 0;
        }
    }
    if in_progress {
        return malformed();
    }

    let first = sub_identifiers[0];
    let mut arcs = match first {
        0..=39 => vec![0, first],
        40..=79 => vec![1, first - 40],
        _ => vec![2, first - 80],
    };
    arcs.extend_from_slice(&sub_identifiers[1..]);
    return arcs
        .iter()
        .map(|arc| arc.to_string())
        .collect::<Vec<_>>()
        .join(".");
}

impl fmt::Display for PaceInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} (version {})", self.algorithm, self.version)?;
        return match self.parameter_id {
            Some(parameter_id) => write!(f, ", domain parameter {}", parameter_id),
            None => Ok(()),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one the app was showing as bare digits.
    #[test]
    fn names_the_protocols_a_document_advertises() {
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.2"),
            Some("Terminal Authentication (id-TA)".to_string())
        );
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.3.2.4"),
            Some("Chip Authentication (id-CA-ECDH-AES-CBC-CMAC-256)".to_string())
        );
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.1.2"),
            Some("Chip Authentication public key (id-PK-ECDH)".to_string())
        );
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.12.2"),
            Some("Password type (id-CAN)".to_string())
        );
    }

    /// PACE-CAM lives in BSI's tree but is ICAO's addition to it, so it is absent from
    /// TR-03110 and was missed by reading that alone. It is also the variant passauf
    /// actually performs, which made it the worst one to have missing.
    #[test]
    fn names_the_branch_icao_adds_to_bsis_tree() {
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.4.6.4"),
            Some(
                "PACE with Chip Authentication Mapping (id-PACE-ECDH-CAM-AES-CBC-CMAC-256)"
                    .to_string()
            )
        );
    }

    /// DG14 says Active Authentication uses ECDSA by carrying this, and it is the one
    /// SecurityInfo protocol that lives in ICAO's own arc rather than BSI's.
    #[test]
    fn names_icaos_own_arc() {
        assert_eq!(
            describe_protocol_oid("2.23.136.1.1.5"),
            Some("Active Authentication (id-icao-mrtd-security-aaProtocolObject)".to_string())
        );
        assert_eq!(
            describe_protocol_oid("2.23.136.1.1.1"),
            Some("ICAO (id-icao-mrtd-security-ldsSecurityObject)".to_string())
        );
    }

    /// Off a real document, and missed on the first sweep because Part 3 writes the
    /// parent of these without its id- prefix.
    #[test]
    fn names_the_pseudonymous_signature_variants() {
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.11.1.2.3"),
            Some("Pseudonymous signature (id-PSA-ECDH-ECSchnorr-SHA-256)".to_string())
        );
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.11.3.2.5"),
            Some("Pseudonymous signature (id-PSC-ECDH-ECSchnorr-SHA-512)".to_string())
        );
        // Reached by spelling its arc out rather than by naming id-PK.
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.1.3.2"),
            Some("Chip Authentication public key (id-PS-PK-ECDH-ECSchnorr)".to_string())
        );
    }

    /// A family whose own name is the family reads once, not twice.
    #[test]
    fn does_not_repeat_itself() {
        assert_eq!(
            describe_protocol_oid("0.4.0.127.0.7.2.2.4"),
            Some("PACE".to_string())
        );
    }

    /// Anything outside the tree is left as digits rather than guessed at.
    #[test]
    fn says_nothing_about_identifiers_it_does_not_know() {
        assert_eq!(describe_protocol_oid("1.2.840.10045.2.1"), None);
        assert_eq!(describe_protocol_oid("0.4.0.127.0.7.2.2.99"), None);
        // A prefix of a known one is not a known one.
        assert_eq!(describe_protocol_oid("0.4.0.127.0.7.2.2"), None);
    }

    #[test]
    fn formats_object_identifiers() {
        // The PACE-ECDH-GM-AES-CBC-CMAC-128 OID from Appendix G.1.
        assert_eq!(
            format_oid(&[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02]),
            "0.4.0.127.0.7.2.2.4.2.2"
        );
        // id-ecPublicKey, which uses multi-byte arcs.
        assert_eq!(
            format_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            "1.2.840.10045.2.1"
        );
        assert_eq!(format_oid(&[]), "");
        // The first arc stops at 2, so 2.999.3 is 88 37 03 and not 3.16.55.3.
        assert_eq!(format_oid(&[0x88, 0x37, 0x03]), "2.999.3");
        assert_eq!(format_oid(&[0x55, 0x04, 0x03]), "2.5.4.3");
        assert_eq!(format_oid(&[0x27]), "0.39");
    }

    /// rsaEncryption with a padding byte in front of an arc is not rsaEncryption, and
    /// must not be given its name by whoever compares the dotted string.
    #[test]
    fn does_not_alias_a_malformed_oid_to_a_real_one() {
        let rsa_encryption = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
        assert_eq!(format_oid(&rsa_encryption), "1.2.840.113549.1.1.1");

        let padded = [0x2A, 0x80, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
        assert_eq!(format_oid(&padded), "malformed OID 2A80864886F70D010101");
        // Cut off in the middle of an arc.
        assert_eq!(format_oid(&[0x2A, 0x86]), "malformed OID 2A86");
        // An arc too large to hold.
        assert!(format_oid(&[
            0x2A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F
        ])
        .starts_with("malformed OID"));
    }
}
