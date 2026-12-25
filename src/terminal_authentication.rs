//! Terminal Authentication (ICAO 9303 p11 section 7.1)
//!
//! The reader proves to the chip that it may read what the issuer restricts: fingerprints,
//! irises and the LDS2 applications. It shows a chain of certificates that ends at a key
//! the chip already trusts, and signs a challenge with the key of the last one.
//!
//! passauf comes with no certificates and no keys. Issuers give them to border
//! authorities, and to testers for specimens.
//!
//! **A chip may change itself over this.** It takes the dates in valid certificates as a
//! sign of what day it is, and a link certificate as a new key to trust, and keeps both for
//! good (section 7.1.4.3). Certificates that are older may stop working on it.

use std::fmt;

use iso7816_tlv::ber;
use rand::Rng;
use simplelog::debug;

use crate::active_authentication::power;
use crate::dg_parsers::security_infos::parse_domain_parameters;
use crate::helpers::{self, encode_ber};
use crate::icao9303::DocumentHashAlgorithm;
use crate::iso7816::{self, ApduCommand, ExchangeError};
use crate::pace::domain::EcCurve;
use crate::pace::ecdh;
use crate::secure_messaging::SecureMessaging;
use crate::smartcard_abstractions::Smartcard;

/// id-TA, `0.4.0.127.0.7.2.2.2`, which the OID of a certificate's key starts with.
const OID_TERMINAL_AUTHENTICATION: [u8; 8] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02];
/// id-IS, `0.4.0.127.0.7.3.1.2.1`: the authorization is that of an inspection system.
const OID_INSPECTION_SYSTEM: [u8; 9] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x03, 0x01, 0x02, 0x01];
/// id-icao-lds2, `2.23.136.1.1.9`, which the OIDs of its access rights start with.
const OID_LDS2: [u8; 6] = [0x67, 0x81, 0x08, 0x01, 0x01, 0x09];
/// rsaEncryption and id-ecPublicKey.
const OID_RSA_ENCRYPTION: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

const TAG_CERTIFICATE: u32 = 0x7F21;
const TAG_CERTIFICATE_BODY: u32 = 0x7F4E;
const TAG_SIGNATURE: u32 = 0x5F37;

/// The authorization PACE is told of, so that the chip names the keys it trusts (section
/// 4.4.4.1). It asks for every access right there is.
pub fn inspection_system_authorization() -> Vec<u8> {
    let contents = [
        encode_ber(&[0x06], &OID_INSPECTION_SYSTEM),
        encode_ber(&[0x53], &[0x03]),
    ]
    .concat();
    return encode_ber(&[0x7F, 0x4C], &contents);
}

/// Whom a certificate was issued to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The Country Verifying CA, whose keys chips trust.
    CountryVerifier,
    DocumentVerifier,
    Terminal,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        return match self {
            Role::CountryVerifier => write!(f, "CVCA"),
            Role::DocumentVerifier => write!(f, "Document Verifier"),
            Role::Terminal => write!(f, "terminal"),
        };
    }
}

/// A card verifiable certificate (ICAO 9303 p12 section 7.2.2).
#[derive(Debug, Clone, PartialEq)]
pub struct Certificate {
    /// The certificate body, tag and all, which is what the signature is over.
    body: Vec<u8>,
    signature: Vec<u8>,
    /// Names the key that signed this one.
    authority: Vec<u8>,
    /// Names the key in here.
    holder: Vec<u8>,
    key_oid: Vec<u8>,
    /// The point, or for RSA the modulus.
    public_key: Vec<u8>,
    pub role: Role,
    /// YYYY-MM-DD.
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    /// What it gives access to, in words.
    pub grants: Vec<&'static str>,
}

/// A reference is ISO/IEC 8859-1, where every byte is the character with its number.
fn reference_text(reference: &[u8]) -> String {
    return reference.iter().map(|byte| char::from(*byte)).collect();
}

/// Six digits, YYMMDD, one to a byte.
fn date_text(date: &[u8]) -> Option<String> {
    let [y1, y2, m1, m2, d1, d2] = date else {
        return None;
    };
    if date.iter().any(|digit| *digit > 9) {
        return None;
    }
    return Some(format!("20{}{}-{}{}-{}{}", y1, y2, m1, m2, d1, d2));
}

impl Certificate {
    fn parse(certificate: &ber::Tlv) -> Option<Certificate> {
        let parts = helpers::get_tlv_constructed_value(certificate);
        let body = helpers::get_tlv_by_tag(&parts, TAG_CERTIFICATE_BODY)?;
        let signature = helpers::get_tlv_by_tag(&parts, TAG_SIGNATURE)?;
        let fields = helpers::get_tlv_constructed_value(body);
        let field = |tag| helpers::get_tlv_by_tag(&fields, tag);
        let value = |tag| field(tag).map(helpers::get_tlv_value_bytes);

        let key = helpers::get_tlv_constructed_value(field(0x7F49)?);
        let key_value = |tag| helpers::get_tlv_by_tag(&key, tag).map(helpers::get_tlv_value_bytes);
        let authorization = helpers::get_tlv_constructed_value(field(0x7F4C)?);
        let rights = helpers::get_tlv_by_tag(&authorization, 0x53)?;
        let rights = *helpers::get_tlv_value_bytes(rights).last()?;

        let mut grants = vec![];
        if rights & 0x01 != 0 {
            grants.push("fingerprints");
        }
        if rights & 0x02 != 0 {
            grants.push("irises");
        }
        // Rights to the LDS2 applications are extensions, one for each application.
        for extension in field(0x65)
            .map(helpers::get_tlv_constructed_value)
            .unwrap_or_default()
        {
            let extension = helpers::get_tlv_constructed_value(&extension);
            let get =
                |tag| helpers::get_tlv_by_tag(&extension, tag).map(helpers::get_tlv_value_bytes);
            let (Some(oid), Some(rights)) = (get(0x06), get(0x53)) else {
                continue;
            };
            // Tables 96 to 98: the lowest bit of the last byte is for reading, except that
            // the biometrics start with a byte for their certificates.
            match oid.strip_prefix(OID_LDS2.as_slice()) {
                Some([1, 3]) if rights.last().is_some_and(|byte| byte & 1 != 0) => {
                    grants.push("travel records")
                }
                Some([2, 3]) if rights.last().is_some_and(|byte| byte & 1 != 0) => {
                    grants.push("visa records")
                }
                Some([3, 3]) if rights.iter().skip(1).any(|byte| *byte != 0) => {
                    grants.push("additional biometrics")
                }
                _ => {}
            }
        }

        return Some(Certificate {
            body: body.to_vec(),
            signature: helpers::get_tlv_value_bytes(signature),
            authority: value(0x42)?,
            holder: value(0x5F20)?,
            key_oid: key_value(0x06)?,
            public_key: key_value(0x86).or_else(|| key_value(0x81))?,
            role: match rights >> 6 {
                0b11 => Role::CountryVerifier,
                0b00 => Role::Terminal,
                _ => Role::DocumentVerifier,
            },
            valid_from: value(0x5F25).and_then(|date| date_text(&date)),
            valid_until: value(0x5F24).and_then(|date| date_text(&date)),
            grants,
        });
    }

    /// Who holds the key in this certificate.
    pub fn holder(&self) -> String {
        return reference_text(&self.holder);
    }

    /// Whose key signed it.
    pub fn authority(&self) -> String {
        return reference_text(&self.authority);
    }

    /// Whether it vouches for itself, which tells a chip nothing.
    fn is_self_signed(&self) -> bool {
        return self.authority == self.holder;
    }
}

/// The private key a terminal signs with.
#[derive(Clone, PartialEq)]
enum PrivateKey {
    Ec { curve: EcCurve, secret: Vec<u8> },
    Rsa { modulus: Vec<u8>, secret: Vec<u8> },
}

/// What a terminal's signature is made with, as its certificate has it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Scheme {
    RsaPss(DocumentHashAlgorithm),
    Ecdsa(DocumentHashAlgorithm),
}

impl Scheme {
    fn from_oid(oid: &[u8]) -> Option<Scheme> {
        use DocumentHashAlgorithm::*;
        return Some(
            match oid.strip_prefix(OID_TERMINAL_AUTHENTICATION.as_slice())? {
                // Part 11 has SHA-1 in neither list, while TR-03110 had it in both.
                [1, 3] => Scheme::RsaPss(Sha1),
                [1, 4] => Scheme::RsaPss(Sha256),
                [1, 6] => Scheme::RsaPss(Sha512),
                [2, 1] => Scheme::Ecdsa(Sha1),
                [2, 2] => Scheme::Ecdsa(Sha224),
                [2, 3] => Scheme::Ecdsa(Sha256),
                [2, 4] => Scheme::Ecdsa(Sha384),
                [2, 5] => Scheme::Ecdsa(Sha512),
                _ => return None,
            },
        );
    }
}

fn without_leading_zeros(bytes: Vec<u8>) -> Vec<u8> {
    return bytes.into_iter().skip_while(|byte| *byte == 0).collect();
}

/// The contents of a PEM file, or None when it is not one.
fn from_pem(contents: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(contents).ok()?;
    // OpenSSL can put the curve in a block of its own first.
    let start = text.find("PRIVATE KEY-----")? + "PRIVATE KEY-----".len();
    let block = &text[start..start + text[start..].find("-----END")?];
    let mut bytes = vec![];
    let (mut bits, mut width) = (0u32, 0);
    for character in block.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a' + 26,
            b'0'..=b'9' => character - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        width += 6;
        if width >= 8 {
            width -= 8;
            bytes.push((bits >> width) as u8);
            bits &= (1 << width) - 1;
        }
    }
    return Some(bytes);
}

impl PrivateKey {
    /// Read an unencrypted key: PKCS #8, or the older forms for one algorithm each.
    fn parse(contents: &[u8]) -> Result<PrivateKey, String> {
        const UNREADABLE: &str = "it is not a private key passauf can read";
        // What a copy that went wrong can leave behind: the right size, and no contents.
        if contents.iter().all(|byte| *byte == 0) {
            return Err("its file is blank, so it may not have been copied properly".to_string());
        }
        let der = from_pem(contents).unwrap_or_else(|| contents.to_vec());
        let fields = helpers::parse_tlv(&der)
            .filter(|key| helpers::get_tlv_tag(key) == 0x30)
            .map(|key| helpers::get_tlv_constructed_value(&key))
            .ok_or(UNREADABLE)?;
        let tags: Vec<u32> = fields.iter().map(helpers::get_tlv_tag).collect();
        return match tags.as_slice() {
            // PrivateKeyInfo: version, algorithm, key
            [0x02, 0x30, 0x04, ..] => {
                let algorithm = helpers::get_tlv_constructed_value(&fields[1]);
                let oid = algorithm.first().map(helpers::get_tlv_value_bytes);
                let inner = helpers::get_tlv_value_bytes(&fields[2]);
                let inner = helpers::parse_tlv(&inner)
                    .map(|key| helpers::get_tlv_constructed_value(&key))
                    .ok_or(UNREADABLE)?;
                match oid.as_deref() {
                    Some(oid) if oid == OID_RSA_ENCRYPTION => PrivateKey::rsa(&inner),
                    Some(oid) if oid == OID_EC_PUBLIC_KEY => {
                        PrivateKey::ec(&inner, Some(&fields[1]))
                    }
                    _ => Err("it is not a key for ECDSA or RSA".to_string()),
                }
            }
            // ECPrivateKey: version, key, [0] parameters
            [0x02, 0x04, ..] => PrivateKey::ec(&fields, None),
            // RSAPrivateKey: version, modulus, public exponent, private exponent
            [0x02, 0x02, 0x02, 0x02, ..] => PrivateKey::rsa(&fields),
            // EncryptedPrivateKeyInfo: algorithm, key
            [0x30, 0x04] => Err("it is encrypted, so it has to be decrypted first".to_string()),
            _ => Err(UNREADABLE.to_string()),
        };
    }

    fn ec(fields: &[ber::Tlv], algorithm: Option<&ber::Tlv>) -> Result<PrivateKey, String> {
        let secret = fields
            .get(1)
            .map(helpers::get_tlv_value_bytes)
            .ok_or("it is malformed")?;
        // A key by itself keeps the curve inside, and PKCS #8 next to the algorithm.
        let own_algorithm = fields
            .iter()
            .find(|field| helpers::get_tlv_tag(field) == 0xA0)
            .and_then(|parameters| {
                let parameters = helpers::get_tlv_value_bytes(parameters);
                let oid = encode_ber(&[0x06], &OID_EC_PUBLIC_KEY);
                return helpers::parse_tlv(&encode_ber(&[0x30], &[oid, parameters].concat()));
            });
        let curve = [algorithm, own_algorithm.as_ref()]
            .into_iter()
            .flatten()
            .find_map(|algorithm| parse_domain_parameters(algorithm).curve())
            .ok_or("it is on a curve passauf does not recognise")?;
        if secret.len() > ecdh::ops_for(curve).field_size() {
            return Err("it is malformed".to_string());
        }
        return Ok(PrivateKey::Ec { curve, secret });
    }

    fn rsa(fields: &[ber::Tlv]) -> Result<PrivateKey, String> {
        let integer = |index: usize| {
            let bytes = fields.get(index).map(helpers::get_tlv_value_bytes);
            return bytes
                .map(without_leading_zeros)
                .filter(|bytes| !bytes.is_empty());
        };
        let (Some(modulus), Some(secret)) = (integer(1), integer(3)) else {
            return Err("it is malformed".to_string());
        };
        // The padding is laid out for a modulus that fills its bytes, as every size in
        // use does.
        if modulus[0] < 0x80 || modulus.len() < 128 || secret.len() > modulus.len() {
            return Err("its RSA modulus has a size passauf does not support".to_string());
        }
        return Ok(PrivateKey::Rsa { modulus, secret });
    }

    fn belongs_to(&self, certificate: &Certificate) -> bool {
        return match self {
            PrivateKey::Ec { curve, secret } => {
                let ops = ecdh::ops_for(*curve);
                ops.multiply(&ops.generator(), secret).as_ref() == Some(&certificate.public_key)
            }
            PrivateKey::Rsa { modulus, .. } => {
                *modulus == without_leading_zeros(certificate.public_key.clone())
            }
        };
    }

    fn sign(&self, scheme: Scheme, message: &[u8]) -> Option<Vec<u8>> {
        return match (self, scheme) {
            (PrivateKey::Ec { curve, secret }, Scheme::Ecdsa(hash)) => {
                ecdh::ops_for(*curve).sign_ecdsa(secret, &hash.hash(message))
            }
            (PrivateKey::Rsa { modulus, secret }, Scheme::RsaPss(hash)) => {
                let mut salt = vec![0; hash.hash(&[]).len()];
                rand::rng().fill_bytes(&mut salt);
                let encoded = pss_encode(hash, message, &salt, modulus.len())?;
                power(&encoded, secret, modulus)
            }
            _ => None,
        };
    }
}

/// MGF1 (RFC 8017 appendix B.2.1).
fn mask(hash: DocumentHashAlgorithm, seed: &[u8], length: usize) -> Vec<u8> {
    let mut output = vec![];
    for counter in 0u32.. {
        if output.len() >= length {
            break;
        }
        output.extend(hash.hash(&[seed, &counter.to_be_bytes()].concat()));
    }
    output.truncate(length);
    return output;
}

/// EMSA-PSS-ENCODE (RFC 8017 section 9.1.1), for a modulus of `length` whole bytes.
fn pss_encode(
    hash: DocumentHashAlgorithm,
    message: &[u8],
    salt: &[u8],
    length: usize,
) -> Option<Vec<u8>> {
    let digest = hash.hash(&[&[0; 8], &hash.hash(message)[..], salt].concat());
    let block_length = length.checked_sub(digest.len() + 1)?;
    let mut block = vec![0; block_length.checked_sub(salt.len() + 1)?];
    block.push(0x01);
    block.extend(salt);
    for (byte, mask) in block.iter_mut().zip(mask(hash, &digest, block_length)) {
        *byte ^= mask;
    }
    // Keeps the number below the modulus.
    block[0] &= 0x7F;
    return Some([block, digest, vec![0xBC]].concat());
}

/// What a file is to Terminal Authentication, going by its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// One or more card verifiable certificates, and nothing else.
    Certificates,
    /// A private key that can be used as it is.
    PrivateKey,
    Other,
}

impl FileKind {
    /// For picking the useful files out of a pile of them.
    pub fn of(contents: &[u8]) -> FileKind {
        if certificates_in(contents).is_some() {
            return FileKind::Certificates;
        }
        return match PrivateKey::parse(contents) {
            Ok(_) => FileKind::PrivateKey,
            Err(_) => FileKind::Other,
        };
    }
}

/// The certificates in a file, or None if there is anything else in it.
fn certificates_in(contents: &[u8]) -> Option<Vec<Certificate>> {
    let found = helpers::parse_tlvs(contents);
    if found.is_empty() {
        return None;
    }
    return found
        .iter()
        .map(|tlv| {
            Some(tlv)
                .filter(|tlv| helpers::get_tlv_tag(tlv) == TAG_CERTIFICATE)
                .and_then(Certificate::parse)
        })
        .collect();
}

/// The certificates and the key a reader shows to a chip.
#[derive(Clone)]
pub struct TerminalCredentials {
    certificates: Vec<Certificate>,
    /// Which of them is the terminal's own.
    terminal: usize,
    scheme: Scheme,
    key: PrivateKey,
}

/// Leaves the key out, so that printing options can never show it.
impl fmt::Debug for TerminalCredentials {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        return write!(f, "TerminalCredentials({})", self.terminal().holder());
    }
}

impl TerminalCredentials {
    /// Put certificates and a key together, from the contents of their files.
    ///
    /// A file can hold several certificates, and their order does not matter. The error
    /// finishes the sentence "These cannot be used, because ...".
    pub fn new(certificate_files: &[Vec<u8>], key: &[u8]) -> Result<TerminalCredentials, String> {
        let mut certificates: Vec<Certificate> = vec![];
        for contents in certificate_files {
            let found = certificates_in(contents)
                .ok_or("one of the files is not a card verifiable certificate")?;
            for certificate in found {
                if !certificates.contains(&certificate) {
                    certificates.push(certificate);
                }
            }
        }
        let key =
            PrivateKey::parse(key).map_err(|error| format!("the key does not work: {}", error))?;
        let terminal = certificates
            .iter()
            .position(|certificate| {
                certificate.role == Role::Terminal && key.belongs_to(certificate)
            })
            .ok_or("the key does not belong to any terminal certificate among them")?;
        let scheme = Scheme::from_oid(&certificates[terminal].key_oid)
            .filter(|scheme| {
                matches!(
                    (scheme, &key),
                    (Scheme::Ecdsa(_), PrivateKey::Ec { .. })
                        | (Scheme::RsaPss(_), PrivateKey::Rsa { .. })
                )
            })
            .ok_or("the terminal's certificate asks for a signature passauf cannot make")?;
        return Ok(TerminalCredentials {
            certificates,
            terminal,
            scheme,
            key,
        });
    }

    pub fn certificates(&self) -> &[Certificate] {
        return &self.certificates;
    }

    /// The terminal's own certificate.
    pub fn terminal(&self) -> &Certificate {
        return &self.certificates[self.terminal];
    }

    /// The certificates to send, in order, from one signed by a key the chip trusts down to
    /// the terminal's own.
    ///
    /// `trusted` is what the chip says it trusts. When it does not say, the whole chain is
    /// sent, as far as there are certificates for it.
    fn chain(&self, trusted: &[Vec<u8>]) -> Result<Vec<&Certificate>, String> {
        let mut chain = vec![self.terminal()];
        loop {
            let authority = &chain[chain.len() - 1].authority;
            if trusted.contains(authority) {
                break;
            }
            let issuer = self.certificates.iter().find(|certificate| {
                certificate.holder == *authority
                    && !certificate.is_self_signed()
                    && !chain.contains(certificate)
            });
            match issuer {
                Some(issuer) => chain.push(issuer),
                None if trusted.is_empty() => break,
                None => {
                    let trusted: Vec<String> =
                        trusted.iter().map(|name| reference_text(name)).collect();
                    return Err(format!(
                        "the chip trusts {}, and the certificates lead to {}",
                        trusted.join(" and "),
                        reference_text(authority)
                    ));
                }
            }
        }
        chain.reverse();
        return Ok(chain);
    }
}

/// What ties the terminal's signature to this session.
#[derive(Debug, Clone, Default)]
pub struct SessionBinding {
    /// ID.IC: the chip's key from PACE, compressed, or with BAC the document number.
    pub chip_identifier: Vec<u8>,
    /// The key of ours that the last Chip Authentication used, compressed. None when there
    /// was none, and then a chip has nothing to tie the terminal's rights to.
    pub terminal_key: Option<Vec<u8>>,
    /// The keys the chip said it trusts, in PACE.
    pub authorities: Vec<Vec<u8>>,
}

/// Why Terminal Authentication did not succeed.
#[derive(Debug)]
pub enum Failure {
    /// There was no point in starting, for this reason.
    Unsuitable(String),
    /// The chip turned down this step. The session is still up.
    Refused { step: String, status: u16 },
    /// The exchange broke down. The session is gone.
    Interrupted(ExchangeError),
}

/// The certification authorities EF.CVCA names, or none if it cannot be read (part 11
/// appendix K.2). It is only in the passport application.
pub fn read_trusted_authorities(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    sm: &mut SecureMessaging,
    file_id: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>, ExchangeError> {
    let file_id = match file_id {
        Some([high, low]) => u16::from_be_bytes([*high, *low]),
        _ => 0x011C,
    };
    let (_, status) =
        iso7816::apdu_select_file_by_ef(file_id).secure_exchange(smartcard, false, Some(sm))?;
    if status != iso7816::StatusCode::Ok as u16 {
        return Ok(vec![]);
    }
    // It is 36 bytes long, always.
    let (contents, _) =
        iso7816::apdu_read_binary(0, 36).secure_exchange(smartcard, false, Some(sm))?;
    return Ok(helpers::parse_tlvs(&contents)
        .iter()
        .filter(|tlv| helpers::get_tlv_tag(tlv) == 0x42)
        .map(helpers::get_tlv_value_bytes)
        .collect());
}

/// Run Terminal Authentication over a session that Chip Authentication has been through.
pub fn run(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    sm: &mut SecureMessaging,
    credentials: &TerminalCredentials,
    binding: &SessionBinding,
) -> Result<(), Failure> {
    let Some(terminal_key) = &binding.terminal_key else {
        return Err(Failure::Unsuitable(
            "it has to follow Chip Authentication, which did not succeed".to_string(),
        ));
    };
    let chain = credentials
        .chain(&binding.authorities)
        .map_err(Failure::Unsuitable)?;

    let mut send = |step: String, mut command: ApduCommand| {
        let (answer, status) = command
            .secure_exchange(smartcard, false, Some(&mut *sm))
            .map_err(Failure::Interrupted)?;
        if status != iso7816::StatusCode::Ok as u16 {
            return Err(Failure::Refused { step, status });
        }
        return Ok(answer);
    };
    for certificate in chain {
        debug!("Showing the certificate of {}", certificate.holder());
        send(
            format!("the key {}", certificate.authority()),
            iso7816::apdu_mse_set_dst(&certificate.authority),
        )?;
        let signature = encode_ber(&[0x5F, 0x37], &certificate.signature);
        send(
            format!("the certificate of {}", certificate.holder()),
            iso7816::apdu_verify_certificate([&certificate.body[..], &signature].concat()),
        )?;
    }
    send(
        "the terminal's key".to_string(),
        iso7816::apdu_mse_set_at_external(&credentials.terminal().holder),
    )?;
    let challenge = send(
        "giving a challenge".to_string(),
        iso7816::apdu_get_challenge(),
    )?;
    let message = [&binding.chip_identifier[..], &challenge, terminal_key].concat();
    let signature = credentials
        .key
        .sign(credentials.scheme, &message)
        .ok_or_else(|| Failure::Unsuitable("the key could not sign".to_string()))?;
    send(
        "the terminal's signature".to_string(),
        iso7816::apdu_prove_terminal(signature),
    )?;
    return Ok(());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_document::Issuer;

    /// Made with OpenSSL, as are the ones below. Nothing else uses them.
    const RSA_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIICeQIBADANBgkqhkiG9w0BAQEFAASCAmMwggJfAgEAAoGBAN29cTvjJ1sekSEt
lgE02T5i72dYWkWqQBv5jRAKOBEQCmw+FeKdr8lkFNsm1UgW/9zTEsN5akGEal3+
hDG5099dtSU+NcAbL9QJ4poujGu99gXvL1snV138ZOthxBiHf6Hs6XlHJE5DS+L4
xSgxpOk0hu3IzXr0EmTMFqGdqIO1AgMBAAECgYEAmFNUn1xbo+fqsQ0c2DVS692R
MsBqOyNKqS0Ur6klfOs1DcjUxfmnUcTz4tzZdY1/NVa2tBwLV3i8jVeTvok2txqd
Pv74O1Ed563h3954dsmNTzsr6910amuC4Cp3wSMxL73WDr0hIJ48oRswmB+zcZkP
L4Q2DPUCphmEy304mMECQQD28aJ+GTUnsdOYh+sj14040sAl2xRxaDt+bV/WYrCC
1vOYv901MOzcCuURT82+qybU+L2rm/N0Wc2PcfYIprPxAkEA5d8wGBZvI0W56XSr
2B07oFt0LvJxv2ZtTmfWtXb7bbABVhdgVcy0QtZ7IhRbETbyeGNw9SXU7ZNfrPye
g9cABQJBAKQkVWgQBV8POqDGp6u5WWuN2p7PErWXHQSaWvu7uaweiOjdj4INtUNG
EqEBNLcqOLOTay+oh5itII/apjl15WECQQCSXzrdq7NbD3QhXuRpubuVEYb6ufCK
QuuJSH+kjz3si21eZ4Y1PCLwiGhhu/p9DLL6y79KqqtaGESM/1LkeowNAkEAqeix
vyc8qpd6rKSndBJJmg3XlXmAAUlu0wb3toYu9NAWvbcbmWBzXKNJpWTXNAj5WOZX
xJCLnI+gQ4CUkK63XA==
-----END PRIVATE KEY-----";
    const RSA_KEY_PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----
MIICXwIBAAKBgQDdvXE74ydbHpEhLZYBNNk+Yu9nWFpFqkAb+Y0QCjgREApsPhXi
na/JZBTbJtVIFv/c0xLDeWpBhGpd/oQxudPfXbUlPjXAGy/UCeKaLoxrvfYF7y9b
J1dd/GTrYcQYh3+h7Ol5RyROQ0vi+MUoMaTpNIbtyM169BJkzBahnaiDtQIDAQAB
AoGBAJhTVJ9cW6Pn6rENHNg1UuvdkTLAajsjSqktFK+pJXzrNQ3I1MX5p1HE8+Lc
2XWNfzVWtrQcC1d4vI1Xk76JNrcanT7++DtRHeet4d/eeHbJjU87K+vddGprguAq
d8EjMS+91g69ISCePKEbMJgfs3GZDy+ENgz1AqYZhMt9OJjBAkEA9vGifhk1J7HT
mIfrI9eNONLAJdsUcWg7fm1f1mKwgtbzmL/dNTDs3ArlEU/Nvqsm1Pi9q5vzdFnN
j3H2CKaz8QJBAOXfMBgWbyNFuel0q9gdO6BbdC7ycb9mbU5n1rV2+22wAVYXYFXM
tELWeyIUWxE28nhjcPUl1O2TX6z8noPXAAUCQQCkJFVoEAVfDzqgxqeruVlrjdqe
zxK1lx0Emlr7u7msHojo3Y+CDbVDRhKhATS3Kjizk2svqIeYrSCP2qY5deVhAkEA
kl863auzWw90IV7kabm7lRGG+rnwikLriUh/pI897IttXmeGNTwi8IhoYbv6fQyy
+su/SqqrWhhEjP9S5HqMDQJBAKnosb8nPKqXeqykp3QSSZoN15V5gAFJbtMG97aG
LvTQFr23G5lgc1yjSaVk1zQI+VjmV8SQi5yPoEOAlJCut1w=
-----END RSA PRIVATE KEY-----";
    /// With the curve spelled out, as part 12 wants it.
    const EC_KEY: &str = "-----BEGIN EC PRIVATE KEY-----
MIIBUQIBAQQgiMCn3ZyrzbuIYqHxsCt+sUVtwkR2zys2i6qkcHkK41+ggeMwgeAC
AQEwLAYHKoZIzj0BAQIhAKn7V9uh7qm8PmYKkJ2DjXJuO/Yj1SYgKCATSB0fblN3
MEQEIH1aCXX8LDBX7vZ1MEF6/+f7gFXBJtxcbOlKS0TzMLXZBCAm3Fxs6UpLRPMw
tdm713y/lYQWKVz34c5rzNwY/4wHtgRBBIvSrrnLflfLLEtIL/yBt6+53ifh470j
wjpEU72azjJiVH74NcPaxP2X+EYaFGEdycJ3RRMt7Y5UXB1Uxy8EaZcCIQCp+1fb
oe6pvD5mCpCdg41xjDl6o7VhpveQHg6Cl0hWpwIBAaFEA0IABCj4Saj4zeOBrQey
EdMAGCp2I2fAV9rxZGZMXyKtWTR1nUMVmsb8EEh4JFf1lMeDFMd5+vEwNs4ZYtD7
v5yeP3A=
-----END EC PRIVATE KEY-----";
    const EC_KEY_PKCS8: &str = "-----BEGIN PRIVATE KEY-----
MIIBYQIBADCB7AYHKoZIzj0CATCB4AIBATAsBgcqhkjOPQEBAiEAqftX26Huqbw+
ZgqQnYONcm479iPVJiAoIBNIHR9uU3cwRAQgfVoJdfwsMFfu9nUwQXr/5/uAVcEm
3Fxs6UpLRPMwtdkEICbcXGzpSktE8zC12bvXfL+VhBYpXPfhzmvM3Bj/jAe2BEEE
i9Kuuct+V8ssS0gv/IG3r7neJ+HjvSPCOkRTvZrOMmJUfvg1w9rE/Zf4RhoUYR3J
wndFEy3tjlRcHVTHLwRplwIhAKn7V9uh7qm8PmYKkJ2DjXGMOXqjtWGm95AeDoKX
SFanAgEBBG0wawIBAQQgiMCn3ZyrzbuIYqHxsCt+sUVtwkR2zys2i6qkcHkK41+h
RANCAAQo+Emo+M3jga0HshHTABgqdiNnwFfa8WRmTF8irVk0dZ1DFZrG/BBIeCRX
9ZTHgxTHefrxMDbOGWLQ+7+cnj9w
-----END PRIVATE KEY-----";
    const ENCRYPTED_KEY: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIB1TBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQHL7eeixW3akMGuSI
PJbYHAICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEB3oKsHnl1zIzQxW
CY0y1+oEggFwm5au0K5VgLxv74B0sv3G02HPwyCEvhR7BP1etNE1csRNLI6Gq8Ho
XLAZLhh44sxmKsRUZgk6K992C/FWFQio185P7wTD9W/ABtY+FTvCsLBqKGOakz4z
1r8XeWTKaUZGtWiFhuoqwhBhX2AEnSbeKA6iAdc9QMAH4Kf7qa87UIYcKdqKWipg
srF0iWuq9TsQ0DSNQj4A5x06m5bzugKlehzSpBUVrGZrZSQwss7xeseMPmrfp7n6
7BumavzU1MMZ5igQC++66ujJw7zDrimwZQVkw8KzUA6Th2RpINNKiK0vt8aJJvdh
JUqmF/8gItVWA7Sq5VH7qSBShhx6iE42AgFXo9Y8PYFFNe2QWAJG14hlCuClRAj4
bGQtc1eG2hdmf+pCMraN2AFMoUGem3IcG8GSvpZcWNRHnjlx9z4/GDMz6/HfHJPI
zT3SznGxe/GNCNxUWefV0BRa9+uLoN1rKsDTmIlmYuQSy6PjUkgOWJU=
-----END ENCRYPTED PRIVATE KEY-----";
    /// RSA_KEY's PSS signature with SHA-256 over "a terminal signs this".
    const RSA_SIGNATURE: &str =
        "CFE87603BBA27A4B0CEE0092385230F25A3D4ACA509F64E2ECF3C01BEBD0C6F5C834D6F81F110B88\
        6895FBBAE0B93855607F76D8209581E7FE581AB01B17A15A692825DA847AE2CB9C9FE9B4BBEF8831\
        66404EA2D31F2B4D624BC8D604EE9E88BAF35AB2E8696F0B900B95F7B7FB9457B3C1343CB1455666\
        93D57DA300E57C2A";

    fn hex(text: &str) -> Vec<u8> {
        return (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
    }

    struct Chain {
        root: Issuer,
        verifier: Issuer,
        terminal: Issuer,
    }

    fn chain() -> Chain {
        return Chain {
            root: Issuer::new("UTCVCA00001"),
            verifier: Issuer::new("UTDV00001"),
            terminal: Issuer::new("UTIS00001"),
        };
    }

    #[test]
    fn puts_a_chain_together_in_whatever_order_it_comes() {
        let Chain {
            root,
            verifier,
            terminal,
        } = chain();
        let own = verifier.certify(&terminal, 0x03);
        let middle = root.certify(&verifier, 0x83);
        let top = root.certify(&root, 0xC3);
        // Two in one file, the wrong way round, and one twice.
        let files = [[own.clone(), top].concat(), middle, own];
        let credentials = TerminalCredentials::new(&files, &terminal.key_file()).unwrap();
        assert_eq!(credentials.certificates().len(), 3);
        assert_eq!(credentials.terminal().holder(), "UTIS00001");
        assert_eq!(credentials.terminal().role, Role::Terminal);
        assert_eq!(
            credentials.terminal().valid_from.as_deref(),
            Some("2026-01-02")
        );
        assert_eq!(
            credentials.terminal().valid_until.as_deref(),
            Some("2027-12-31")
        );
        assert_eq!(
            credentials.terminal().grants,
            [
                "fingerprints",
                "irises",
                "travel records",
                "visa records",
                "additional biometrics"
            ]
        );

        let holders = |trusted: &[Vec<u8>]| -> Vec<String> {
            let chain = credentials.chain(trusted).unwrap();
            return chain
                .iter()
                .map(|certificate| certificate.holder())
                .collect();
        };
        let whole = ["UTDV00001", "UTIS00001"];
        assert_eq!(holders(&[b"UTCVCA00001".to_vec()]), whole);
        // Without knowing what the chip trusts, everything that says something is sent.
        assert_eq!(holders(&[]), whole);
        let error = credentials.chain(&[b"UTCVCA00002".to_vec()]).unwrap_err();
        assert!(error.contains("trusts UTCVCA00002"), "{}", error);
        assert!(error.contains("lead to UTCVCA00001"), "{}", error);
    }

    #[test]
    fn refuses_a_key_or_a_file_that_does_not_fit() {
        let Chain {
            verifier, terminal, ..
        } = chain();
        let own = verifier.certify(&terminal, 0x03);
        let refusal = |files: &[Vec<u8>], key: &[u8]| {
            return TerminalCredentials::new(files, key).unwrap_err();
        };
        assert!(refusal(&[own.clone()], &verifier.key_file()).contains("does not belong"));
        assert!(refusal(&[vec![0x30, 0x00]], &terminal.key_file()).contains("card verifiable"));
        assert!(refusal(&[vec![]], &terminal.key_file()).contains("card verifiable"));
        assert!(refusal(&[own.clone()], ENCRYPTED_KEY.as_bytes()).contains("encrypted"));
        assert!(refusal(&[own.clone()], &[0; 138]).contains("file is blank"));
        assert!(refusal(&[own.clone()], &[]).contains("file is blank"));
        assert_eq!(
            refusal(&[own], b"nonsense"),
            "the key does not work: it is not a private key passauf can read"
        );
    }

    #[test]
    fn tells_what_a_file_is() {
        let Chain {
            root,
            verifier,
            terminal,
        } = chain();
        let own = verifier.certify(&terminal, 0x03);
        let two = [own.clone(), root.certify(&verifier, 0x83)].concat();
        for (contents, kind) in [
            (&own[..], FileKind::Certificates),
            (&two, FileKind::Certificates),
            (&terminal.key_file(), FileKind::PrivateKey),
            (RSA_KEY.as_bytes(), FileKind::PrivateKey),
            (ENCRYPTED_KEY.as_bytes(), FileKind::Other),
            (&own[..own.len() - 1], FileKind::Other),
            (&[0; 138], FileKind::Other),
            (b"Read me first", FileKind::Other),
            (b"", FileKind::Other),
        ] {
            assert_eq!(FileKind::of(contents), kind);
        }
    }

    #[test]
    fn reads_the_forms_a_key_comes_in() {
        let (one, two) = (
            PrivateKey::parse(EC_KEY.as_bytes()).unwrap(),
            PrivateKey::parse(EC_KEY_PKCS8.as_bytes()).unwrap(),
        );
        assert!(one == two);
        assert!(matches!(
            one,
            PrivateKey::Ec {
                curve: EcCurve::BrainpoolP256r1,
                ..
            }
        ));
        assert!(
            PrivateKey::parse(RSA_KEY.as_bytes()).unwrap()
                == PrivateKey::parse(RSA_KEY_PKCS1.as_bytes()).unwrap()
        );
    }

    #[test]
    fn signs_with_ecdsa() {
        let terminal = Issuer::new("UTIS00001");
        let key = PrivateKey::parse(&terminal.key_file()).unwrap();
        let scheme = Scheme::Ecdsa(DocumentHashAlgorithm::Sha256);
        let signature = key.sign(scheme, b"message").unwrap();
        assert_ne!(signature, key.sign(scheme, b"message").unwrap());
        let ops = ecdh::ops_for(terminal.curve);
        let digest = |message| DocumentHashAlgorithm::Sha256.hash(message);
        assert!(ops.verify_ecdsa(&terminal.public, &digest(b"message"), &signature));
        assert!(!ops.verify_ecdsa(&terminal.public, &digest(b"another"), &signature));
    }

    /// Takes the salt out of a signature OpenSSL made, and expects the same encoding.
    #[test]
    fn signs_with_rsa_pss_as_openssl_does() {
        let key = PrivateKey::parse(RSA_KEY.as_bytes()).unwrap();
        let PrivateKey::Rsa { modulus, .. } = &key else {
            panic!("Expected an RSA key");
        };
        let hash = DocumentHashAlgorithm::Sha256;
        let message = b"a terminal signs this";
        let opened = |signature: &[u8]| power(signature, &[0x01, 0x00, 0x01], modulus).unwrap();
        let encoding_again = |encoded: &[u8]| {
            let (block, digest) = encoded[..encoded.len() - 1].split_at(encoded.len() - 33);
            let mask = mask(hash, digest, block.len());
            let salt: Vec<u8> = block.iter().zip(mask).map(|(a, b)| a ^ b).collect();
            return pss_encode(hash, message, &salt[salt.len() - 32..], modulus.len()).unwrap();
        };
        let theirs = opened(&hex(RSA_SIGNATURE));
        assert_eq!(encoding_again(&theirs), theirs);
        let ours = opened(&key.sign(Scheme::RsaPss(hash), message).unwrap());
        assert_eq!(encoding_again(&ours), ours);
    }
}
