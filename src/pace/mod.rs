//! Password Authenticated Connection Establishment (ICAO 9303 p11 section 4.4)

mod brainpool;
pub mod dh;
pub mod domain;
pub mod ecdh;
pub mod mapping;
pub mod oids;
pub mod password;

use iso7816_tlv::ber;
use simplelog::{debug, info, trace, warn};
use std::collections::HashMap;

use crate::helpers;
use crate::icao9303::DocumentHashAlgorithm;
use crate::iso7816;
use crate::pace::domain::{DomainParameter, EcCurve};
use crate::pace::oids::{KeyAgreement, Mapping, PaceAlgorithm};
use crate::pace::password::Password;
use crate::secure_messaging::{cbc_decrypt_zero_iv, kdf, SecureMessaging, SmAlgorithm};
use crate::smartcard_abstractions::Smartcard;
use crate::types::ef_cardaccess::PaceInfo;

/// Context specific tags of the Dynamic Authentication Data object
/// (ICAO 9303 p11 Table 4).
const TAG_DYNAMIC_AUTHENTICATION_DATA: u32 = 0x7C;
const TAG_ENCRYPTED_NONCE: u32 = 0x80;
const TAG_MAPPING_DATA_OUT: u32 = 0x81;
const TAG_MAPPING_DATA_IN: u32 = 0x82;
const TAG_EPHEMERAL_PUBLIC_KEY_OUT: u32 = 0x83;
const TAG_EPHEMERAL_PUBLIC_KEY_IN: u32 = 0x84;
const TAG_AUTHENTICATION_TOKEN_OUT: u32 = 0x85;
const TAG_AUTHENTICATION_TOKEN_IN: u32 = 0x86;
/// Only present when Chip Authentication Mapping is used.
const TAG_ENCRYPTED_CHIP_AUTHENTICATION_DATA: u32 = 0x8A;

/// Tag of the public key data object the authentication token is computed over
/// (ICAO 9303 p11 section 9.4.5).
const TAG_PUBLIC_KEY: u16 = 0x7F49;
/// Within it, the object identifier and the ephemeral public key. ECDH points
/// sit under tag 0x86, DH integers under tag 0x84.
const TAG_PUBLIC_KEY_OID: u8 = 0x06;
const TAG_PUBLIC_KEY_POINT: u8 = 0x86;
const TAG_PUBLIC_KEY_INTEGER: u8 = 0x84;

/// What went wrong, when PACE cannot be run or does not complete.
#[derive(Debug)]
pub enum PaceError {
    /// The document offered no PACE variant we implement.
    NoSupportedAlgorithm(String),
    /// The chip rejected a step, or sent something we could not use.
    Protocol(String),
    /// A cryptographic operation failed, e.g. an invalid public key.
    Crypto(String),
    /// The chip's authentication token did not verify, which normally means
    /// the password was wrong.
    AuthenticationFailed,
    /// An exchange with the chip failed outright, e.g. because it left the field.
    Exchange(iso7816::ExchangeError),
}

impl From<iso7816::ExchangeError> for PaceError {
    fn from(error: iso7816::ExchangeError) -> Self {
        return PaceError::Exchange(error);
    }
}

impl std::fmt::Display for PaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        return match self {
            PaceError::NoSupportedAlgorithm(detail) => {
                write!(f, "No supported PACE algorithm: {}", detail)
            }
            PaceError::Protocol(detail) => write!(f, "PACE protocol error: {}", detail),
            PaceError::Crypto(detail) => write!(f, "PACE cryptographic error: {}", detail),
            PaceError::AuthenticationFailed => write!(
                f,
                "PACE authentication failed, the password is most likely wrong"
            ),
            PaceError::Exchange(error) => write!(f, "PACE did not complete: {}", error),
        };
    }
}

/// A Chip Authentication Mapping check that is waiting on the chip's static
/// public key.
///
/// PACE-CAM gives us the chip's Chip Authentication Data during the handshake,
/// but verifying it needs the static key from DG14, which only becomes readable
/// once secure messaging is up. So the check is carried out of PACE and run
/// afterwards.
#[derive(Debug)]
pub struct PendingChipAuthentication {
    curve: EcCurve,
    /// The decrypted `CA_IC = SK_IC^-1 * SK_Map,IC mod n`.
    chip_authentication_data: Vec<u8>,
    /// The chip's ephemeral mapping public key from step 2.
    chip_mapping_public_key: Vec<u8>,
}

impl PendingChipAuthentication {
    /// Verify `PK_Map,IC = KA(CA_IC, PK_IC)` (ICAO 9303 p11 section 4.4.3.5.2).
    ///
    /// A pass proves the chip holds the private key belonging to `public_key`.
    /// It says nothing about whether that key is itself trustworthy, which is
    /// what Passive Authentication is for.
    pub fn verify(&self, public_key: &[u8]) -> bool {
        // Everything needed to redo this check by hand, since a mismatch is
        // otherwise impossible to tell apart from a wrong key.
        trace!(
            "CA.IC (decrypted chip authentication data): {:02x?}",
            self.chip_authentication_data
        );
        debug!("PK.IC (static key being checked): {:02x?}", public_key);
        debug!(
            "PK.Map,IC (chip's mapping key): {:02x?}",
            self.chip_mapping_public_key
        );

        let ops = ecdh::ops_for(self.curve);
        // Reject a key that isn't even on the curve before multiplying by it.
        if !ops.validate_point(public_key) {
            debug!("PK.IC is not a point on {}.", self.curve);
            return false;
        }
        let product = match ops.multiply(public_key, &self.chip_authentication_data) {
            Some(product) => product,
            None => {
                debug!(
                    "Could not compute CA.IC * PK.IC. CA.IC is {} bytes, and a scalar on {} is {}.",
                    self.chip_authentication_data.len(),
                    self.curve,
                    ops.field_size()
                );
                return false;
            }
        };
        trace!("CA.IC * PK.IC: {:02x?}", product);
        return product == self.chip_mapping_public_key;
    }

    pub fn curve(&self) -> EcCurve {
        return self.curve;
    }
}

/// What PACE left behind for Chip Authentication.
#[derive(Debug)]
pub enum ChipAuthenticationProof {
    /// The mapping that ran was not Chip Authentication Mapping.
    NotRequested,
    /// The chip sent its proof, which needs its static key to check.
    Pending(PendingChipAuthentication),
    /// The chip was asked for a proof and did not send a usable one, for this reason.
    /// The session PACE set up is good all the same.
    Unusable(String),
}

/// The key agreement in use, with its domain parameters resolved.
pub enum Agreement {
    Ec {
        ops: Box<dyn ecdh::EcCurveOps>,
        curve: EcCurve,
    },
    Dh(dh::DhGroupOps),
}

impl Agreement {
    /// The operations for a parameter set.
    pub fn new(parameter: &DomainParameter) -> Agreement {
        return match parameter {
            DomainParameter::Ec(curve) => Agreement::Ec {
                ops: ecdh::ops_for(*curve),
                curve: *curve,
            },
            DomainParameter::Modp(group) => Agreement::Dh(dh::DhGroupOps::new(group)),
        };
    }

    pub fn standard_generator(&self) -> Vec<u8> {
        return match self {
            Agreement::Ec { ops, .. } => ops.generator(),
            Agreement::Dh(group) => group.generator(),
        };
    }

    pub fn generate_keypair(&self, generator: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        return match self {
            Agreement::Ec { ops, .. } => ops.generate_keypair(generator),
            Agreement::Dh(group) => group.generate_keypair(generator),
        };
    }

    fn map_generic(&self, nonce_s: &[u8], secret: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
        return match self {
            Agreement::Ec { ops, .. } => ops.map_generic(nonce_s, secret, peer),
            Agreement::Dh(group) => group.map_generic(nonce_s, secret, peer),
        };
    }

    pub fn shared_secret(&self, secret: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
        return match self {
            Agreement::Ec { ops, .. } => ops.shared_secret(secret, peer),
            Agreement::Dh(group) => group.shared_secret(secret, peer),
        };
    }

    /// Validate a public key received from the chip.
    pub fn validate_peer_key(&self, public_key: &[u8]) -> bool {
        return match self {
            Agreement::Ec { ops, .. } => ops.validate_point(public_key),
            Agreement::Dh(group) => group.validate_public_key(public_key),
        };
    }

    /// A public key as Terminal Authentication signs it (ICAO 9303 p11 section 7.1.2):
    /// the x-coordinate, or for DH the SHA-1 of the public value.
    pub fn compress(&self, public_key: &[u8]) -> Vec<u8> {
        return match self {
            Agreement::Ec { ops, .. } => public_key[1..1 + ops.field_size()].to_vec(),
            Agreement::Dh(_) => DocumentHashAlgorithm::Sha1.hash(&dh::minimal(public_key.to_vec())),
        };
    }

    /// Tag the ephemeral public key takes inside the authentication token.
    fn public_key_tag(&self) -> u8 {
        return match self {
            Agreement::Ec { .. } => TAG_PUBLIC_KEY_POINT,
            Agreement::Dh(_) => TAG_PUBLIC_KEY_INTEGER,
        };
    }
}

/// Encode a BER-TLV with a one-byte context specific tag.
fn encode_tlv(tag: u32, value: Vec<u8>) -> Vec<u8> {
    return helpers::encode_ber(&[tag as u8], &value);
}

/// Send one GENERAL AUTHENTICATE and pull one data object out of the response.
///
/// `expected_tag` is the context specific tag the chip should answer with.
fn exchange_step(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    request: Vec<u8>,
    expected_tag: u32,
    is_last: bool,
) -> Result<Vec<u8>, PaceError> {
    let objects = exchange_step_objects(smartcard, request, is_last)?;
    return objects.get(&expected_tag).cloned().ok_or_else(|| {
        PaceError::Protocol(format!(
            "Response has no data object with tag {:02X}",
            expected_tag
        ))
    });
}

/// Send one GENERAL AUTHENTICATE and return every data object in the response.
///
/// The last step of PACE-CAM answers with more than one, so the caller needs
/// them all.
fn exchange_step_objects(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    request: Vec<u8>,
    is_last: bool,
) -> Result<HashMap<u32, Vec<u8>>, PaceError> {
    let mut apdu = iso7816::apdu_general_authenticate(request, is_last);
    let (rapdu, status_code) = apdu.exchange(smartcard, false)?;

    if status_code != iso7816::StatusCode::Ok as u16 {
        // 0x6300 is the chip saying authentication failed, which for PACE means
        // the password did not match. 0x63CX says the same, with X attempts left.
        if status_code == iso7816::StatusCode::AuthFailed as u16 || status_code & 0xFFF0 == 0x63C0 {
            return Err(PaceError::AuthenticationFailed);
        }
        return Err(PaceError::Protocol(format!(
            "GENERAL AUTHENTICATE returned status {:04X}",
            status_code
        )));
    }

    // The response is wrapped in a Dynamic Authentication Data object.
    let parsed = helpers::parse_tlv(&rapdu).ok_or_else(|| {
        PaceError::Protocol("Could not parse the GENERAL AUTHENTICATE response.".to_string())
    })?;
    if helpers::get_tlv_tag(&parsed) != TAG_DYNAMIC_AUTHENTICATION_DATA {
        return Err(PaceError::Protocol(
            "Response is not a Dynamic Authentication Data object.".to_string(),
        ));
    }

    // Every object PACE defines inside 0x7C is a primitive context-specific one, and
    // each appears at most once (ICAO 9303 p11 section 4.4.4).
    let mut objects: HashMap<u32, Vec<u8>> = HashMap::new();
    for tlv in helpers::get_tlv_constructed_value(&parsed).iter() {
        if let ber::Value::Constructed(_) = tlv.value() {
            return Err(PaceError::Protocol(format!(
                "Response holds a constructed data object {:02X?}.",
                tlv.tag().to_bytes()
            )));
        }
        let tag = helpers::get_tlv_tag(tlv);
        if objects
            .insert(tag, helpers::get_tlv_value_bytes(tlv))
            .is_some()
        {
            return Err(PaceError::Protocol(format!(
                "Response holds data object {:02X} twice.",
                tag
            )));
        }
    }
    return Ok(objects);
}

/// Build the public key data object the authentication token is computed over
/// (ICAO 9303 p11 sections 4.4.3.4 and 9.4.5).
///
/// It holds the protocol OID from MSE:Set AT and the *peer's* ephemeral public
/// key, with the domain parameters deliberately left out.
///
/// A DH public value goes in as the standard encodes it, in the fewest bytes
/// (section 9.4.1), whatever width it arrived in. A chip may send its key padded
/// to the prime's width and still compute the token it expects over the minimal
/// form, which is the only form the standard defines; using the bytes as received
/// would then fail whenever the key's top byte is zero, one run in 256, and look
/// like a wrong password.
fn authentication_token_input(
    algorithm: &PaceAlgorithm,
    agreement: &Agreement,
    peer_public_key: &[u8],
) -> Vec<u8> {
    let minimal_public_key;
    let peer_public_key = match agreement {
        Agreement::Dh(_) => {
            minimal_public_key = dh::minimal(peer_public_key.to_vec());
            minimal_public_key.as_slice()
        }
        Agreement::Ec { .. } => peer_public_key,
    };
    let oid_bytes = algorithm.to_oid_bytes();
    let mut inner = vec![];
    inner.extend_from_slice(&[TAG_PUBLIC_KEY_OID, oid_bytes.len() as u8]);
    inner.extend_from_slice(&oid_bytes);
    inner.extend_from_slice(&helpers::encode_ber(
        &[agreement.public_key_tag()],
        peer_public_key,
    ));
    // 0x7F49 is a two-byte constructed tag.
    return helpers::encode_ber(&TAG_PUBLIC_KEY.to_be_bytes(), &inner);
}

/// Pick the best PACEInfo we can actually run.
///
/// Collects why each rejected entry was rejected, so an unsupported document
/// says what it wanted rather than just failing to authenticate.
pub fn select_pace_info(pace_infos: &[&PaceInfo]) -> Result<PaceInfo, PaceError> {
    let mut rejections: Vec<String> = vec![];
    let mut usable: Vec<&PaceInfo> = vec![];

    for pace_info in pace_infos {
        if let Some(reason) = pace_info.algorithm.unsupported_reason() {
            rejections.push(format!("{}: {}", pace_info.algorithm, reason));
            continue;
        }

        // Without a parameter ID the document means explicit domain parameters,
        // carried in a PACEDomainParameterInfo we do not read.
        let parameter_id = match pace_info.parameter_id {
            Some(parameter_id) => parameter_id,
            None => {
                rejections.push(format!(
                    "{}: no standardized domain parameter ID, and explicit domain \
                     parameters are not supported",
                    pace_info.algorithm
                ));
                continue;
            }
        };

        let parameter = match domain::from_parameter_id(parameter_id) {
            Some(parameter) => parameter,
            None => {
                rejections.push(format!(
                    "{}: domain parameter {} is reserved for future use",
                    pace_info.algorithm, parameter_id
                ));
                continue;
            }
        };

        // The key agreement named by the OID and the kind of domain parameter
        // have to agree with each other.
        let consistent = matches!(
            (&parameter, pace_info.algorithm.key_agreement),
            (DomainParameter::Ec(_), KeyAgreement::Ecdh)
                | (DomainParameter::Modp(_), KeyAgreement::Dh)
        );
        if !consistent {
            rejections.push(format!(
                "{}: domain parameter {} is for the other key agreement",
                pace_info.algorithm, parameter
            ));
            continue;
        }

        if let DomainParameter::Ec(curve) = parameter {
            if !curve.allows_mapping(pace_info.algorithm.mapping) {
                rejections.push(format!(
                    "{}: {} cannot be used with this mapping",
                    pace_info.algorithm, curve
                ));
                continue;
            }
        }

        usable.push(*pace_info);
    }

    // ICAO 9303 p11 Appendix J: "If supported by IC and terminal, PACE-CAM
    // should be used". It also proves the chip holds the private key for its
    // Chip Authentication key, which the other mappings do not, so take it
    // whenever the document offers it. Otherwise keep the document's order.
    let selected = usable
        .iter()
        .copied()
        .find(|candidate| candidate.algorithm.mapping == Mapping::ChipAuthentication)
        .or_else(|| usable.first().copied());

    return match selected {
        Some(pace_info) => Ok(pace_info.clone()),
        None => Err(PaceError::NoSupportedAlgorithm(if rejections.is_empty() {
            "the document offered none".to_string()
        } else {
            rejections.join("; ")
        })),
    };
}

/// What a warning status from MSE:Set AT says, or `None` for a status that is not one.
///
/// TR-03110-3 B.14.1 lets a chip answer the selection of a password with a warning
/// and still have selected it: `63CX` when the password has fewer tries left than it
/// started with, and `6283` when it is deactivated. Neither is the chip refusing the
/// algorithm, and a chip that counts failed attempts answers `63CX` to the very next
/// attempt after a mistyped password, which is the attempt most worth letting through.
fn mse_set_at_warning(status_code: u16) -> Option<String> {
    return match status_code {
        0x63C0 => Some("the password is blocked and has to be unblocked first".to_string()),
        0x63C1 => Some(
            "the password is suspended, with one try left once it has been resumed".to_string(),
        ),
        0x63C2..=0x63CF => Some(format!(
            "the password has {} tries left",
            status_code & 0x000F
        )),
        0x6283 => Some("the password is deactivated".to_string()),
        _ => None,
    };
}

/// What PACE established.
#[derive(Debug)]
pub struct Established {
    pub sm: SecureMessaging,
    /// A Chip Authentication check to run once DG14 has been read, when the document used
    /// Chip Authentication Mapping.
    pub proof: ChipAuthenticationProof,
    /// Our ephemeral key and the chip's, compressed, which Terminal Authentication signs.
    pub terminal_key: Vec<u8>,
    pub chip_key: Vec<u8>,
    /// The certification authorities the chip trusts, when it was asked.
    pub authorities: Vec<Vec<u8>>,
}

/// Run PACE and return the session it establishes.
///
/// `authorization` is what a reader that will run Terminal Authentication says about
/// itself, which has the chip name the authorities it trusts.
pub fn do_pace_authentication(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    pace_info: &PaceInfo,
    pace_password: &Password,
    authorization: Option<&[u8]>,
) -> Result<Established, PaceError> {
    let algorithm = pace_info.algorithm;
    let cipher = algorithm.cipher;
    info!("<d>Starting PACE with {}</>", algorithm);

    let parameter_id = pace_info
        .parameter_id
        .ok_or_else(|| PaceError::NoSupportedAlgorithm("no domain parameter ID".to_string()))?;
    let parameter = domain::from_parameter_id(parameter_id).ok_or_else(|| {
        PaceError::NoSupportedAlgorithm(format!("domain parameter {} is unassigned", parameter_id))
    })?;
    info!(
        "<d>Using {} with the {} password</>",
        parameter, pace_password
    );

    let agreement = Agreement::new(&parameter);

    // Step 0: MSE:Set AT selects the protocol, the password and the parameters.
    let mut set_at = |authorization: Option<&[u8]>| {
        let mut apdu = iso7816::apdu_mse_set_at(
            &algorithm.to_oid_bytes(),
            pace_password.reference(),
            Some(parameter_id),
        );
        apdu.data.extend(authorization.unwrap_or_default());
        return apdu.exchange(smartcard, false).map(|(_, status)| status);
    };
    let mut status_code = set_at(authorization)?;
    let accepted = |status_code| {
        status_code == iso7816::StatusCode::Ok as u16 || mse_set_at_warning(status_code).is_some()
    };
    if authorization.is_some() && !accepted(status_code) {
        // PACE works without it, so a chip that does not know it costs nothing.
        warn!(
            "The chip refused the authorization in MSE:Set AT ({:04X}), trying without.",
            status_code
        );
        status_code = set_at(None)?;
    }
    match mse_set_at_warning(status_code) {
        // Selected all the same, so the protocol goes on. If the password really
        // cannot be used, the chip says so at the step that needs it.
        Some(warning) => warn!(
            "MSE:Set AT returned status {:04X}: {}",
            status_code, warning
        ),
        None if status_code == iso7816::StatusCode::Ok as u16 => {}
        None => {
            return Err(PaceError::Protocol(format!(
                "MSE:Set AT returned status {:04X}, the chip likely does not offer {}",
                status_code, algorithm
            )));
        }
    }

    // Step 1: ask for the encrypted nonce and decrypt it with the password key.
    // The Dynamic Authentication Data object is empty for this step.
    let encrypted_nonce = exchange_step(smartcard, vec![], TAG_ENCRYPTED_NONCE, false)?;
    let kpi = pace_password.derive_kpi(cipher);
    if encrypted_nonce.is_empty() || encrypted_nonce.len() % cipher.block_size() != 0 {
        return Err(PaceError::Protocol(format!(
            "The encrypted nonce is {} bytes, which is not a whole number of blocks",
            encrypted_nonce.len()
        )));
    }
    // 4.4.3.3 encrypts the nonce in CBC mode with an all-zero IV, which is not
    // the session's IV rule, so this does not go through SecureMessaging.
    let nonce_s = cbc_decrypt_zero_iv(cipher, &kpi, &encrypted_nonce);
    trace!("nonce s: {:02x?}", nonce_s);

    // Step 2: map the nonce to a fresh generator. Chip Authentication Mapping
    // needs the chip's mapping key again in step 4.
    let mut chip_mapping_public_key: Option<Vec<u8>> = None;
    let mapped_generator = match algorithm.mapping {
        // 4.4.3.3.3: the mapping phase of PACE-CAM is identical to the Generic
        // Mapping's. CAM only differs in what the chip sends back in step 4,
        // which is checked against the mapping key kept here.
        Mapping::Generic | Mapping::ChipAuthentication => {
            let standard_generator = agreement.standard_generator();
            let (mapping_secret, mapping_public) = agreement
                .generate_keypair(&standard_generator)
                .ok_or_else(|| {
                    PaceError::Crypto("Could not generate a mapping key pair.".to_string())
                })?;

            let peer_mapping_public = exchange_step(
                smartcard,
                encode_tlv(TAG_MAPPING_DATA_OUT, mapping_public),
                TAG_MAPPING_DATA_IN,
                false,
            )?;
            if !agreement.validate_peer_key(&peer_mapping_public) {
                return Err(PaceError::Crypto(
                    "The chip's mapping public key is invalid.".to_string(),
                ));
            }
            chip_mapping_public_key = Some(peer_mapping_public.clone());

            agreement
                .map_generic(&nonce_s, &mapping_secret, &peer_mapping_public)
                .ok_or_else(|| {
                    PaceError::Crypto("The generic mapping produced no generator.".to_string())
                })?
        }
        Mapping::Integrated => {
            // The terminal picks the second nonce t, as wide as the cipher's key.
            let mut nonce_t = vec![0u8; cipher.key_length()];
            rand::RngExt::fill(&mut rand::rng(), nonce_t.as_mut_slice());

            // 4.4.5.2.2: the chip's 0x82 in reply to this is empty.
            exchange_step(
                smartcard,
                encode_tlv(TAG_MAPPING_DATA_OUT, nonce_t.clone()),
                TAG_MAPPING_DATA_IN,
                false,
            )?;

            map_integrated(&agreement, cipher, &nonce_s, &nonce_t)?
        }
    };
    trace!("mapped generator: {:02x?}", mapped_generator);

    // Step 3: agree a shared secret over the mapped generator.
    let (ephemeral_secret, ephemeral_public) = agreement
        .generate_keypair(&mapped_generator)
        .ok_or_else(|| {
            PaceError::Crypto("Could not generate an ephemeral key pair.".to_string())
        })?;

    let peer_ephemeral_public = exchange_step(
        smartcard,
        encode_tlv(TAG_EPHEMERAL_PUBLIC_KEY_OUT, ephemeral_public.clone()),
        TAG_EPHEMERAL_PUBLIC_KEY_IN,
        false,
    )?;
    if !agreement.validate_peer_key(&peer_ephemeral_public) {
        return Err(PaceError::Crypto(
            "The chip's ephemeral public key is invalid.".to_string(),
        ));
    }
    // 4.4.1 requires the two ephemeral public keys to differ; a chip echoing
    // ours back would hand an attacker a shared secret they already know.
    // Compared as numbers: a chip may pad its DH key where ours is minimal.
    if dh::minimal(peer_ephemeral_public.clone()) == dh::minimal(ephemeral_public.clone()) {
        return Err(PaceError::Crypto(
            "The chip echoed our own ephemeral public key.".to_string(),
        ));
    }

    let shared_secret = agreement
        .shared_secret(&ephemeral_secret, &peer_ephemeral_public)
        .ok_or_else(|| PaceError::Crypto("The key agreement failed.".to_string()))?;

    let ks_enc = kdf(cipher, &shared_secret, 1);
    let ks_mac = kdf(cipher, &shared_secret, 2);
    trace!("KS.enc: {:02x?}", ks_enc);
    trace!("KS.mac: {:02x?}", ks_mac);

    // PACE always starts its send sequence counter at zero.
    let sm = SecureMessaging::new(cipher, ks_enc, ks_mac);

    // Step 4: exchange and verify the authentication tokens. Each side
    // authenticates the key it received, so this is the last link of the chain.
    let token_ifd = sm.mac_with_internal_padding(&authentication_token_input(
        &algorithm,
        &agreement,
        &peer_ephemeral_public,
    ));
    let expected_token_ic = sm.mac_with_internal_padding(&authentication_token_input(
        &algorithm,
        &agreement,
        &ephemeral_public,
    ));

    let response = exchange_step_objects(
        smartcard,
        encode_tlv(TAG_AUTHENTICATION_TOKEN_OUT, token_ifd),
        true,
    )?;

    let token_ic = response.get(&TAG_AUTHENTICATION_TOKEN_IN).ok_or_else(|| {
        PaceError::Protocol("Response carries no authentication token.".to_string())
    })?;
    if *token_ic != expected_token_ic {
        return Err(PaceError::AuthenticationFailed);
    }

    let chip_authentication_proof = match algorithm.mapping {
        Mapping::ChipAuthentication => read_chip_authentication_proof(
            &sm,
            &parameter,
            response
                .get(&TAG_ENCRYPTED_CHIP_AUTHENTICATION_DATA)
                .map(Vec::as_slice),
            // Recorded during the mapping step above.
            chip_mapping_public_key,
        ),
        _ => ChipAuthenticationProof::NotRequested,
    };

    info!("Successfully authenticated!");
    return Ok(Established {
        sm,
        proof: chip_authentication_proof,
        terminal_key: agreement.compress(&ephemeral_public),
        chip_key: agreement.compress(&peer_ephemeral_public),
        // The newest first, and the one before it if the chip still takes that.
        authorities: [0x87, 0x88]
            .iter()
            .filter_map(|tag| response.get(tag).cloned())
            .collect(),
    });
}

/// Take the chip's half of the Chip Authentication Mapping out of its last answer.
///
/// 4.4.5 requires the Encrypted Chip Authentication Data to be there for CAM. By now
/// both sides have proved they know the password and secure messaging is up, so data
/// that is missing or unreadable is the chip failing to prove itself, not PACE failing.
fn read_chip_authentication_proof(
    sm: &SecureMessaging,
    parameter: &DomainParameter,
    encrypted: Option<&[u8]>,
    chip_mapping_public_key: Option<Vec<u8>>,
) -> ChipAuthenticationProof {
    let unusable = |reason: &str| ChipAuthenticationProof::Unusable(reason.to_string());

    let curve = match parameter {
        DomainParameter::Ec(curve) => *curve,
        // CAM is ECDH-only, and selection already enforced that the OID and the
        // domain parameters agree.
        DomainParameter::Modp(_) => return unusable("it cannot be used with a MODP group"),
    };
    let Some(chip_mapping_public_key) = chip_mapping_public_key else {
        return unusable("the chip sent no mapping public key");
    };
    let Some(encrypted) = encrypted else {
        return unusable("the chip sent no Encrypted Chip Authentication Data");
    };
    debug!(
        "A.IC (encrypted chip authentication data): {:02x?}",
        encrypted
    );
    let Some(chip_authentication_data) = sm.decrypt_chip_authentication_data(encrypted) else {
        return unusable("the Chip Authentication Data the chip sent could not be decrypted");
    };
    return ChipAuthenticationProof::Pending(PendingChipAuthentication {
        curve,
        chip_authentication_data,
        chip_mapping_public_key,
    });
}

/// The Integrated Mapping, for whichever key agreement is in use.
fn map_integrated(
    agreement: &Agreement,
    cipher: SmAlgorithm,
    nonce_s: &[u8],
    nonce_t: &[u8],
) -> Result<Vec<u8>, PaceError> {
    // The PRF's first round encrypts s under t, and its output, as long as s,
    // keys the next round (4.4.3.3.2). A nonce shorter than the cipher's key
    // leaves that round without a key; the chip has sent something no
    // compliant chip would.
    if nonce_s.len() < cipher.key_length() {
        return Err(PaceError::Protocol(format!(
            "The nonce is {} bytes, shorter than the {} byte key Integrated \
                 Mapping derives from it",
            nonce_s.len(),
            cipher.key_length()
        )));
    }
    return match agreement {
        Agreement::Ec { ops, curve } => {
            let parameters = curve.parameters();
            let field_element =
                mapping::pseudo_random_in_field(cipher, nonce_s, nonce_t, parameters.p);
            let (x, y) = mapping::point_encoding(parameters, &field_element)
                .ok_or_else(|| PaceError::Crypto("The point encoding failed.".to_string()))?;
            ops.point_from_coordinates(&x, &y).ok_or_else(|| {
                PaceError::Crypto("The point encoding produced an off-curve point.".to_string())
            })
        }
        Agreement::Dh(group) => {
            let field_element =
                mapping::pseudo_random_in_field(cipher, nonce_s, nonce_t, group.prime());
            group.map_integrated(&field_element).ok_or_else(|| {
                PaceError::Crypto("The integrated mapping produced no generator.".to_string())
            })
        }
    };
}

/// The chip's side of PACE, for tests.
#[cfg(test)]
pub(crate) mod software_chip {
    use super::*;

    /// Runs PACE over the parameters it is asked for.
    pub struct SoftwareChip {
        can: &'static str,
        pub algorithm: PaceAlgorithm,
        /// Answer with a token made with other keys.
        pub wrong: bool,
        nonce_s: Vec<u8>,
        agreement: Option<Agreement>,
        generator: Vec<u8>,
        /// The keys, the terminal's public key and the chip's.
        session: Option<(SecureMessaging, Vec<u8>, Vec<u8>)>,
        /// Whether the terminal's token was right, which is where the session starts.
        pub finished: bool,
    }

    impl SoftwareChip {
        pub fn new(can: &'static str, algorithm: PaceAlgorithm) -> SoftwareChip {
            return SoftwareChip {
                can,
                algorithm,
                wrong: false,
                nonce_s: vec![0xE7; algorithm.cipher.key_length().next_multiple_of(16)],
                agreement: None,
                generator: vec![],
                session: None,
                finished: false,
            };
        }

        /// The session PACE set up, and the chip's key, compressed.
        pub fn take_session(&mut self) -> (SecureMessaging, Vec<u8>) {
            let (sm, _, chip_public) = self.session.take().unwrap();
            let compressed = self.agreement.as_ref().unwrap().compress(&chip_public);
            return (sm, compressed);
        }

        /// Carry out one command. The answer still needs its 7C around it.
        pub fn execute(&mut self, header: &[u8], data: &[u8]) -> Vec<u8> {
            let algorithm = self.algorithm;
            let cipher = algorithm.cipher;
            if header[1] == 0x22 {
                for tlv in helpers::parse_tlvs(data) {
                    if helpers::get_tlv_tag(&tlv) == 0x84 {
                        let id = helpers::get_tlv_value_bytes(&tlv)[0];
                        self.agreement = Some(Agreement::new(
                            &domain::from_parameter_id(id.into()).unwrap(),
                        ));
                    }
                }
                return vec![];
            }
            let agreement: &Agreement = self.agreement.as_ref().unwrap();
            let outer = ber::Tlv::parse(data).0.unwrap();
            let Some(request) = helpers::get_tlv_constructed_value(&outer).first().cloned() else {
                let kpi = Password::Can(self.can.to_string()).derive_kpi(cipher);
                let encrypted = mapping::cbc_encrypt(cipher, &kpi, &self.nonce_s);
                return encode_tlv(TAG_ENCRYPTED_NONCE, encrypted);
            };
            let received = helpers::get_tlv_value_bytes(&request);
            return match helpers::get_tlv_tag(&request) {
                TAG_MAPPING_DATA_OUT if algorithm.mapping == Mapping::Integrated => {
                    self.generator =
                        map_integrated(agreement, cipher, &self.nonce_s, &received).unwrap();
                    encode_tlv(TAG_MAPPING_DATA_IN, vec![])
                }
                TAG_MAPPING_DATA_OUT => {
                    let (secret, public) = agreement
                        .generate_keypair(&agreement.standard_generator())
                        .unwrap();
                    self.generator = agreement
                        .map_generic(&self.nonce_s, &secret, &received)
                        .unwrap();
                    encode_tlv(TAG_MAPPING_DATA_IN, public)
                }
                TAG_EPHEMERAL_PUBLIC_KEY_OUT => {
                    let (secret, public) = agreement.generate_keypair(&self.generator).unwrap();
                    let shared = agreement.shared_secret(&secret, &received).unwrap();
                    let sm = SecureMessaging::new(
                        cipher,
                        kdf(cipher, &shared, 1),
                        kdf(cipher, &shared, if self.wrong { 1 } else { 2 }),
                    );
                    self.session = Some((sm, received, public.clone()));
                    encode_tlv(TAG_EPHEMERAL_PUBLIC_KEY_IN, public)
                }
                TAG_AUTHENTICATION_TOKEN_OUT => {
                    let (sm, terminal_public, chip_public) = self.session.as_ref().unwrap();
                    let token = |key: &[u8]| {
                        sm.mac_with_internal_padding(&authentication_token_input(
                            &algorithm, agreement, key,
                        ))
                    };
                    assert!(self.wrong || received == token(chip_public));
                    self.finished = true;
                    encode_tlv(TAG_AUTHENTICATION_TOKEN_IN, token(terminal_public))
                }
                tag => panic!("Unexpected object {:02X}", tag),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    fn pace_info(mapping_arc: u8, cipher_arc: u8, parameter_id: Option<u64>) -> PaceInfo {
        let oid = vec![
            0x04,
            0x00,
            0x7F,
            0x00,
            0x07,
            0x02,
            0x02,
            0x04,
            mapping_arc,
            cipher_arc,
        ];
        return PaceInfo {
            algorithm: PaceAlgorithm::from_oid_bytes(&oid).unwrap(),
            version: 2,
            parameter_id,
        };
    }

    fn brainpool_agreement() -> Agreement {
        return Agreement::Ec {
            ops: ecdh::ops_for(EcCurve::BrainpoolP256r1),
            curve: EcCurve::BrainpoolP256r1,
        };
    }

    fn point(x: &str, y: &str) -> Vec<u8> {
        return vec![vec![0x04], hex(x), hex(y)].concat();
    }

    /// ICAO 9303 p11 Appendix G.1 quotes the token input data in full.
    #[test]
    fn authentication_token_input_matches_worked_example() {
        let algorithm = pace_info(0x02, 0x02, Some(13)).algorithm;
        let chip_public = point(
            "9E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB",
            "7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094",
        );

        assert_eq!(
            authentication_token_input(&algorithm, &brainpool_agreement(), &chip_public),
            hex(
                "7F494F060A04007F000702020402028641049E880F842905B8B3181F7AF7CAA9
                 F0EFB743847F44A306D2D28C1D9EC65DF6DB7764B22277A2EDDC3C265A9F018F
                 9CB852E111B768B326904B59A0193776F094"
            )
        );
    }

    /// A DH key is MACed in its minimal form however the chip chose to send it.
    #[test]
    fn a_padded_dh_key_gives_the_same_token_input_as_a_minimal_one() {
        let algorithm = pace_info(0x01, 0x02, Some(0)).algorithm;
        let agreement = Agreement::Dh(dh::DhGroupOps::new(
            match domain::from_parameter_id(0).unwrap() {
                DomainParameter::Modp(group) => group,
                other => panic!("expected a MODP group, got {}", other),
            },
        ));
        let minimal = hex("23FB3749EA030D2A25B278D2A562047A");
        let padded = vec![vec![0x00, 0x00], minimal.clone()].concat();

        let from_minimal = authentication_token_input(&algorithm, &agreement, &minimal);
        assert_eq!(
            authentication_token_input(&algorithm, &agreement, &padded),
            from_minimal
        );
        // 7F49, its length, the OID object, then tag 0x84 with the sixteen bytes.
        assert_eq!(from_minimal[15..17], [0x84, 0x10]);
    }

    /// And the tokens themselves, under the session keys the example derives.
    #[test]
    fn generic_mapping_tokens_match_worked_example() {
        let algorithm = pace_info(0x02, 0x02, Some(13)).algorithm;
        let agreement = brainpool_agreement();

        let shared_secret = hex("28768D20701247DAE81804C9E780EDE582A9996DB4A315020B2733197DB84925");
        let ks_enc = kdf(SmAlgorithm::Aes128, &shared_secret, 1);
        let ks_mac = kdf(SmAlgorithm::Aes128, &shared_secret, 2);
        assert_eq!(ks_enc, hex("F5F0E35C0D7161EE6724EE513A0D9A7F"));
        assert_eq!(ks_mac, hex("FE251C7858B356B24514B3BD5F4297D1"));

        let sm = SecureMessaging::new(SmAlgorithm::Aes128, ks_enc, ks_mac);

        let chip_public = point(
            "9E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB",
            "7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094",
        );
        let terminal_public = point(
            "2DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C",
            "3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB36462",
        );

        // T.IFD authenticates the chip's key, T.IC authenticates ours.
        assert_eq!(
            sm.mac_with_internal_padding(&authentication_token_input(
                &algorithm,
                &agreement,
                &chip_public
            )),
            hex("C2B0BD78D94BA866")
        );
        assert_eq!(
            sm.mac_with_internal_padding(&authentication_token_input(
                &algorithm,
                &agreement,
                &terminal_public
            )),
            hex("3ABB9674BCE93C08")
        );
    }

    /// ICAO 9303 p11 Appendix H.1's tokens, which carry the Integrated Mapping
    /// OID and so differ inside the token input.
    #[test]
    fn integrated_mapping_tokens_match_worked_example() {
        let algorithm = pace_info(0x04, 0x02, Some(13)).algorithm;
        let agreement = brainpool_agreement();

        let shared_secret = hex("4F150FDE1D4F0E38E95017B891BAE17133A0DF45B0D3E18B60BA7BEAFDC2C713");
        let ks_enc = kdf(SmAlgorithm::Aes128, &shared_secret, 1);
        let ks_mac = kdf(SmAlgorithm::Aes128, &shared_secret, 2);
        assert_eq!(ks_enc, hex("0D3FEB33251A6370893D62AE8DAAF51B"));
        assert_eq!(ks_mac, hex("B01E89E3D9E8719E586B50B4A7506E0B"));

        let sm = SecureMessaging::new(SmAlgorithm::Aes128, ks_enc, ks_mac);

        let chip_public = point(
            "67F78E5F7F7686082B293E8D087E056916D0F74BC01A5F8957D0DE45691E51E8",
            "932B69A962B52A0985AD2C0A271EE6A13A8ADDDCD1A3A994B9DED257F4D22753",
        );
        let terminal_public = point(
            "89CBA23FFE96AA18D824627C3E934E54A9FD0B87A95D1471DC1C0ABFDCD640D4",
            "6755DE9B7B778280B6BEBD57439ADFEB0E21FD4ED6DF42578C13418A59B34C37",
        );

        assert_eq!(
            sm.mac_with_internal_padding(&authentication_token_input(
                &algorithm,
                &agreement,
                &chip_public
            )),
            hex("450F02B86F6A0909")
        );
        assert_eq!(
            sm.mac_with_internal_padding(&authentication_token_input(
                &algorithm,
                &agreement,
                &terminal_public
            )),
            hex("75D4D96E8D5B0308")
        );
    }

    /// ICAO 9303 p11 Appendix I, the Chip Authentication step.
    ///
    /// Every value here is quoted by the appendix, so this exercises the whole
    /// CAM check: decrypt the chip's data under the session key, then confirm
    /// it maps the static key onto the mapping key.
    fn worked_example_chip_authentication() -> (PendingChipAuthentication, Vec<u8>) {
        let pending = PendingChipAuthentication {
            curve: EcCurve::BrainpoolP256r1,
            chip_authentication_data: hex(
                "85DC3FA93D0952BFA82F5FD189EE75BD82F11D1F0B8ED4BF5319AC9B53C426B3",
            ),
            chip_mapping_public_key: point(
                "A234236AA9B9621E8EFB73B5245C0E09D2576E5277183C1208BDD55280CAE8B3",
                "04F365713A356E65A451E165ECC9AC0AC46E3771342C8FE5AEDD092685338E23",
            ),
        };
        let static_public_key = point(
            "1872709494399E7470A6431BE25E83EEE24FEA568C2ED28DB48E05DB3A610DC8",
            "84D256A40E35EFCB59BF6753D3A489D28C7A4D973C2DA138A6E7A4A08F68E16F",
        );
        return (pending, static_public_key);
    }

    #[test]
    fn chip_authentication_verifies_worked_example() {
        let (pending, static_public_key) = worked_example_chip_authentication();
        assert!(pending.verify(&static_public_key));
    }

    /// A different key, or a tampered one, must not pass.
    #[test]
    fn chip_authentication_rejects_the_wrong_key() {
        let (pending, static_public_key) = worked_example_chip_authentication();

        // Another valid point on the same curve, from Appendix G.1.
        let unrelated = point(
            "824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F57",
            "30D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C54",
        );
        assert!(!pending.verify(&unrelated));

        // A point that isn't on the curve at all.
        let mut off_curve = static_public_key.clone();
        let last = off_curve.len() - 1;
        off_curve[last] ^= 0x01;
        assert!(!pending.verify(&off_curve));

        // Garbage.
        assert!(!pending.verify(&[]));
        assert!(!pending.verify(&[0x04, 0x00]));
    }

    /// The full path: the encrypted blob the chip sent, decrypted under the
    /// session key from the appendix, must verify.
    #[test]
    fn chip_authentication_end_to_end_from_encrypted_data() {
        let ks_enc = hex("0A9DA4DB03BDDE39FC5202BC44B2E89E");
        let sm = SecureMessaging::new(SmAlgorithm::Aes128, ks_enc, vec![0x11u8; 16]);
        let encrypted = hex(
            "1EEA964DAAE372AC990E3EFDE6333353BFC89A6704D93DA8798CF77F5B7A54BD
             10CBA372B42BE0B9B5F28AA8DE2F4F92",
        );

        let pending = PendingChipAuthentication {
            curve: EcCurve::BrainpoolP256r1,
            chip_authentication_data: sm.decrypt_chip_authentication_data(&encrypted).unwrap(),
            chip_mapping_public_key: point(
                "A234236AA9B9621E8EFB73B5245C0E09D2576E5277183C1208BDD55280CAE8B3",
                "04F365713A356E65A451E165ECC9AC0AC46E3771342C8FE5AEDD092685338E23",
            ),
        };
        let static_public_key = point(
            "1872709494399E7470A6431BE25E83EEE24FEA568C2ED28DB48E05DB3A610DC8",
            "84D256A40E35EFCB59BF6753D3A489D28C7A4D973C2DA138A6E7A4A08F68E16F",
        );
        assert!(pending.verify(&static_public_key));
    }

    /// PACE itself has succeeded by the time the chip's proof is read, so a proof that
    /// is missing or unreadable must not come back as a failure of PACE.
    #[test]
    fn a_chip_authentication_proof_that_cannot_be_used_is_not_an_error() {
        let ks_enc = hex("0A9DA4DB03BDDE39FC5202BC44B2E89E");
        let sm = SecureMessaging::new(SmAlgorithm::Aes128, ks_enc, vec![0x11u8; 16]);
        let parameter = DomainParameter::Ec(EcCurve::BrainpoolP256r1);
        let (pending, static_public_key) = worked_example_chip_authentication();
        let mapping_key = Some(pending.chip_mapping_public_key);
        let encrypted = hex(
            "1EEA964DAAE372AC990E3EFDE6333353BFC89A6704D93DA8798CF77F5B7A54BD
             10CBA372B42BE0B9B5F28AA8DE2F4F92",
        );

        match read_chip_authentication_proof(&sm, &parameter, Some(&encrypted), mapping_key.clone())
        {
            ChipAuthenticationProof::Pending(pending) => {
                assert!(pending.verify(&static_public_key))
            }
            other => panic!("expected a proof to check, got {:?}", other),
        }
        for unusable in [None, Some(&encrypted[..15]), Some(&encrypted[..16])] {
            let proof =
                read_chip_authentication_proof(&sm, &parameter, unusable, mapping_key.clone());
            assert!(
                matches!(proof, ChipAuthenticationProof::Unusable(_)),
                "{:02x?} gave {:?}",
                unusable,
                proof
            );
        }
    }

    /// Appendix I's authentication tokens, which use the CAM OID.
    #[test]
    fn chip_authentication_mapping_tokens_match_worked_example() {
        let algorithm = pace_info(0x06, 0x02, Some(13)).algorithm;
        let agreement = brainpool_agreement();

        let shared_secret = hex("67950559D0C06B4D4B86972D14460837461087F8419FDBC36AAF6CEAAC462832");
        let ks_enc = kdf(SmAlgorithm::Aes128, &shared_secret, 1);
        let ks_mac = kdf(SmAlgorithm::Aes128, &shared_secret, 2);
        assert_eq!(ks_enc, hex("0A9DA4DB03BDDE39FC5202BC44B2E89E"));
        assert_eq!(ks_mac, hex("4B1C06491ED5140CA2B537D344C6C0B1"));

        let sm = SecureMessaging::new(SmAlgorithm::Aes128, ks_enc, ks_mac);
        let chip_public = point(
            "02AD566F3C6EC7F9324509AD50A51FA52030782A4968FCFEDF737DAEA9933331",
            "11C3B9B4C2287789BD137E7F8AA882E2A3C633CCD6ECC2C63C57AD401A09C2E1",
        );
        let terminal_public = point(
            "446C934084D9DAB863944F219520076C29EE3F7AE6722B11FF319EC1C7728F95",
            "5483400BFF60BF0C5929270009277DC2A515E12575010AD9BA916CF1BF86FEFC",
        );

        assert_eq!(
            sm.mac_with_internal_padding(&authentication_token_input(
                &algorithm,
                &agreement,
                &chip_public
            )),
            hex("E86BD06018A1CD3B")
        );
        assert_eq!(
            sm.mac_with_internal_padding(&authentication_token_input(
                &algorithm,
                &agreement,
                &terminal_public
            )),
            hex("8596CF055C67C1A3")
        );
    }

    /// MSE:Set AT must serialize exactly as Appendix G.1 shows it.
    #[test]
    fn mse_set_at_matches_worked_example() {
        // The example sends no 0x84, the document offering one parameter set.
        let apdu = iso7816::apdu_mse_set_at(
            &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02],
            0x01,
            None,
        );
        assert_eq!(
            apdu.serialize(),
            hex("0022C1A40F800A04007F00070202040202830101")
        );
    }

    /// With ambiguous domain parameters the 0x84 object has to appear.
    #[test]
    fn mse_set_at_carries_the_parameter_id_when_given() {
        let apdu = iso7816::apdu_mse_set_at(
            &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02],
            0x02,
            Some(13),
        );
        assert_eq!(
            apdu.serialize(),
            hex("0022C1A412800A04007F0007020204020283010284010D")
        );
    }

    /// The first GENERAL AUTHENTICATE carries an empty 0x7C and chains.
    #[test]
    fn first_general_authenticate_matches_worked_example() {
        let apdu = iso7816::apdu_general_authenticate(vec![], false);
        assert_eq!(apdu.serialize(), hex("10860000027C0000"));
    }

    /// The mapping step of Appendix G.1, which exercises the 0x81 object and
    /// the short-form lengths around a 65-byte point.
    #[test]
    fn mapping_general_authenticate_matches_worked_example() {
        let mapping_public = point(
            "7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E",
            "544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D",
        );
        let apdu = iso7816::apdu_general_authenticate(
            encode_tlv(TAG_MAPPING_DATA_OUT, mapping_public.clone()),
            false,
        );
        // 10 86 00 00 45 | 7C 43 | 81 41 <point> | 00
        let expected = vec![hex("10860000457C438141"), mapping_public, hex("00")].concat();
        assert_eq!(apdu.serialize(), expected);
    }

    /// A 2048-bit DH public key pushes the command past 255 bytes, which forces
    /// the extended length encoding.
    #[test]
    fn large_dh_keys_use_extended_lengths() {
        let public_key = vec![0xABu8; 256];
        let apdu = iso7816::apdu_general_authenticate(
            encode_tlv(TAG_EPHEMERAL_PUBLIC_KEY_OUT, public_key),
            false,
        );
        let serialized = apdu.serialize();

        // 0x83 wraps 256 bytes as 83 82 01 00 <256>, so 260 bytes, and 0x7C
        // wraps that as 7C 82 01 04 <260>, so a 264-byte data field.
        assert_eq!(serialized[..4], hex("10860000")[..]);
        // Extended Lc, big-endian: 264 is 0x0108.
        assert_eq!(serialized[4..7], hex("000108")[..]);
        // The trailing Le is two bytes once Lc has marked the command extended. It asks
        // for the most there can be, as the chip's own key does not fit in 256.
        assert_eq!(serialized[serialized.len() - 2..], hex("0000")[..]);
        assert_eq!(serialized.len(), 4 + 3 + 264 + 2);
    }

    /// The last one drops the chaining bit, as in the token exchange.
    #[test]
    fn last_general_authenticate_matches_worked_example() {
        let apdu = iso7816::apdu_general_authenticate(
            encode_tlv(TAG_AUTHENTICATION_TOKEN_OUT, hex("C2B0BD78D94BA866")),
            true,
        );
        assert_eq!(
            apdu.serialize(),
            hex("008600000C7C0A8508C2B0BD78D94BA86600")
        );
    }

    /// `wrong` answers with a token made with other keys.
    ///
    /// Like a real one it never sends more than Le allows, and says 6700 instead.
    fn software_chip(
        can: &'static str,
        algorithm: PaceAlgorithm,
        wrong: bool,
    ) -> Box<dyn Smartcard> {
        let mut chip = software_chip::SoftwareChip::new(can, algorithm);
        chip.wrong = wrong;
        return Box::new(crate::smartcard_abstractions::CallbackSmartcard::new(
            move |apdu: &[u8]| {
                let (header, data, le) = crate::test_document::parse_apdu(apdu);
                let mut answer = chip.execute(&header, &data);
                if header[1] == 0x86 {
                    answer = helpers::encode_ber(&[0x7C], &answer);
                }
                if answer.len() > le {
                    return Some(vec![0x67, 0x00]);
                }
                return Some([answer, vec![0x90, 0x00]].concat());
            },
        ));
    }

    /// The standardized parameters, from both ends of the exchange.
    const EVERY_PARAMETER_ID: [u64; 14] = [0, 1, 2, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18];

    #[test]
    fn pace_runs_over_every_parameter_set() {
        // A thread for each, as the 2048-bit groups are slow without optimization.
        std::thread::scope(|scope| {
            for parameter_id in EVERY_PARAMETER_ID {
                let dh = parameter_id < 8;
                for mapping_arc in if dh { [0x01, 0x03] } else { [0x02, 0x04] } {
                    scope.spawn(move || pace_runs_with_every_cipher(parameter_id, mapping_arc));
                }
            }
        });
    }

    /// Every cipher, since the nonce's width goes with it and has to be brought down to
    /// the smaller groups' order.
    fn pace_runs_with_every_cipher(parameter_id: u64, mapping_arc: u8) {
        for cipher_arc in 1..=4 {
            let info = pace_info(mapping_arc, cipher_arc, Some(parameter_id));
            if select_pace_info(&[&info]).is_err() {
                // The one pair the standard rules out.
                assert_eq!((parameter_id, mapping_arc), (10, 0x04));
                continue;
            }
            let run = |wrong| {
                let mut chip = software_chip("123456", info.algorithm, wrong);
                let password = Password::Can("123456".to_string());
                return do_pace_authentication(&mut chip, &info, &password, None).map(|_| ());
            };
            let result = run(false);
            assert!(
                result.is_ok(),
                "{} with {}: {:?}",
                info.algorithm,
                parameter_id,
                result
            );
            if cipher_arc == 2 {
                assert!(matches!(run(true), Err(PaceError::AuthenticationFailed)));
            }
        }
    }

    /// A chip that stops answering mid-PACE comes back as an exchange error, which
    /// the session tells apart from a wrong password.
    #[test]
    fn a_chip_that_stops_answering_is_an_exchange_error() {
        let mut smartcard: Box<dyn Smartcard> = Box::new(
            crate::smartcard_abstractions::CallbackSmartcard::new(|_| None),
        );
        let result = do_pace_authentication(
            &mut smartcard,
            &pace_info(0x02, 0x02, Some(13)),
            &Password::Can("123456".to_string()),
            None,
        );
        assert!(matches!(
            result,
            Err(PaceError::Exchange(iso7816::ExchangeError::NoResponse))
        ));
    }

    /// The case from issue 16: MSE:Set AT goes through, then every GENERAL
    /// AUTHENTICATE is answered 6C00. PACE has to give up so BAC can be tried, rather
    /// than resending the first step forever.
    #[test]
    fn a_chip_that_always_answers_6c_ends_pace() {
        let mut sent = 0;
        let mut smartcard: Box<dyn Smartcard> = Box::new(
            crate::smartcard_abstractions::CallbackSmartcard::new(|apdu: &[u8]| {
                sent += 1;
                return match apdu[1] {
                    0x22 => Some(vec![0x90, 0x00]),
                    _ => Some(vec![0x6C, 0x00]),
                };
            }),
        );
        let result = do_pace_authentication(
            &mut smartcard,
            &pace_info(0x02, 0x02, Some(13)),
            &Password::Can("123456".to_string()),
            None,
        );
        drop(smartcard);
        assert!(matches!(result, Err(PaceError::Protocol(_))));
        // MSE:Set AT, then the first GENERAL AUTHENTICATE and its one resend.
        assert_eq!(sent, 3);
    }

    /// A chip that counts failed attempts answers the next MSE:Set AT with 63CX. The
    /// password is selected all the same, so PACE has to go on to GENERAL AUTHENTICATE
    /// rather than conclude the chip lacks the algorithm.
    #[test]
    fn a_warning_from_mse_set_at_does_not_end_pace() {
        for warning in [[0x63, 0xC2], [0x63, 0xC1], [0x62, 0x83]] {
            let mut general_authenticates = 0;
            let mut smartcard: Box<dyn Smartcard> = Box::new(
                crate::smartcard_abstractions::CallbackSmartcard::new(|apdu: &[u8]| {
                    return match apdu[1] {
                        0x22 => Some(warning.to_vec()),
                        _ => {
                            general_authenticates += 1;
                            None
                        }
                    };
                }),
            );
            let result = do_pace_authentication(
                &mut smartcard,
                &pace_info(0x02, 0x02, Some(13)),
                &Password::Can("123456".to_string()),
                None,
            );
            drop(smartcard);
            assert!(matches!(result, Err(PaceError::Exchange(_))));
            assert_eq!(general_authenticates, 1);
        }
    }

    /// Anything else that is not 9000 is still the chip turning the selection down.
    #[test]
    fn an_error_from_mse_set_at_still_ends_pace() {
        assert_eq!(mse_set_at_warning(0x9000), None);
        assert_eq!(mse_set_at_warning(0x6A80), None);
        assert_eq!(mse_set_at_warning(0x6A88), None);
        assert_eq!(mse_set_at_warning(0x6300), None);
        assert!(mse_set_at_warning(0x63C3).unwrap().contains("3 tries"));
    }

    /// Selection skips what we cannot run and takes the first usable entry.
    #[test]
    fn selects_a_supported_variant() {
        // A parameter ID nobody has assigned, so the second entry wins.
        let unassigned = pace_info(0x02, 0x02, Some(5));
        let generic = pace_info(0x02, 0x02, Some(13));
        let selected = select_pace_info(&[&unassigned, &generic]).unwrap();
        assert_eq!(selected.algorithm.mapping, Mapping::Generic);
        assert_eq!(selected.parameter_id, Some(13));
    }

    /// Chip Authentication Mapping is implemented, so it is selectable rather
    /// than skipped.
    #[test]
    fn selects_chip_authentication_mapping() {
        let cam = pace_info(0x06, 0x02, Some(13));
        let selected = select_pace_info(&[&cam]).unwrap();
        assert_eq!(selected.algorithm.mapping, Mapping::ChipAuthentication);
    }

    /// ICAO 9303 p11 Appendix J says PACE-CAM should be used when both sides
    /// support it, and it proves more than the other mappings do, so it wins
    /// even when the document lists it second.
    ///
    /// This is the order a real Reiseausweis für Ausländer lists them in.
    #[test]
    fn prefers_chip_authentication_mapping_over_generic() {
        let generic = pace_info(0x02, 0x02, Some(13));
        let cam = pace_info(0x06, 0x02, Some(13));
        let selected = select_pace_info(&[&generic, &cam]).unwrap();
        assert_eq!(selected.algorithm.mapping, Mapping::ChipAuthentication);
    }

    /// But a document that offers no CAM still gets its own first choice.
    #[test]
    fn keeps_document_order_without_chip_authentication_mapping() {
        let generic = pace_info(0x02, 0x02, Some(13));
        let integrated = pace_info(0x04, 0x02, Some(13));
        let selected = select_pace_info(&[&generic, &integrated]).unwrap();
        assert_eq!(selected.algorithm.mapping, Mapping::Generic);

        let selected = select_pace_info(&[&integrated, &generic]).unwrap();
        assert_eq!(selected.algorithm.mapping, Mapping::Integrated);
    }

    /// A CAM entry we cannot run must not shadow one we can.
    #[test]
    fn skips_an_unusable_chip_authentication_mapping_entry() {
        // CAM with a parameter ID nobody has assigned.
        let unusable_cam = pace_info(0x06, 0x02, Some(5));
        let generic = pace_info(0x02, 0x02, Some(13));
        let selected = select_pace_info(&[&unusable_cam, &generic]).unwrap();
        assert_eq!(selected.algorithm.mapping, Mapping::Generic);
        assert_eq!(selected.parameter_id, Some(13));
    }

    /// A document offering only variants we lack must say what it wanted.
    #[test]
    fn rejects_a_document_with_only_unsupported_variants() {
        // The one curve and mapping the standard does not allow together.
        let barred = pace_info(0x04, 0x02, Some(10));
        // A parameter ID the standard reserves.
        let reserved = pace_info(0x02, 0x02, Some(5));
        let error = select_pace_info(&[&barred, &reserved]).unwrap_err();
        let message = format!("{}", error);
        assert!(message.contains("NIST P-224"), "{}", message);
        assert!(message.contains("reserved for future use"), "{}", message);
    }

    /// An ECDH OID paired with a MODP group is nonsense and must be caught.
    #[test]
    fn rejects_mismatched_key_agreement_and_parameters() {
        let mismatched = pace_info(0x02, 0x02, Some(0));
        let error = select_pace_info(&[&mismatched]).unwrap_err();
        assert!(format!("{}", error).contains("other key agreement"));
    }

    /// NIST P-224 cannot be used with the Integrated Mapping.
    #[test]
    fn a_nonce_shorter_than_the_key_is_refused_not_a_panic() {
        let agreement = Agreement::Dh(dh::DhGroupOps::new(&domain::MODP_1024_160));
        for cipher in [SmAlgorithm::Aes192, SmAlgorithm::Aes256] {
            let result = map_integrated(&agreement, cipher, &[0x42u8; 16], &[0x24u8; 32]);
            assert!(
                matches!(result, Err(PaceError::Protocol(_))),
                "{:?}",
                cipher
            );
        }
    }

    #[test]
    fn rejects_nist_p224_with_integrated_mapping() {
        let barred = pace_info(0x04, 0x02, Some(10));
        assert!(select_pace_info(&[&barred]).is_err());
        // It is only barred for that mapping.
        assert!(select_pace_info(&[&pace_info(0x02, 0x02, Some(10))]).is_ok());
    }

    #[test]
    fn rejects_a_missing_parameter_id() {
        let no_parameters = pace_info(0x02, 0x02, None);
        let error = select_pace_info(&[&no_parameters]).unwrap_err();
        assert!(format!("{}", error).contains("domain parameter"));
    }

    #[test]
    fn rejects_an_empty_document() {
        assert!(select_pace_info(&[]).is_err());
    }

    /// DH public keys go under tag 0x84 in the token, ECDH points under 0x86.
    #[test]
    fn public_key_tags_differ_by_key_agreement() {
        assert_eq!(brainpool_agreement().public_key_tag(), TAG_PUBLIC_KEY_POINT);
        assert_eq!(
            Agreement::Dh(dh::DhGroupOps::new(&domain::MODP_1024_160)).public_key_tag(),
            TAG_PUBLIC_KEY_INTEGER
        );
    }
}
