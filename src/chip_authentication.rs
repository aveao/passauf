//! Chip Authentication on its own, outside PACE (ICAO 9303 p11 section 6.2)
//!
//! An ephemeral-static key agreement: we send the chip a fresh public key, both sides
//! derive new session keys from it and the chip's static key in DG14, and secure
//! messaging starts over with them. A chip that answers under the new keys holds the
//! private key, which one that only copied another's files does not.
//!
//! PACE with Chip Authentication Mapping proves the same thing, so this is for documents
//! without it.

use simplelog::{debug, trace, warn};

use crate::helpers;
use crate::iso7816::{self, ExchangeError};
use crate::pace::domain::{DomainParameter, EcCurve};
use crate::pace::oids::KeyAgreement;
use crate::pace::{dh, Agreement};
use crate::secure_messaging::{kdf, SecureMessaging, SmAlgorithm};
use crate::smartcard_abstractions::Smartcard;
use crate::types::{
    self,
    ef_cardaccess::{
        ChipAuthenticationPublicKeyInfo, DhParameters, SecurityInfo, SecurityInfoContent,
    },
};

/// id-CA, `0.4.0.127.0.7.2.2.3`. The key agreement and the cipher each add an arc.
const OID_PREFIX: [u8; 8] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03];
const ARC_DH: u8 = 0x01;
const ARC_ECDH: u8 = 0x02;

/// What a key is on.
#[derive(Debug, Clone, PartialEq)]
pub enum Group {
    Ec(EcCurve),
    Dh(DhParameters),
}

impl Group {
    /// The operations over the group, or why there are none.
    pub fn agreement(&self) -> Result<Agreement, String> {
        return match self {
            Group::Ec(curve) => Agreement::new(&DomainParameter::Ec(*curve)).ok_or_else(|| {
                format!("its key is on {}, which passauf does not implement", curve)
            }),
            Group::Dh(parameters) => dh::DhGroupOps::from_parameters(parameters).map(Agreement::Dh),
        };
    }
}

impl std::fmt::Display for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        return match self {
            Group::Ec(curve) => write!(f, "{}", curve),
            Group::Dh(parameters) => {
                write!(f, "{}-bit MODP group", parameters.modulus_bits())
            }
        };
    }
}

/// One key and cipher to run Chip Authentication with.
#[derive(Debug, Clone, PartialEq)]
pub struct Variant {
    pub group: Group,
    pub cipher: SmAlgorithm,
    /// The chip's static public key: a SEC1 encoded point, or a DH public value.
    public_key: Vec<u8>,
    /// Which of the chip's keys this is, when the document numbers them.
    key_id: Option<u64>,
}

/// What a document's DG14 makes possible.
#[derive(Debug, Clone, PartialEq)]
pub enum Offer {
    /// DG14 has no key for Chip Authentication.
    None,
    /// The document supports it, but only in ways passauf does not, for this reason.
    Unsupported(String),
    Usable(Variant),
}

/// Why Chip Authentication did not succeed.
#[derive(Debug)]
pub enum Failure {
    /// The chip took part, and then did not answer under the keys it would share with
    /// us if it held the private key. The session is gone.
    NotProven(String),
    /// The chip declined to run the protocol. The session it was asked over is still up.
    Refused(u16),
    /// The exchange broke down in a way that says nothing about the chip's key. The
    /// session is gone.
    Interrupted(ExchangeError),
}

impl Variant {
    /// The DER value bytes of the protocol's object identifier.
    fn oid(&self) -> Vec<u8> {
        let cipher_arc = match self.cipher {
            SmAlgorithm::Tdes => 0x01,
            SmAlgorithm::Aes128 => 0x02,
            SmAlgorithm::Aes192 => 0x03,
            SmAlgorithm::Aes256 => 0x04,
        };
        let agreement_arc = match self.group {
            Group::Dh(_) => ARC_DH,
            Group::Ec(_) => ARC_ECDH,
        };
        return [OID_PREFIX.as_slice(), &[agreement_arc, cipher_arc]].concat();
    }

    /// Whether our key is too long for a short APDU, which not every reader can send
    /// more than.
    pub fn needs_extended_length(&self) -> bool {
        return matches!(&self.group, Group::Dh(parameters) if parameters.modulus_bits() > 1792);
    }
}

/// The key agreement and cipher a ChipAuthenticationInfo names, or None for anything else.
fn parse_protocol(protocol: &[u8]) -> Option<(KeyAgreement, SmAlgorithm)> {
    let [agreement_arc, cipher_arc] = protocol.strip_prefix(OID_PREFIX.as_slice())? else {
        return None;
    };
    let key_agreement = match *agreement_arc {
        ARC_DH => KeyAgreement::Dh,
        ARC_ECDH => KeyAgreement::Ecdh,
        _ => return None,
    };
    let cipher = match cipher_arc {
        0x01 => SmAlgorithm::Tdes,
        0x02 => SmAlgorithm::Aes128,
        0x03 => SmAlgorithm::Aes192,
        0x04 => SmAlgorithm::Aes256,
        _ => return None,
    };
    return Some((key_agreement, cipher));
}

/// The group a key is on and the key itself, or why it cannot be used.
fn usable_key(key: &ChipAuthenticationPublicKeyInfo) -> Result<(Group, Vec<u8>), String> {
    let (group, public_key) = match key.key_agreement {
        KeyAgreement::Dh => {
            let Some(parameters) = key.domain_parameters.dh_group() else {
                return Err("its key is in a DH group passauf does not recognise".to_string());
            };
            // RFC 3279 section 2.3.3: the BIT STRING holds the public value as a DER
            // INTEGER.
            let public_key = helpers::parse_tlv(&key.public_key)
                .filter(|tlv| helpers::get_tlv_tag(tlv) == 0x02)
                .map(|tlv| dh::minimal(helpers::get_tlv_value_bytes(&tlv)));
            let Some(public_key) = public_key else {
                return Err("its DH key is malformed".to_string());
            };
            (Group::Dh(parameters), public_key)
        }
        KeyAgreement::Ecdh => {
            let Some(curve) = key.domain_parameters.curve() else {
                return Err("its key is on a curve passauf does not recognise".to_string());
            };
            (Group::Ec(curve), key.public_key.clone())
        }
    };
    if !group.agreement()?.validate_peer_key(&public_key) {
        return Err(match group {
            Group::Ec(curve) => format!("its key is not a point on {}", curve),
            Group::Dh(_) => "its key is not in the DH group it names".to_string(),
        });
    }
    return Ok((group, public_key));
}

/// Work out how to run Chip Authentication from DG14's entries.
///
/// `mapping_offered` is whether the document lists PACE with Chip Authentication Mapping.
/// Keys for that sit in the same structure, so a key no ChipAuthenticationInfo goes with
/// is taken to be one of those. Without the mapping it is taken for a document that left
/// the entry out, and 3DES is the variant to try, as it is the oldest.
pub fn offer(security_infos: &[SecurityInfo], mapping_offered: bool) -> Offer {
    let infos: Vec<(&SecurityInfo, Option<u64>)> = security_infos
        .iter()
        .filter_map(|entry| match &entry.content {
            SecurityInfoContent::ChipAuthentication(info) => Some((entry, info.key_id)),
            _ => None,
        })
        .collect();

    let mut unsupported = None;
    let mut usable: Vec<Variant> = vec![];
    for entry in security_infos.iter() {
        let SecurityInfoContent::ChipAuthenticationPublicKey(key) = &entry.content else {
            continue;
        };
        if infos.is_empty() && mapping_offered {
            continue;
        }
        let (group, public_key) = match usable_key(key) {
            Ok(usable) => usable,
            Err(reason) => {
                unsupported.get_or_insert(reason);
                continue;
            }
        };
        let ciphers: Vec<SmAlgorithm> = if infos.is_empty() {
            vec![SmAlgorithm::Tdes]
        } else {
            infos
                .iter()
                // The IDs tie the two together, and may be left out when there is only
                // one of each.
                .filter(|(_, key_id)| {
                    key_id.is_none() || key.key_id.is_none() || *key_id == key.key_id
                })
                .filter_map(|(entry, _)| parse_protocol(&entry.protocol))
                .filter(|(key_agreement, _)| *key_agreement == key.key_agreement)
                .map(|(_, cipher)| cipher)
                .collect()
        };
        for cipher in ciphers {
            usable.push(Variant {
                group: group.clone(),
                cipher,
                public_key: public_key.clone(),
                key_id: key.key_id,
            });
        }
    }

    // Section 8.5 has a reader prefer AES. Among those, the longer key, and then ECDH,
    // whose keys fit in a short APDU.
    let best = usable.into_iter().max_by_key(|variant| {
        (
            variant.cipher != SmAlgorithm::Tdes,
            variant.cipher.key_length(),
            matches!(variant.group, Group::Ec(_)),
        )
    });
    return match (best, unsupported) {
        (Some(variant), _) => Offer::Usable(variant),
        (None, Some(reason)) => Offer::Unsupported(reason),
        (None, None) => Offer::None,
    };
}

/// Send one command over the current session, telling a refusal from a breakdown.
fn send(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    sm: &mut SecureMessaging,
    mut command: iso7816::ApduCommand,
) -> Result<(), Failure> {
    let (_, status) = command
        .secure_exchange(smartcard, false, Some(sm))
        .map_err(Failure::Interrupted)?;
    if status != iso7816::StatusCode::Ok as u16 {
        return Err(Failure::Refused(status));
    }
    return Ok(());
}

/// Run Chip Authentication over an established session.
///
/// On success the session has moved to the new keys, which `sm` then holds. Run this once
/// everything worth having has been read: a failure can cost the session.
pub fn run(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    sm: &mut SecureMessaging,
    variant: &Variant,
) -> Result<(), Failure> {
    let agreement = variant
        .group
        .agreement()
        .expect("offer() only gives groups with operations.");
    // A DH key that is not in the subgroup it should be in can come out at 1 with one
    // secret of ours and not with the next.
    let (ephemeral_public_key, shared_secret) = loop {
        let (secret, public_key) = agreement
            .generate_keypair(&agreement.standard_generator())
            .expect("A group's own generator is always usable.");
        if let Some(shared_secret) = agreement.shared_secret(&secret, &variant.public_key) {
            break (public_key, shared_secret);
        }
    };
    trace!("K (shared secret): {:02x?}", shared_secret);
    debug!("PK.DH,IFD (our key): {:02x?}", ephemeral_public_key);

    let key_reference = variant
        .key_id
        .map(|key_id| dh::minimal(key_id.to_be_bytes().to_vec()));

    // 3DES has a command of its own. Section 8.5 notes that chips were issued that only
    // know the other sequence, and has a reader try that in the same session.
    let mut use_general_authenticate = variant.cipher != SmAlgorithm::Tdes;
    if !use_general_authenticate {
        let command = iso7816::apdu_mse_set_kat(&ephemeral_public_key, key_reference.as_deref());
        match send(smartcard, sm, command) {
            Ok(()) => {}
            Err(Failure::Refused(status)) => {
                warn!(
                    "The chip refused MSE:Set KAT ({:04X}), trying GENERAL AUTHENTICATE.",
                    status
                );
                use_general_authenticate = true;
            }
            Err(failure) => return Err(failure),
        }
    }
    if use_general_authenticate {
        send(
            smartcard,
            sm,
            iso7816::apdu_mse_set_at_internal(&variant.oid(), key_reference.as_deref()),
        )?;
        send(
            smartcard,
            sm,
            iso7816::apdu_general_authenticate(
                helpers::encode_ber(&[0x80], &ephemeral_public_key),
                true,
            ),
        )?;
    }

    // The chip has switched to the new keys, with the counter back at zero.
    let mut new_sm = SecureMessaging::new(
        variant.cipher,
        kdf(variant.cipher, &shared_secret, 1),
        kdf(variant.cipher, &shared_secret, 2),
    );

    // Nothing so far depended on the chip's private key. An answer with a MAC under the
    // new keys does, and a 9000 is only believed when it has one.
    let mut select = iso7816::apdu_select_file_by_ef(
        types::DATA_GROUPS[types::DataGroupEnum::EFCom as usize].file_id,
    );
    match select.secure_exchange(smartcard, false, Some(&mut new_sm)) {
        Ok((_, status)) if status == iso7816::StatusCode::Ok as u16 => {}
        Ok((_, status)) => {
            return Err(Failure::NotProven(format!(
                "the chip answered {:04X} to the first command under the new keys",
                status
            )))
        }
        Err(ExchangeError::SecureMessaging(error)) => {
            return Err(Failure::NotProven(format!(
                "the chip's first answer under the new keys could not be authenticated: {}",
                error
            )))
        }
        Err(error) => return Err(Failure::Interrupted(error)),
    }
    *sm = new_sm;
    return Ok(());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dg_parsers::security_infos::parse_security_infos;
    use crate::test_document::{
        chip_authentication_info, chip_authentication_key, dh_chip_authentication_info,
        dh_chip_authentication_key, dh_explicit, dh_key_pair, dh_standardized, key_pair,
    };
    use iso7816_tlv::ber;

    fn entries(encoded: &[Vec<u8>]) -> Vec<SecurityInfo> {
        let tlvs: Vec<ber::Tlv> = encoded
            .iter()
            .map(|entry| ber::Tlv::parse(entry).0.unwrap())
            .collect();
        return parse_security_infos(&tlvs);
    }

    fn variant(offer: Offer) -> Variant {
        return match offer {
            Offer::Usable(variant) => variant,
            other => panic!("expected something usable, got {:?}", other),
        };
    }

    /// Each cipher goes with the key its ID names, and AES is preferred.
    #[test]
    fn pairs_ciphers_with_their_keys() {
        let (_, on_p256) = key_pair(EcCurve::NistP256);
        let (_, on_p384) = key_pair(EcCurve::NistP384);
        let infos = entries(&[
            chip_authentication_info(1, Some(1)),
            chip_authentication_info(2, Some(2)),
            chip_authentication_key(12, &on_p256, Some(1)),
            chip_authentication_key(15, &on_p384, Some(2)),
        ]);
        let chosen = variant(offer(&infos, false));
        assert_eq!(chosen.group, Group::Ec(EcCurve::NistP384));
        assert_eq!(chosen.cipher, SmAlgorithm::Aes128);
        assert_eq!(chosen.key_id, Some(2));
        assert_eq!(chosen.public_key, on_p384);
    }

    /// A key alone is CAM's when the document offers CAM, and an old document's if not.
    #[test]
    fn a_key_without_an_info_depends_on_the_mapping() {
        let (_, public) = key_pair(EcCurve::BrainpoolP256r1);
        let infos = entries(&[chip_authentication_key(13, &public, None)]);
        assert_eq!(offer(&infos, true), Offer::None);
        assert_eq!(variant(offer(&infos, false)).cipher, SmAlgorithm::Tdes);
        assert_eq!(offer(&[], false), Offer::None);
    }

    /// Only the entry for the key's own kind of agreement counts, and with a choice ECDH
    /// is taken for its shorter keys.
    #[test]
    fn tells_dh_and_ecdh_apart() {
        let (_, on_p256) = key_pair(EcCurve::NistP256);
        let (group, _, in_modp) = dh_key_pair(0);
        let ec_key = chip_authentication_key(12, &on_p256, None);
        let dh_key = dh_chip_authentication_key(&dh_standardized(0), &in_modp);
        let ec_info = chip_authentication_info(2, None);
        let dh_info = dh_chip_authentication_info(2);

        let chosen = |encoded: &[&Vec<u8>]| {
            let encoded: Vec<Vec<u8>> = encoded.iter().map(|entry| entry.to_vec()).collect();
            return offer(&entries(&encoded), false);
        };
        assert_eq!(variant(chosen(&[&dh_info, &dh_key, &ec_key])).group, group);
        assert_eq!(
            variant(chosen(&[&dh_info, &ec_info, &ec_key, &dh_key])).group,
            Group::Ec(EcCurve::NistP256)
        );
        assert_eq!(chosen(&[&dh_info, &ec_key]), Offer::None);
        assert_eq!(
            variant(chosen(&[&dh_info, &dh_key])).oid(),
            [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x01, 0x02]
        );
    }

    #[test]
    fn says_what_is_wrong_with_a_dh_key_it_cannot_use() {
        let (group, _, public) = dh_key_pair(0);
        let Group::Dh(good) = group else {
            unreachable!()
        };
        let small = DhParameters {
            prime: vec![0xFF; 64],
            ..good.clone()
        };
        let huge = DhParameters {
            prime: vec![0xFF; 1024],
            ..good.clone()
        };
        let mut even = good.clone();
        *even.prime.last_mut().unwrap() ^= 1;
        let mut wrong_order = good.clone();
        wrong_order.generator = vec![0x02];
        let no_generator = DhParameters {
            generator: vec![0x01],
            order: None,
            ..good.clone()
        };
        let mut p_minus_1 = good.prime.clone();
        *p_minus_1.last_mut().unwrap() -= 1;
        for (parameters, key, reason) in [
            (&small, &public, "512 bits"),
            (&huge, &public, "8192 bits"),
            (&even, &public, "malformed"),
            (&wrong_order, &public, "malformed"),
            (&no_generator, &public, "malformed"),
            (&good, &vec![0x01], "not in the DH group"),
            (&good, &p_minus_1, "not in the DH group"),
            // In range, and outside the subgroup.
            (&good, &vec![0x02], "not in the DH group"),
        ] {
            let infos = entries(&[
                dh_chip_authentication_info(2),
                dh_chip_authentication_key(&dh_explicit(parameters), key),
            ]);
            match offer(&infos, false) {
                Offer::Unsupported(text) => assert!(text.contains(reason), "{}", text),
                other => panic!("expected {}, got {:?}", reason, other),
            }
        }
    }

    #[test]
    fn says_what_is_wrong_with_a_key_it_cannot_use() {
        // BrainpoolP192r1, which passauf does not implement, and a point that is on no curve.
        for (parameter_id, key, reason) in [
            (9, vec![0x04; 49], "does not implement"),
            (13, vec![0x04; 65], "not a point"),
            (3, vec![0x04; 65], "does not recognise"),
        ] {
            let infos = entries(&[
                chip_authentication_info(2, None),
                chip_authentication_key(parameter_id, &key, None),
            ]);
            match offer(&infos, false) {
                Offer::Unsupported(text) => assert!(text.contains(reason), "{}", text),
                other => panic!("expected Unsupported, got {:?}", other),
            }
        }
    }
}
