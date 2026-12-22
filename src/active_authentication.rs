//! Active Authentication (ICAO 9303 p11 section 6.1)
//!
//! We send the chip a random challenge, it signs it, and the signature is checked with
//! the public key in DG15. A chip that only copied another's files has no private key to
//! sign with.
//!
//! RSA signatures are ISO/IEC 9796-2 scheme 1: the signature carries most of the message
//! that was signed, and the rest is our challenge. ECDSA signs the challenge itself.

use rand::Rng;
use simplelog::{debug, trace};

use crate::dg_parsers::public_keys::{PublicKey, PublicKeyKind};
use crate::helpers;
use crate::icao9303::DocumentHashAlgorithm;
use crate::iso7816::{self, ExchangeError};
use crate::pace::domain::EcCurve;
use crate::pace::ecdh;
use crate::secure_messaging::{SecureMessaging, SmAlgorithm};
use crate::smartcard_abstractions::Smartcard;
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};

/// The width of RND.IFD.
const CHALLENGE_LENGTH: usize = 8;

/// The largest modulus to compute with. No chip signs with more, and the size comes off
/// the document, which could otherwise ask for any amount of work.
const MAX_MODULUS_BITS: usize = 8192;

/// Every hash an Active Authentication signature may use. SHA-1 is out for ECDSA by now,
/// but was used, and a signature over a challenge of our choosing does not rest on it
/// resisting collisions.
const HASHES: [DocumentHashAlgorithm; 5] = [
    DocumentHashAlgorithm::Sha1,
    DocumentHashAlgorithm::Sha224,
    DocumentHashAlgorithm::Sha256,
    DocumentHashAlgorithm::Sha384,
    DocumentHashAlgorithm::Sha512,
];

/// A DG15 key that signatures can be checked with.
#[derive(Debug, Clone, PartialEq)]
pub enum Key {
    Rsa {
        /// Without leading zeros.
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
    Ec {
        curve: EcCurve,
        /// SEC1 encoded.
        point: Vec<u8>,
    },
}

/// Why Active Authentication did not succeed.
#[derive(Debug)]
pub enum Failure {
    /// The chip answered, and its signature is not one the DG15 key made.
    NotProven,
    /// The chip declined. The session is still up.
    Refused(u16),
    /// The exchange broke down in a way that says nothing about the chip's key.
    Interrupted(ExchangeError),
}

impl Key {
    /// Take a key out of DG15, or say why it cannot be used.
    pub fn from_public_key(public_key: &PublicKey) -> Result<Key, String> {
        match &public_key.kind {
            PublicKeyKind::Rsa { modulus_bits } => {
                let integers = helpers::parse_tlv(&public_key.key)
                    .map(|key| helpers::get_tlv_constructed_value(&key))
                    .unwrap_or_default();
                let [modulus, exponent] = integers.as_slice() else {
                    return Err("its RSA key is malformed".to_string());
                };
                let significant = |tlv| {
                    let bytes: Vec<u8> = helpers::get_tlv_value_bytes(tlv);
                    return bytes.into_iter().skip_while(|byte| *byte == 0).collect();
                };
                let (modulus, exponent): (Vec<u8>, Vec<u8>) =
                    (significant(modulus), significant(exponent));
                let odd = modulus.last().is_some_and(|byte| byte % 2 == 1);
                if !odd || exponent.is_empty() || exponent.len() > modulus.len() {
                    return Err("its RSA key is malformed".to_string());
                }
                // Scheme 1 lines its fields up from the top of the modulus, and every
                // size in use is a whole number of bytes.
                if modulus_bits % 8 != 0 || *modulus_bits > MAX_MODULUS_BITS {
                    return Err(format!(
                        "its RSA key has {} bits, which passauf does not support",
                        modulus_bits
                    ));
                }
                return Ok(Key::Rsa { modulus, exponent });
            }
            PublicKeyKind::Ec => {
                let Some(curve) = public_key.domain_parameters.curve() else {
                    return Err("its key is on a curve passauf does not recognise".to_string());
                };
                let Some(ops) = ecdh::ops_for(curve) else {
                    return Err(format!(
                        "its key is on {}, which passauf does not implement",
                        curve
                    ));
                };
                if !ops.validate_point(&public_key.key) {
                    return Err(format!("its key is not a point on {}", curve));
                }
                return Ok(Key::Ec {
                    curve,
                    point: public_key.key.clone(),
                });
            }
            _ => return Err("its key is not one for RSA or ECDSA".to_string()),
        }
    }

    /// Whether the chip's answer is too long for a short APDU under this session.
    ///
    /// Section 6.1.4: moduli over 1848 bits with 3DES and 1792 bits with AES.
    pub fn needs_extended_length(&self, cipher: SmAlgorithm) -> bool {
        let limit = match cipher {
            SmAlgorithm::Tdes => 1848 / 8,
            _ => 1792 / 8,
        };
        return matches!(self, Key::Rsa { modulus, .. } if modulus.len() > limit);
    }

    /// The hash a signature over this challenge was made with, or None when this key
    /// did not make it.
    pub fn verify(&self, challenge: &[u8], signature: &[u8]) -> Option<DocumentHashAlgorithm> {
        return match self {
            Key::Rsa { modulus, exponent } => {
                let recovered = power(signature, exponent, modulus)?;
                // Scheme B.6 signs the representative as it is. B.4 may send the
                // modulus minus that signature instead, which recovers to the modulus
                // minus the representative. A representative ends in the nibble C.
                let representative = if recovered.last()? & 0x0F == 0x0C {
                    recovered
                } else {
                    subtract(modulus, &recovered)
                };
                verify_representative(&representative, challenge)
            }
            Key::Ec { curve, point } => {
                let ops = ecdh::ops_for(*curve)?;
                let signature = plain_signature(signature, ops.field_size())?;
                HASHES
                    .into_iter()
                    .find(|hash| ops.verify_ecdsa(point, &hash.hash(challenge), &signature))
            }
        };
    }
}

/// `base ^ exponent mod modulus`, as wide as the modulus. None when the base is too large
/// to be a residue.
fn power(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Option<Vec<u8>> {
    if base.len() > modulus.len() {
        return None;
    }
    let bits = (modulus.len() * 8).next_multiple_of(64) as u32;
    let n = BoxedUint::from_be_slice(modulus, bits).ok()?;
    let base = BoxedUint::from_be_slice(base, bits).ok()?;
    let exponent = BoxedUint::from_be_slice(exponent, bits).ok()?;
    if base >= n {
        return None;
    }
    let params = BoxedMontyParams::new(Odd::new(n).into_option()?);
    let result = BoxedMontyForm::new(base, &params).pow(&exponent).retrieve();
    let bytes = result.to_be_bytes();
    return Some(bytes[bytes.len() - modulus.len()..].to_vec());
}

/// `a - b`, for big-endian values of the same width with `a` the larger.
fn subtract(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut difference = vec![0; a.len()];
    let mut borrow = false;
    for i in (0..a.len()).rev() {
        let (partial, under) = a[i].overflowing_sub(b[i]);
        let (byte, under_again) = partial.overflowing_sub(u8::from(borrow));
        difference[i] = byte;
        borrow = under || under_again;
    }
    return difference;
}

/// Check the message representative a signature recovers to (section 6.1.2.2).
///
/// It reads `6A || M1 || H(M1 || M2) || trailer`, where M1 is a nonce of the chip's and
/// M2 the challenge it was sent. A shorter M1 has its header padded out with `B` nibbles
/// and an `A` to end them.
fn verify_representative(representative: &[u8], challenge: &[u8]) -> Option<DocumentHashAlgorithm> {
    let (hash, trailer_length) = match representative {
        [.., 0xBC] => (DocumentHashAlgorithm::Sha1, 1),
        [.., 0x38, 0xCC] => (DocumentHashAlgorithm::Sha224, 2),
        [.., 0x34, 0xCC] => (DocumentHashAlgorithm::Sha256, 2),
        [.., 0x36, 0xCC] => (DocumentHashAlgorithm::Sha384, 2),
        [.., 0x35, 0xCC] => (DocumentHashAlgorithm::Sha512, 2),
        _ => return None,
    };
    let hash_length = hash.hash(&[]).len();
    let digest_end = representative.len() - trailer_length;
    let digest_start = digest_end.checked_sub(hash_length)?;

    // 6 is partial recovery, which is what leaves the challenge out of the signature. A
    // signature that brought its whole message along would not be bound to ours.
    let message_start = match representative.first()? {
        0x6A => 1,
        0x6B => {
            let padding = representative[1..]
                .iter()
                .take_while(|byte| **byte == 0xBB)
                .count();
            if *representative.get(1 + padding)? != 0xBA {
                return None;
            }
            padding + 2
        }
        _ => return None,
    };
    let recovered = representative.get(message_start..digest_start)?;
    let digest = hash.hash(&[recovered, challenge].concat());
    if representative[digest_start..digest_end] != digest[..] {
        return None;
    }
    return Some(hash);
}

/// An ECDSA signature as r and s side by side, which is how section 6.1.2.3 has it sent.
///
/// A DER SEQUENCE of the two is taken as well: it says the same thing, and calling a
/// genuine chip a copy over its encoding would help nobody.
fn plain_signature(signature: &[u8], field_size: usize) -> Option<Vec<u8>> {
    if signature.len() == 2 * field_size {
        return Some(signature.to_vec());
    }
    if signature.first() != Some(&0x30) {
        return None;
    }
    let integers = helpers::get_tlv_constructed_value(&helpers::parse_tlv(&signature.to_vec())?);
    if integers.len() != 2 {
        return None;
    }
    let mut plain = vec![];
    for integer in integers.iter() {
        let bytes: Vec<u8> = helpers::get_tlv_value_bytes(integer)
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        plain.extend(vec![0; field_size.checked_sub(bytes.len())?]);
        plain.extend(bytes);
    }
    return Some(plain);
}

/// Challenge the chip over an established session.
///
/// Returns the hash its signature used.
pub fn run(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    sm: &mut SecureMessaging,
    key: &Key,
) -> Result<DocumentHashAlgorithm, Failure> {
    // Fresh, and never one used for BAC or PACE (section 6.1.2.1).
    let mut challenge = [0u8; CHALLENGE_LENGTH];
    rand::rng().fill_bytes(&mut challenge);
    debug!("RND.IFD: {:02x?}", challenge);

    let extended = key.needs_extended_length(sm.algorithm);
    let mut command = iso7816::apdu_internal_authenticate(&challenge, extended);
    let (signature, status) = command
        .secure_exchange(smartcard, false, Some(sm))
        .map_err(Failure::Interrupted)?;
    if status != iso7816::StatusCode::Ok as u16 {
        return Err(Failure::Refused(status));
    }
    trace!("Signature: {:02x?}", signature);
    return key.verify(&challenge, &signature).ok_or(Failure::NotProven);
}

/// The RSA private operation, for tests that play the chip.
#[cfg(test)]
pub(crate) fn rsa_sign_raw(representative: &[u8], secret: &[u8], modulus: &[u8]) -> Vec<u8> {
    return power(representative, secret, modulus).unwrap();
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dg_parsers::public_keys::parse_subject_public_key_info;
    use crate::helpers::encode_ber;
    use iso7816_tlv::ber;

    /// Keys made for these tests, with 65537 as their exponent.
    const MODULUS_1024: &str =
        "b01e55ecc0789bbcfe0fd7b597fa6bf587bd77e20d41ffdd9895cbc84df55e018e490e335021263b \
    96abbada73aa8894fb3995f4edd58de7e1eab0165905bc175fa8f32399a6441b699a9d351275bbfc \
    999fca8554a622f1c7a6088b5dca6f512fc336cde15971c0bff5d0ddea778aa83bc10ba562e14ab1 \
    3c3bd38079c094a9";
    const SECRET_1024: &str =
        "13c2838f7994ce9c68c0ec49d29065367a1156f704d7c7d65bfd4a8ce1ba4adecfd10087df50a8d2 \
    7cb82dd1beb27e7a80a9585acfa86b307e176fc4421eb398981a786d2b72f0be710a1e95aa09e7cf \
    76a7b0518bf2cc21a146d3320583fc2491de99c100e329f9c637ba1a4579d140bc416363346dc798 \
    1f3f08fd3ccaf5a5";
    const MODULUS_2048: &str =
        "a4e1e1660bec7ca34ccecfee3391150d80a24b00740f9e62c15d99c650909586703fc81c6f50d436 \
    635c6b7952916a487c802a42d500fba512584446b5e6108b04991a64d348a93ac5f3e0655333d571 \
    2a7a3d1e5fccdb2ddbca5e2d0f90e0b2069444e60af3d1f45285bd70595902130be38d8a1bec5ca5 \
    7441f7807374800de5e9c24cfb61247daeea2a797992f55f872c4b75084774e8973906606763ee32 \
    189b412c0431a86fe0e00681e0485446fc4764f370ccc10355bb9738778c9e13cd4e56365d977539 \
    dc1dc390f9ca39984349f4ba4b60ccefb4bff69eefd3d310d9d9f0adabedc02de67a1b6a31c64b89 \
    2e40f413cd3dc91cc0640dc8ea7f792f";
    const SECRET_2048: &str =
        "46905305f8c1675ffddd9e985b625267ba6efa7941b2737ee1315d3fc5b7f2fe1ba8f84bcf0a0120 \
    1baaf065f643bc80342427b1fd75d3bc841ad97187a463dd1305310a087056d88be240dd2c5c0913 \
    4af2109920b7cbef96da472eb2b436ad89ea47884a14a9fc8d9aa605e07f1ac7aaf5625c427207fe \
    5940681b858dccc535dae751b2383adf237a7dd1ae8cc39637ac2eee483a533af96409a217dc0040 \
    27a296fc9474e70cf37ecf00dc4a3c8adbbdd41ba43fc884c55b00d463fc13f47f6252dc7c972d45 \
    1ec567aa6ec8f0b92580df3c60ce376ba954f8b338f0640005f2e064c72e6ce835a7794ff45697ee \
    c523939ced88748a60cafdb2d7c98471";

    fn hex(text: &str) -> Vec<u8> {
        let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect();
    }

    /// DG15 with an RSA key of 1024 or 2048 bits, and what signs for it.
    pub(crate) fn rsa_chip(
        bits: usize,
        hash: DocumentHashAlgorithm,
    ) -> (Vec<u8>, Box<dyn Fn(&[u8]) -> Vec<u8>>) {
        let (modulus, secret) = match bits {
            1024 => (hex(MODULUS_1024), hex(SECRET_1024)),
            _ => (hex(MODULUS_2048), hex(SECRET_2048)),
        };
        let integers = [
            encode_ber(&[0x02], &[&[0x00], &modulus[..]].concat()),
            encode_ber(&[0x02], &[0x01, 0x00, 0x01]),
        ];
        let key = encode_ber(&[0x30], &integers.concat());
        // rsaEncryption, NULL
        let algorithm = hex("300D 0609 2A864886F70D010101 0500");
        let bit_string = encode_ber(&[0x03], &[&[0x00], &key[..]].concat());
        let spki = encode_ber(&[0x30], &[algorithm, bit_string].concat());
        let signer = move |challenge: &[u8]| {
            let representative = representative(modulus.len(), hash, challenge);
            return rsa_sign_raw(&representative, &secret, &modulus);
        };
        return (encode_ber(&[0x6F], &spki), Box::new(signer));
    }

    /// DG15 with a P-256 key, and what signs for it.
    pub(crate) fn ec_chip() -> (Vec<u8>, Box<dyn Fn(&[u8]) -> Vec<u8>>) {
        use ecdsa::signature::hazmat::PrehashSigner;
        let (secret, public) = crate::test_document::key_pair(EcCurve::NistP256);
        // id-ecPublicKey, prime256v1
        let algorithm = hex("3013 0607 2A8648CE3D0201 0608 2A8648CE3D030107");
        let bit_string = encode_ber(&[0x03], &[&[0x00], &public[..]].concat());
        let spki = encode_ber(&[0x30], &[algorithm, bit_string].concat());
        let signer = move |challenge: &[u8]| {
            let key = ecdsa::SigningKey::<p256::NistP256>::from_slice(&secret).unwrap();
            let digest = DocumentHashAlgorithm::Sha256.hash(challenge);
            let signature: Signature<p256::NistP256> = key.sign_prehash(&digest).unwrap();
            return signature.to_bytes().to_vec();
        };
        return (encode_ber(&[0x6F], &spki), Box::new(signer));
    }

    use ecdsa::Signature;

    fn representative(width: usize, hash: DocumentHashAlgorithm, challenge: &[u8]) -> Vec<u8> {
        let trailer: &[u8] = match hash {
            DocumentHashAlgorithm::Sha1 => &[0xBC],
            DocumentHashAlgorithm::Sha224 => &[0x38, 0xCC],
            DocumentHashAlgorithm::Sha256 => &[0x34, 0xCC],
            DocumentHashAlgorithm::Sha384 => &[0x36, 0xCC],
            DocumentHashAlgorithm::Sha512 => &[0x35, 0xCC],
        };
        let nonce = vec![0x5A; width - 1 - hash.hash(&[]).len() - trailer.len()];
        let digest = hash.hash(&[&nonce[..], challenge].concat());
        return [&[0x6A], &nonce[..], &digest, trailer].concat();
    }

    fn key(dg15: &[u8]) -> Key {
        let tlv = ber::Tlv::parse(dg15).0.unwrap();
        let spki = helpers::get_tlv_constructed_value(&tlv).remove(0);
        return Key::from_public_key(&parse_subject_public_key_info(&spki).unwrap()).unwrap();
    }

    /// ICAO 9303 p11 Appendix F, from what the signature decrypts to. The appendix does
    /// not give its public key, so that step cannot be repeated.
    #[test]
    fn accepts_the_worked_example() {
        let recovered = hex(
            "6A9D2784A67F8E7C659973EA1AEA25D9 5B6C8F91E5002F369F0FBDCE8A3CEC19
             91B543F1696546C5524CF23A5303CD6C 98599F40B79F377B5F3A1406B3B4D8F9
             6784D23AA88DB7E1032A405E69325FA9 1A6E86F5C71AEA978264C4A207446DAD
             4E7292E2DCDA3024B47DA8C063AA1E6D 22FBD976AB0FE73D94D2D9C6D88127BC",
        );
        let challenge = hex("F173589974BF40C6");
        assert_eq!(
            verify_representative(&recovered, &challenge),
            Some(DocumentHashAlgorithm::Sha1)
        );
        assert_eq!(verify_representative(&recovered, &[0; 8]), None);
    }

    #[test]
    fn checks_rsa_signatures_with_every_hash() {
        for bits in [1024, 2048] {
            for hash in HASHES {
                let (dg15, signer) = rsa_chip(bits, hash);
                let key = key(&dg15);
                let signature = signer(&[7; 8]);
                assert_eq!(key.verify(&[7; 8], &signature), Some(hash));
                // Someone else's challenge, a damaged signature and none at all.
                assert_eq!(key.verify(&[8; 8], &signature), None);
                let mut damaged = signature.clone();
                damaged[50] ^= 1;
                assert_eq!(key.verify(&[7; 8], &damaged), None);
                assert_eq!(key.verify(&[7; 8], &[]), None);
                // ISO/IEC 9796-2 B.4 sends whichever of s and n - s is smaller.
                let Key::Rsa { modulus, .. } = &key else {
                    unreachable!()
                };
                let other = subtract(modulus, &signature);
                assert_eq!(key.verify(&[7; 8], &other), Some(hash));
            }
        }
    }

    /// A signature carrying its whole message says nothing about our challenge, and so
    /// does one whose digest does not match.
    #[test]
    fn refuses_other_representatives() {
        let good = representative(128, DocumentHashAlgorithm::Sha256, &[7; 8]);
        for (position, value) in [(0, 0x4A), (0, 0x6B), (1, 0), (127, 0xBC), (100, 0)] {
            let mut changed = good.clone();
            changed[position] = value;
            assert_eq!(verify_representative(&changed, &[7; 8]), None);
        }
        for short in [&[][..], &[0xBC], &[0x6B, 0xBC], &[0x34, 0xCC]] {
            assert_eq!(verify_representative(short, &[7; 8]), None);
        }
    }

    /// A shorter nonce is padded out in the header.
    #[test]
    fn reads_past_header_padding() {
        let digest = DocumentHashAlgorithm::Sha1.hash(&[&[0x5A; 20][..], &[7; 8]].concat());
        let padded = [&[0x6B, 0xBB, 0xBB, 0xBA][..], &[0x5A; 20], &digest, &[0xBC]].concat();
        assert!(verify_representative(&padded, &[7; 8]).is_some());
    }

    /// RFC 6979 section A.2.5, P-256 with SHA-256 over "sample".
    #[test]
    fn checks_an_ecdsa_signature_from_a_published_vector() {
        let key = Key::Ec {
            curve: EcCurve::NistP256,
            point: hex(
                "04 60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
                    7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
            ),
        };
        let r = hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
        let s = hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
        let plain = [&r[..], &s].concat();
        let expected = Some(DocumentHashAlgorithm::Sha256);
        assert_eq!(key.verify(b"sample", &plain), expected);
        assert_eq!(key.verify(b"simple", &plain), None);
        assert_eq!(key.verify(b"sample", &[0; 64]), None);
        assert_eq!(key.verify(b"sample", &plain[..63]), None);

        let integer = |value: &[u8]| encode_ber(&[0x02], &[&[0x00], value].concat());
        let der = encode_ber(&[0x30], &[integer(&r), integer(&s)].concat());
        assert_eq!(key.verify(b"sample", &der), expected);
    }

    /// Section 6.1.4.
    #[test]
    fn long_keys_need_extended_length() {
        for (bytes, tdes, aes) in [(224, false, false), (231, false, true), (256, true, true)] {
            let key = Key::Rsa {
                modulus: vec![0xFF; bytes],
                exponent: vec![3],
            };
            assert_eq!(key.needs_extended_length(SmAlgorithm::Tdes), tdes);
            assert_eq!(key.needs_extended_length(SmAlgorithm::Aes128), aes);
        }
    }
}
