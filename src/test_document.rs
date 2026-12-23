//! A document in software, for testing whole reads.
//!
//! It opens with BAC, serves its files over secure messaging, and holds the private side
//! of Chip Authentication, so a test can put a genuine chip or a copy in front of the
//! real reading code.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use iso7816_tlv::ber;

use crate::chip_authentication::Group;
use crate::helpers::{self, encode_ber};
use crate::icao9303::{self, DocumentHashAlgorithm};
use crate::pace::domain::EcCurve;
use crate::pace::ecdh;
use crate::pace::software_chip::SoftwareChip;
use crate::secure_messaging::{kdf, padding_method_2_unpad, SecureMessaging, SmAlgorithm};
use crate::smartcard_abstractions::{CallbackSmartcard, Smartcard};
use crate::types::{
    self,
    ef_cardaccess::{DhParameters, DomainParameters},
};

pub const DOCUMENT_NUMBER: &str = "L898902C3";
pub const DATE_OF_BIRTH: &str = "740812";
pub const DATE_OF_EXPIRY: &str = "120415";

const RND_IC: [u8; 8] = [0x46, 0x08, 0xF9, 0x19, 0x88, 0x70, 0x22, 0x12];
const K_IC: [u8; 16] = [0x0B; 16];

/// The chip's side of Chip Authentication.
#[derive(Clone)]
pub struct ChipKey {
    pub group: Group,
    pub secret: Vec<u8>,
    /// Whether the chip knows MSE:Set KAT.
    pub knows_set_kat: bool,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Selected {
    #[default]
    MasterFile,
    Passport,
    /// An LDS2 application, by the last byte of its identifier.
    Lds2(u8),
}

#[derive(Default)]
pub struct Document {
    /// By file ID.
    pub files: HashMap<u16, Vec<u8>>,
    pub chip_key: Option<ChipKey>,
    /// Signs a challenge, for a chip that knows INTERNAL AUTHENTICATE.
    pub signer: Option<Box<dyn Fn(&[u8]) -> Vec<u8>>>,
    /// Stop answering, as a document taken away does, once this instruction arrives.
    pub vanishes_at: Option<u8>,
    /// Answer this instruction with an unprotected refusal, and whether the session is
    /// still there afterwards.
    pub refuses_in_the_clear: Option<(u8, bool)>,
    /// PACE, for a chip that has it.
    pub pace: Option<SoftwareChip>,
    /// Files outside the passport application: 0 for the master file, and the last byte of
    /// an LDS2 application's identifier for one of those.
    pub other_files: HashMap<(u8, u16), Vec<u8>>,
    /// Record files, by the same.
    pub records: HashMap<(u8, u16), Vec<Vec<u8>>>,
    /// The keys Terminal Authentication can start from, by name. Having any restricts the
    /// fingerprints, the irises and the LDS2 applications.
    pub trusted: HashMap<Vec<u8>, Vec<u8>>,
    pub terminal_accepted: bool,
    /// Refuse the LDS2 applications to a terminal it otherwise accepts.
    pub refuses_lds2: bool,
    /// Refuse to go back to the master file.
    pub refuses_master_file: bool,
    selected_application: Selected,
    authenticated: bool,
    /// What the terminal's signature has to cover.
    chip_identifier: Vec<u8>,
    terminal_key: Vec<u8>,
    asked_for_authorities: bool,
    key_reference: Vec<u8>,
    /// Every command received, as its header and its data in the clear.
    pub received: Vec<(Vec<u8>, Vec<u8>)>,
    selected: Option<u16>,
    sm: Option<SecureMessaging>,
    chosen_cipher: Option<SmAlgorithm>,
    gone: bool,
    session_ended: bool,
}

/// A key pair on a curve's own generator.
pub fn key_pair(curve: EcCurve) -> (Vec<u8>, Vec<u8>) {
    let ops = ecdh::ops_for(curve);
    return ops.generate_keypair(&ops.generator()).unwrap();
}

/// A SecurityInfo of the id-CA kind: ECDH with the cipher the arc names.
pub fn chip_authentication_info(cipher_arc: u8, key_id: Option<u8>) -> Vec<u8> {
    let oid = [
        0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, cipher_arc,
    ];
    let mut body = [encode_ber(&[0x06], &oid), vec![0x02, 0x01, 0x01]].concat();
    if let Some(key_id) = key_id {
        body.extend([0x02, 0x01, key_id]);
    }
    return encode_ber(&[0x30], &body);
}

/// A SecurityInfo of the id-PK-ECDH kind, on a standardized curve.
pub fn chip_authentication_key(parameter_id: u8, public_key: &[u8], key_id: Option<u8>) -> Vec<u8> {
    let algorithm = encode_ber(
        &[0x30],
        &[
            // standardizedDomainParameters
            encode_ber(&[0x06], &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x02]),
            vec![0x02, 0x01, parameter_id],
        ]
        .concat(),
    );
    let bits = encode_ber(&[0x03], &[&[0x00], public_key].concat());
    let mut body = [
        encode_ber(
            &[0x06],
            &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x02],
        ),
        encode_ber(&[0x30], &[algorithm, bits].concat()),
    ]
    .concat();
    if let Some(key_id) = key_id {
        body.extend([0x02, 0x01, key_id]);
    }
    return encode_ber(&[0x30], &body);
}

/// The 2048-bit group of RFC 3526, with 2 as its generator. PKCS #3 cannot say what
/// order that has, and it is not one of the standardized groups that is known for.
pub const RFC3526_2048_PRIME: &str =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22\
    514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6\
    F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D\
    C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\
    9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E8603\
    9B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510\
    15728E5A8AACAA68FFFFFFFFFFFFFFFF";

/// A key pair in the standardized MODP group with this parameter ID.
pub fn dh_key_pair(parameter_id: u64) -> (Group, Vec<u8>, Vec<u8>) {
    let group = DomainParameters::Standardized(parameter_id)
        .dh_group()
        .unwrap();
    return dh_key_pair_in(group);
}

pub fn dh_key_pair_in(parameters: DhParameters) -> (Group, Vec<u8>, Vec<u8>) {
    let group = Group::Dh(parameters);
    let agreement = group.agreement().unwrap();
    let (secret, public) = agreement
        .generate_keypair(&agreement.standard_generator())
        .unwrap();
    return (group, secret, public);
}

/// An INTEGER, from a positive number.
fn der_integer(value: &[u8]) -> Vec<u8> {
    return encode_ber(&[0x02], &[&[0x00], value].concat());
}

/// An AlgorithmIdentifier naming a standardized group.
pub fn dh_standardized(parameter_id: u8) -> Vec<u8> {
    let oid = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x02];
    return encode_ber(
        &[0x30],
        &[encode_ber(&[0x06], &oid), vec![0x02, 0x01, parameter_id]].concat(),
    );
}

/// An AlgorithmIdentifier spelling a group out: X9.42 when it has an order, and PKCS #3
/// when it does not.
pub fn dh_explicit(parameters: &DhParameters) -> Vec<u8> {
    let mut fields = [
        der_integer(&parameters.prime),
        der_integer(&parameters.generator),
    ]
    .concat();
    // dhpublicnumber and dhKeyAgreement
    let oid = match &parameters.order {
        Some(order) => {
            fields.extend(der_integer(order));
            vec![0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01]
        }
        None => vec![0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01],
    };
    return encode_ber(
        &[0x30],
        &[encode_ber(&[0x06], &oid), encode_ber(&[0x30], &fields)].concat(),
    );
}

/// A SecurityInfo of the id-CA kind: DH with the cipher the arc names.
pub fn dh_chip_authentication_info(cipher_arc: u8) -> Vec<u8> {
    let oid = [
        0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x01, cipher_arc,
    ];
    return encode_ber(
        &[0x30],
        &[encode_ber(&[0x06], &oid), vec![0x02, 0x01, 0x01]].concat(),
    );
}

/// A SecurityInfo of the id-PK-DH kind.
pub fn dh_chip_authentication_key(algorithm_identifier: &[u8], public_key: &[u8]) -> Vec<u8> {
    let oid = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x01];
    let bits = encode_ber(&[0x03], &[vec![0x00], der_integer(public_key)].concat());
    let spki = encode_ber(&[0x30], &[algorithm_identifier, &bits].concat());
    return encode_ber(&[0x30], &[encode_ber(&[0x06], &oid), spki].concat());
}

/// DG14 with these SecurityInfos.
pub fn dg14(security_infos: &[Vec<u8>]) -> Vec<u8> {
    return encode_ber(&[0x6E], &encode_ber(&[0x31], &security_infos.concat()));
}

/// Someone who issues card verifiable certificates, for testing Terminal Authentication.
pub struct Issuer {
    pub name: &'static str,
    pub curve: EcCurve,
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
}

impl Issuer {
    pub fn new(name: &'static str) -> Issuer {
        let curve = EcCurve::BrainpoolP256r1;
        let (secret, public) = key_pair(curve);
        return Issuer {
            name,
            curve,
            secret,
            public,
        };
    }

    /// A certificate for another key. `rights` is its authorization, role included, and it
    /// may read every LDS2 application.
    pub fn certify(&self, holder: &Issuer, rights: u8) -> Vec<u8> {
        // id-TA-ECDSA-SHA-256
        let oid = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03];
        let key = [
            encode_ber(&[0x06], &oid),
            encode_ber(&[0x86], &holder.public),
        ]
        .concat();
        return self.certify_key(holder.name, &key, rights);
    }

    pub fn certify_key(&self, holder: &str, key: &[u8], rights: u8) -> Vec<u8> {
        let inspection_system = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x03, 0x01, 0x02, 0x01];
        let extension = |application: u8, rights: &[u8]| {
            let oid = [0x67, 0x81, 0x08, 0x01, 0x01, 0x09, application, 0x03];
            let fields = [encode_ber(&[0x06], &oid), encode_ber(&[0x53], rights)].concat();
            return encode_ber(&[0x73], &fields);
        };
        let extensions = [
            extension(1, &[0x05]),
            extension(2, &[0x05]),
            extension(3, &[&[0x01][..], &[0x55; 16]].concat()),
        ]
        .concat();
        let authorization = [
            encode_ber(&[0x06], &inspection_system),
            encode_ber(&[0x53], &[rights]),
        ]
        .concat();
        let body = [
            encode_ber(&[0x5F, 0x29], &[0x00]),
            encode_ber(&[0x42], self.name.as_bytes()),
            encode_ber(&[0x7F, 0x49], key),
            encode_ber(&[0x5F, 0x20], holder.as_bytes()),
            encode_ber(&[0x7F, 0x4C], &authorization),
            encode_ber(&[0x5F, 0x25], &[2, 6, 0, 1, 0, 2]),
            encode_ber(&[0x5F, 0x24], &[2, 7, 1, 2, 3, 1]),
            encode_ber(&[0x65], &extensions),
        ]
        .concat();
        let body = encode_ber(&[0x7F, 0x4E], &body);
        let digest = DocumentHashAlgorithm::Sha256.hash(&body);
        let signature = ecdh::ops_for(self.curve)
            .sign_ecdsa(&self.secret, &digest)
            .unwrap();
        let signature = encode_ber(&[0x5F, 0x37], &signature);
        return encode_ber(&[0x7F, 0x21], &[body, signature].concat());
    }

    /// The private key, as an ECPrivateKey with the curve named.
    pub fn key_file(&self) -> Vec<u8> {
        // brainpoolP256r1
        let curve = [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07];
        let fields = [
            vec![0x02, 0x01, 0x01],
            encode_ber(&[0x04], &self.secret),
            encode_ber(&[0xA0], &encode_ber(&[0x06], &curve)),
        ]
        .concat();
        return encode_ber(&[0x30], &fields);
    }
}

/// An Le field as a number: the most the reader has room for.
fn le_field(bytes: &[u8]) -> usize {
    return match bytes {
        [] => 0,
        [0x00] => 256,
        [le] => usize::from(*le),
        [.., 0x00, 0x00] => 65_536,
        [.., high, low] => usize::from(u16::from_be_bytes([*high, *low])),
    };
}

/// Take a command apart into its header, its data and its Le (ISO/IEC 7816-4 section 5.1).
pub fn parse_apdu(apdu: &[u8]) -> (Vec<u8>, Vec<u8>, usize) {
    let (header, rest) = apdu.split_at(4);
    let (data, le) = match rest {
        // No data, and Le in either form or not at all.
        [] | [_] | [0x00, _, _] => (&[][..], rest),
        [0x00, high, low, rest @ ..] => {
            let (data, le) = rest.split_at(usize::from(u16::from_be_bytes([*high, *low])));
            assert!(le.is_empty() || le.len() == 2, "Le in the wrong form");
            (data, le)
        }
        [length, rest @ ..] => {
            let (data, le) = rest.split_at(usize::from(*length));
            assert!(le.len() <= 1, "Le in the wrong form");
            (data, le)
        }
    };
    return (header.to_vec(), data.to_vec(), le_field(le));
}

impl Document {
    /// A document with these data groups, listed in its EF.COM and covered by its EF.SOD.
    pub fn with_data_groups(data_groups: &[(u8, Vec<u8>)]) -> Document {
        let mut document = Document::default();
        let mut tags = vec![];
        let mut hashes = vec![];
        for (number, contents) in data_groups {
            let info = types::DATA_GROUPS
                .iter()
                .find(|info| {
                    info.in_lds1 && info.dg_num == *number && info.name.starts_with("EF.DG")
                })
                .unwrap();
            tags.push(info.tag);
            hashes.push((*number, DocumentHashAlgorithm::Sha256.hash(contents)));
            document.files.insert(info.file_id, contents.clone());
        }
        let ef_com = encode_ber(&[0x60], &encode_ber(&[0x5C], &tags));
        document.files.insert(0x011E, ef_com);
        document
            .files
            .insert(0x011D, crate::session::import_tests::sod_over(&hashes));
        return document;
    }

    /// Put the document on a reader, keeping hold of it to look at afterwards.
    pub fn present(self) -> (Box<dyn Smartcard>, Rc<RefCell<Document>>) {
        let document = Rc::new(RefCell::new(self));
        let chip = document.clone();
        let card = CallbackSmartcard::new(move |apdu: &[u8]| chip.borrow_mut().receive(apdu));
        return (Box::new(card), document);
    }

    /// The instructions received, in order.
    pub fn instructions(&self) -> Vec<u8> {
        return self.received.iter().map(|(header, _)| header[1]).collect();
    }

    fn receive(&mut self, apdu: &[u8]) -> Option<Vec<u8>> {
        if self.vanishes_at == Some(apdu[1]) {
            self.gone = true;
        }
        if self.gone {
            return None;
        }
        let (header, data, outer_le) = parse_apdu(apdu);

        if header[0] & 0x0C != 0x0C {
            let (answer, status) = self.execute(&header, &data, Some(outer_le));
            assert!(answer.len() <= outer_le);
            return Some([answer, status.to_be_bytes().to_vec()].concat());
        }

        if self.session_ended {
            return Some(vec![0x69, 0x88]);
        }
        // Taken out for the exchange, so a switch of keys part way through it is seen.
        let mut sm = self.sm.take()?;
        sm.bump_ssc();
        let mut position = 0;
        let mut cryptogram = None;
        let mut le = None;
        let mut mac = vec![];
        let mut maced = 0;
        while position < data.len() {
            let tlv = ber::Tlv::parse(&data[position..]).0.unwrap();
            let value = helpers::get_tlv_value_bytes(&tlv);
            match helpers::get_tlv_tag(&tlv) {
                0x87 => cryptogram = Some(value[1..].to_vec()),
                0x97 => le = Some(value),
                0x8E => {
                    mac = value;
                    maced = position;
                }
                tag => panic!("Unexpected object {:02X}", tag),
            }
            position += tlv.to_vec().len();
        }
        let covered = [sm.ssc(), &sm.pad(&header), &data[..maced]].concat();
        if sm.mac(&sm.pad(&covered)) != mac {
            // Section 9.8.5: an SM error is answered in the clear, and ends the session.
            return Some(vec![0x69, 0x88]);
        }
        if let Some((instruction, keeps_session)) = self.refuses_in_the_clear {
            if header[1] == instruction {
                sm.bump_ssc();
                self.sm = Some(sm);
                self.session_ended = !keeps_session;
                return Some(vec![0x69, 0x88]);
            }
        }
        let command = cryptogram
            .map(|cryptogram| padding_method_2_unpad(&sm.decrypt(&cryptogram).unwrap()))
            .unwrap_or_default();
        let le = le.map(|le| le_field(&le));
        let (answer, status) = self.execute(&header, &command, le);

        // The answer goes out under the keys the command came in with.
        sm.bump_ssc();
        let mut body = vec![];
        if !answer.is_empty() {
            let encrypted = sm.encrypt(&sm.pad(&answer));
            body.extend(encode_ber(&[0x87], &[&[0x01], &encrypted[..]].concat()));
        }
        body.extend(encode_ber(&[0x99], &status.to_be_bytes()));
        let mac = sm.mac(&sm.pad(&[sm.ssc(), &body].concat()));
        body.extend(encode_ber(&[0x8E], &mac));
        if self.sm.is_none() {
            self.sm = Some(sm);
        }
        // A real chip has no way to send more than it was told there is room for.
        assert!(answer.len() <= le.unwrap_or(0) && body.len() <= outer_le);
        return Some([body, status.to_be_bytes().to_vec()].concat());
    }

    /// Carry out one command, whichever way it arrived.
    fn execute(&mut self, header: &[u8], data: &[u8], le: Option<usize>) -> (Vec<u8>, u16) {
        self.received.push((header.to_vec(), data.to_vec()));
        const OK: u16 = 0x9000;
        match (header[1], header[2], header[3]) {
            (0xA4, 0x04, _) => {
                let application = *data.last().unwrap();
                if data[5] == 0x10 {
                    self.selected_application = Selected::Passport;
                } else if self.terminal_accepted && !self.refuses_lds2 {
                    self.selected_application = Selected::Lds2(application);
                } else {
                    return (vec![], 0x6982);
                }
                self.selected = None;
                return (vec![], OK);
            }
            (0xA4, _, _) if data.is_empty() => {
                if self.refuses_master_file {
                    return (vec![], 0x6A86);
                }
                self.selected_application = Selected::MasterFile;
                return (vec![], OK);
            }
            (0xA4, _, _) => {
                let file_id = u16::from_be_bytes([data[0], data[1]]);
                // The data groups are only there once BAC has been through, while anyone
                // may read EF.DIR.
                let open = matches!(file_id, 0x2F00 | 0x011C);
                let there = match self.selected_application {
                    Selected::Lds2(application)
                        if self.records.contains_key(&(application, file_id)) =>
                    {
                        true
                    }
                    _ => self.contents(file_id).is_some(),
                };
                if (!open && !self.authenticated) || !there {
                    return (vec![], 0x6A82);
                }
                let restricted = self.selected_application == Selected::Passport
                    && !self.trusted.is_empty()
                    && matches!(file_id, 0x0103 | 0x0104);
                if restricted && !self.terminal_accepted {
                    return (vec![], 0x6982);
                }
                self.selected = Some(file_id);
                return (vec![], OK);
            }
            (0xB0, high, low) => {
                let Some(file) = self.selected.and_then(|id| self.contents(id)) else {
                    return (vec![], 0x6986);
                };
                let start = usize::from(u16::from_be_bytes([high, low])).min(file.len());
                let wanted = le.unwrap_or(256);
                return (file[start..(start + wanted).min(file.len())].to_vec(), OK);
            }
            (0xB2, number, 0x04) => {
                let (Selected::Lds2(application), Some(file_id)) =
                    (self.selected_application, self.selected)
                else {
                    return (vec![], 0x6986);
                };
                // The standard has no READ RECORD with a short Le.
                assert_eq!(le, Some(65_536));
                let records = &self.records[&(application, file_id)];
                return match records.get(usize::from(number) - 1) {
                    Some(record) => (record.clone(), OK),
                    None => (vec![], 0x6A83),
                };
            }
            (0x84, _, _) => return (RND_IC.to_vec(), OK),
            (0x82, _, _) if self.authenticated => return self.prove_terminal(data),
            (0x82, _, _) => return self.external_authenticate(data),
            (0x22, 0xC1, 0xA4) if self.pace.is_some() => {
                self.asked_for_authorities = helpers::parse_tlvs(data)
                    .iter()
                    .any(|tlv| helpers::get_tlv_tag(tlv) == 0x7F4C);
                return (self.pace.as_mut().unwrap().execute(header, data), OK);
            }
            (0x86, _, _) if self.pace.is_some() && !self.authenticated => {
                let pace = self.pace.as_mut().unwrap();
                let mut answer = pace.execute(header, data);
                if pace.finished {
                    let (sm, chip_identifier) = pace.take_session();
                    (self.sm, self.chip_identifier) = (Some(sm), chip_identifier);
                    self.authenticated = true;
                    if self.asked_for_authorities {
                        for name in self.trusted.keys() {
                            answer.extend(encode_ber(&[0x87], name));
                        }
                    }
                }
                return (encode_ber(&[0x7C], &answer), OK);
            }
            // MSE:Set DST and MSE:Set AT for external authentication
            (0x22, 0x81, 0xB6 | 0xA4) => {
                self.key_reference =
                    helpers::get_tlv_value_bytes(&ber::Tlv::parse(data).0.unwrap());
                if !self.trusted.contains_key(&self.key_reference) {
                    return (vec![], 0x6A88);
                }
                return (vec![], OK);
            }
            (0x2A, 0x00, 0xBE) => return self.verify_certificate(data),
            (0x88, 0x00, 0x00) => match &self.signer {
                Some(signer) => return (signer(data), OK),
                None => return (vec![], 0x6D00),
            },
            // MSE:Set KAT
            (0x22, 0x41, 0xA6) => match &self.chip_key {
                Some(key) if key.knows_set_kat => {
                    let ephemeral = helpers::get_tlv_value_bytes(&ber::Tlv::parse(data).0.unwrap());
                    self.agree(&ephemeral, SmAlgorithm::Tdes);
                    return (vec![], OK);
                }
                _ => return (vec![], 0x6A80),
            },
            // MSE:Set AT for internal authentication
            (0x22, 0x41, 0xA4) if self.chip_key.is_some() => {
                let oid = helpers::get_tlv_value_bytes(&ber::Tlv::parse(data).0.unwrap());
                self.chosen_cipher = Some(match oid.last() {
                    Some(1) => SmAlgorithm::Tdes,
                    Some(2) => SmAlgorithm::Aes128,
                    Some(3) => SmAlgorithm::Aes192,
                    _ => SmAlgorithm::Aes256,
                });
                return (vec![], OK);
            }
            (0x86, 0x00, 0x00) if self.chosen_cipher.is_some() => {
                // 7C { 80 { key } }
                let outer = ber::Tlv::parse(data).0.unwrap();
                let inner = helpers::get_tlv_constructed_value(&outer);
                let ephemeral = helpers::get_tlv_value_bytes(&inner[0]);
                self.agree(&ephemeral, self.chosen_cipher.unwrap());
                return (vec![0x7C, 0x00], OK);
            }
            _ => return (vec![], 0x6D00),
        }
    }

    /// A file of the application selected. `files` are the passport application's, and
    /// EF.DIR.
    fn contents(&self, file_id: u16) -> Option<&Vec<u8>> {
        match self.selected_application {
            Selected::Passport => {}
            Selected::Lds2(application) => return self.other_files.get(&(application, file_id)),
            Selected::MasterFile => {
                let contents = self.other_files.get(&(0, file_id));
                if contents.is_some() || file_id != 0x2F00 {
                    return contents;
                }
            }
        }
        return self.files.get(&file_id);
    }

    /// Check a certificate and take over the key in it. Everything is ECDSA with SHA-256.
    fn verify_certificate(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        let parts = helpers::parse_tlvs(data);
        let signature = helpers::get_tlv_value_bytes(&parts[1]);
        let digest = DocumentHashAlgorithm::Sha256.hash(&parts[0].to_vec());
        let ops = ecdh::ops_for(EcCurve::BrainpoolP256r1);
        if !ops.verify_ecdsa(&self.trusted[&self.key_reference], &digest, &signature) {
            return (vec![], 0x6300);
        }
        let fields = helpers::get_tlv_constructed_value(&parts[0]);
        let holder = helpers::get_tlv_by_tag(&fields, 0x5F20).unwrap();
        let key = helpers::get_tlv_by_tag(&fields, 0x7F49).unwrap();
        let key = helpers::get_tlv_constructed_value(key);
        let point = helpers::get_tlv_by_tag(&key, 0x86).unwrap();
        self.trusted.insert(
            helpers::get_tlv_value_bytes(holder),
            helpers::get_tlv_value_bytes(point),
        );
        return (vec![], 0x9000);
    }

    fn prove_terminal(&mut self, signature: &[u8]) -> (Vec<u8>, u16) {
        // Nothing ties the terminal to the session before Chip Authentication.
        if self.terminal_key.is_empty() || self.terminal_accepted {
            return (vec![], 0x6982);
        }
        let message = [&self.chip_identifier[..], &RND_IC, &self.terminal_key].concat();
        let digest = DocumentHashAlgorithm::Sha256.hash(&message);
        let ops = ecdh::ops_for(EcCurve::BrainpoolP256r1);
        if !ops.verify_ecdsa(&self.trusted[&self.key_reference], &digest, signature) {
            return (vec![], 0x6300);
        }
        self.terminal_accepted = true;
        return (vec![], 0x9000);
    }

    fn external_authenticate(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        // Only the keys are wanted here, and those depend on nothing but the MRZ.
        let (k_enc, k_mac, _, _) = icao9303::calculate_bac_eifd_and_mifd(
            &RND_IC,
            &[0; 8],
            &[0; 16],
            &DOCUMENT_NUMBER.to_string(),
            &DATE_OF_BIRTH.to_string(),
            &DATE_OF_EXPIRY.to_string(),
        );
        let sent = icao9303::tdes_dec(&k_enc, &data[..32]);
        if sent[8..16] != RND_IC {
            return (vec![], 0x6300);
        }
        let (rnd_ifd, k_ifd) = (&sent[..8], &sent[16..32]);
        let encrypted = icao9303::tdes_enc(&k_enc, &[&RND_IC, rnd_ifd, &K_IC].concat());
        let checker = SecureMessaging::new_bac(k_enc, k_mac, 0);
        let mac = checker.mac(&checker.pad(&encrypted));

        let seed: Vec<u8> = k_ifd.iter().zip(K_IC).map(|(a, b)| a ^ b).collect();
        self.sm = Some(SecureMessaging::new_bac(
            kdf(SmAlgorithm::Tdes, &seed, 1),
            kdf(SmAlgorithm::Tdes, &seed, 2),
            icao9303::calculate_initial_ssc_bac(&RND_IC, rnd_ifd),
        ));
        self.authenticated = true;
        self.chip_identifier =
            icao9303::append_check_digit(&DOCUMENT_NUMBER.to_string()).into_bytes();
        return ([encrypted, mac].concat(), 0x9000);
    }

    fn agree(&mut self, ephemeral: &[u8], cipher: SmAlgorithm) {
        let key = self.chip_key.as_ref().unwrap();
        let agreement = key.group.agreement().unwrap();
        // Section 9.4.1: no leading zeros on a DH key.
        assert!(matches!(key.group, Group::Ec(_)) || ephemeral[0] != 0);
        let shared = agreement.shared_secret(&key.secret, ephemeral).unwrap();
        self.terminal_key = agreement.compress(ephemeral);
        self.sm = Some(SecureMessaging::new(
            cipher,
            kdf(cipher, &shared, 1),
            kdf(cipher, &shared, 2),
        ));
    }
}
