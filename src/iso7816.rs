//! ISO 7816 APDU handlers (for ICAO 9303 only)

use iso7816_tlv::ber;
use simplelog::{debug, error, trace};
use simplelog::{info, warn};
use std::cmp::min;
use strum::{FromRepr, IntoStaticStr};

use crate::helpers;
use crate::secure_messaging::{padding_method_2_unpad_checked, SecureMessaging};
use crate::smartcard_abstractions::Smartcard;
use crate::types;

/// The most plaintext one READ BINARY may ask for and still get an answer back.
///
/// Only ever used against a known remaining length, never as an opening guess: asking
/// for more than a file holds is answered with 0x6282 or 0x6C rather than the data.
///
/// Secure messaging does not return the bytes on their own. They come wrapped: encrypted
/// and padded into a DO87, then a DO99 holding the status word and a DO8E holding the
/// MAC. The outer Le on a secured command is always 256, so all of that has to fit in
/// 256 bytes, and the plaintext underneath has to be small enough to leave room.
///
/// Working backwards from 256 through padding method 2, the DO87 length field, and the
/// fourteen bytes DO99 and DO8E take between them:
///
/// - 3DES, eight byte blocks: 231 fits, 232 does not.
/// - AES, sixteen byte blocks: 223 fits, 224 does not.
///
/// AES decides it, because its larger blocks jump from 224 to 240 in one step. Session
/// keys are established before any file is read and either cipher may be in use, so this
/// is the value that holds for both.
const MAX_SECURE_READ: u16 = 0xDF;

#[repr(u8)]
pub enum Command {
    ReadBinary = 0xB0,
    /// READ BINARY with the offset in a DO'54' instead of P1-P2, for files past
    /// 32 767 bytes (ICAO 9303 p10 section 3.6.6). Still only a read.
    ReadBinaryOffset = 0xB1,
    SelectFile = 0xA4,
    GetChallenge = 0x84,
    ExternalAuthentication = 0x82,
    #[cfg(feature = "pace")]
    InternalAuthenticate = 0x88,
    #[cfg(feature = "pace")]
    ManageSecurityEnvironment = 0x22,
    #[cfg(feature = "pace")]
    GeneralAuthenticate = 0x86,
    #[cfg(feature = "pace")]
    PerformSecurityOperation = 0x2A,
    #[cfg(feature = "pace")]
    ReadRecord = 0xB2,
}

/// The longest response an extended length command can ask for, written as Le 0000.
pub const MAX_EXTENDED_RESPONSE: u32 = 65_536;

/// Marks a command as one link of a chain (ISO/IEC 7816-4 section 5.1.1).
///
/// PACE requires every GENERAL AUTHENTICATE but the last to set this.
#[cfg(feature = "pace")]
pub const CLA_COMMAND_CHAINING: u8 = 0x10;

// Taken from https://github.com/RfidResearchGroup/proxmark3/blob/master/include/protocols.h#L502
// and extended from ISO/IEC 7816-4
#[repr(u16)]
#[derive(Debug, FromRepr, IntoStaticStr, PartialEq, Clone, Copy)]
pub enum StatusCode {
    Ok = 0x9000,
    BytesRemaining00 = 0x6100,
    WarningStateUnchanged = 0x6200,
    DataCorrupt = 0x6281,
    FileEof = 0x6282,
    InvalidDf = 0x6283,
    InvalidFile = 0x6284,
    FileTerminated = 0x6285,
    AuthFailed = 0x6300,
    FileFilled = 0x6381,
    MemoryFull = 0x6501,
    WriteMemoryErr = 0x6581,
    WrongLength = 0x6700,
    LogicalChannelNotSupported = 0x6881,
    SecureMessagingNotSupported = 0x6882,
    LastCommandExpected = 0x6883,
    CommandChainingNotSupported = 0x6884,
    TransactionFail = 0x6900,
    SelectFileErr = 0x6981,
    SecurityStatusNotSatisfied = 0x6982,
    FileInvalid = 0x6983,
    DataInvalid = 0x6984,
    ConditionsNotSatisfied = 0x6985,
    CommandNotAllowed = 0x6986,
    SmDataMissing = 0x6987,
    SmDataIncorrect = 0x6988,
    AppletSelectFailed = 0x6999,
    InvalidP1P2 = 0x6A00,
    WrongData = 0x6A80,
    FuncNotSupported = 0x6A81,
    FileNotFound = 0x6A82,
    RecordNotFound = 0x6A83,
    FileFull = 0x6A84,
    LcTlvConflict = 0x6A85,
    IncorrectP1P2 = 0x6A86,
    NcInconsistentWithP1P2 = 0x6A87,
    FileExists = 0x6A89,
    NotImplemented = 0x6AFF,
    WrongP1P2 = 0x6B00,
    CorrectLength00 = 0x6C00,
    InsNotSupported = 0x6D00,
    ClaNotSupported = 0x6E00,
    Unknown = 0x6F00,
}

/// Why an exchange produced nothing a caller can act on.
#[derive(Debug, Clone, PartialEq)]
pub enum ExchangeError {
    /// Nothing came back, or too little to hold a status word. Almost always the card
    /// moving out of the reader's field.
    NoResponse,
    /// The caller asked for anything but 0x9000 to be an error, and the card answered
    /// with this.
    UnexpectedStatus(u16),
    /// A response under secure messaging could not be authenticated or decrypted.
    ///
    /// Nothing in it can be trusted, and the card ends the session on an SM error
    /// anyway (ICAO 9303 p11 section 9.8.5), so there is nothing to carry on with.
    SecureMessaging(SmError),
}

/// Why a secured response was refused.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SmError {
    /// The response does not hold the data objects of ICAO 9303 p11 section 9.8.4,
    /// [DO'85' or DO'87'] [DO'99'] DO'8E', in that order and each at most once.
    Malformed,
    /// The response carries data, or a status the read would act on, but no MAC.
    MissingMac,
    /// The MAC in DO'8E' is not the one the session keys give.
    MacMismatch,
    /// DO'99' authenticates a different status than the one the response ends with.
    StatusMismatch,
    /// DO'85' or DO'87' does not decrypt to padded data.
    BadCryptogram,
}

impl std::fmt::Display for SmError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        return f.write_str(match self {
            SmError::Malformed => "its secure messaging data objects are malformed",
            SmError::MissingMac => "it carries no MAC",
            SmError::MacMismatch => "its MAC does not match",
            SmError::StatusMismatch => {
                "the status it authenticates differs from the status it ends with"
            }
            SmError::BadCryptogram => "its encrypted data does not decrypt to padded data",
        });
    }
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        return match self {
            ExchangeError::NoResponse => write!(
                f,
                "The card stopped responding mid-exchange, most likely because it moved out \
                 of the reader's field."
            ),
            ExchangeError::UnexpectedStatus(status_code) => write!(
                f,
                "The card answered with status {:04X} ({}).",
                status_code,
                status_text(*status_code)
            ),
            ExchangeError::SecureMessaging(error) => write!(
                f,
                "The card's response could not be authenticated: {}. The read stopped, \
                 because nothing in that response can be trusted.",
                error
            ),
        };
    }
}

impl std::error::Error for ExchangeError {}

#[derive(Debug)]
pub struct ApduCommand {
    pub cla: u8,           // class
    pub ins: u8,           // instruction
    pub p1: u8,            // parameter 1
    pub p2: u8,            // parameter 2
    pub data: Vec<u8>,     // data
    pub max_resp_len: u32, // aka le, up to MAX_EXTENDED_RESPONSE
}

impl ApduCommand {
    /// Encode the Lc and Le fields for a command with the given data and Le.
    ///
    /// ISO/IEC 7816-4 section 5.1: a command is short when its data fits in 255
    /// bytes and its Le in 256, and extended otherwise. The two fields have to
    /// agree, so one long field forces the other into the extended form as
    /// well. Both are big-endian.
    ///
    /// An Le of 0 means no response data is expected and the field is left out.
    /// In the short form an Le of 256 is written as a single 0x00, and in the
    /// extended form one of 65 536 as two.
    fn get_length_fields(data_len: usize, max_resp_len: u32) -> (Vec<u8>, Vec<u8>) {
        let extended = data_len > 255 || max_resp_len > 256;

        if !extended {
            let lc = match data_len {
                0 => vec![],
                _ => vec![data_len as u8],
            };
            let le = match max_resp_len {
                0 => vec![],
                // 256 truncates to 0x00, which is exactly how it is written.
                _ => vec![max_resp_len as u8],
            };
            return (lc, le);
        }

        let lc = match data_len {
            0 => vec![],
            // The leading 0x00 marks the command as extended.
            _ => vec![0x00, (data_len >> 8) as u8, data_len as u8],
        };
        let le = match (max_resp_len, data_len) {
            (0, _) => vec![],
            // With no data field there is no leading 0x00 yet, so Le carries it.
            (_, 0) => vec![0x00, (max_resp_len >> 8) as u8, max_resp_len as u8],
            // Otherwise Lc already marked the command extended.
            _ => vec![(max_resp_len >> 8) as u8, max_resp_len as u8],
        };
        return (lc, le);
    }

    /// Serialize the APDU to a byte stream
    pub fn serialize(&self) -> Vec<u8> {
        // https://en.wikipedia.org/wiki/Smart_card_application_protocol_data_unit#APDU_message_command-response_pair
        let (lc, le) = Self::get_length_fields(self.data.len(), self.max_resp_len);

        let apdu = vec![
            vec![self.cla, self.ins, self.p1, self.p2],
            lc,
            self.data.clone(),
            le,
        ]
        .concat();
        return apdu;
    }

    /// Serialize the APDU to a byte stream (as a secure APDU)
    pub fn secure_serialize(&self, sm: &mut SecureMessaging) -> Vec<u8> {
        // Command APDU: [DO‘85’ or DO‘87’] [DO‘97’] DO‘8E’.
        // Relevant for BER-TLV: ISO 7816-4-2020+A1-2023: 10.2.3, Table 50 and surroundings

        // ICAO 9303 p11 9.8.2: "The SSC SHALL be increased every time before a
        // command or response APDU is generated". This has to happen up front
        // rather than just before the MAC, because AES derives its CBC IV from
        // the counter, so encrypting first would use a stale IV. 3DES doesn't
        // notice either way, its IV is always zero.
        sm.bump_ssc();
        debug!("post-bump ssc: {:02x?}", sm.ssc());

        // ICAO 9303 p11: "The command header MUST be included in the MAC calculation,
        // therefore the class byte CLA = 0x0C MUST be used."
        // Here we're masking the class byte with 0x0C, which is the proper approach.
        // We only ever use CLA=0x00 so we could hardcode this to 0x0C, but I want to be thorough.
        let cla = self.cla | 0x0C;

        // Le: length of expected response
        // DO'97' carries the original Le, in the form it would have taken in
        // an unsecured command, less the 0x00 that only marks one as extended.
        let base_le = match Self::get_length_fields(0, self.max_resp_len) {
            (_, le) if le.len() == 3 => le[1..].to_vec(),
            (_, le) => le,
        };
        let cmd = vec![cla, self.ins, self.p1, self.p2];
        let padded_cmd = sm.pad(&cmd);
        debug!("padded_cmd: {:02x?}", padded_cmd);

        // Padded Command + Data as BER-TLV (if set) + Padded Response Length as BER-TLV (if set) + MAC
        let mut secure_data: Vec<u8> = vec![];

        if !self.data.is_empty() {
            let padded_data = sm.pad(&self.data);
            debug!("padded_data: {:02x?}", padded_data);

            // ICAO 9303 p11: "In case INS is even, DO‘87’ SHALL be used, and in case INS is odd, DO‘85’ SHALL be used."
            // BSI TR-03110 does not use DO'85' at all.
            // ISO 7816-4-2020+A1-2023: "When bit b1 of INS is set to 1 (odd INS code, see 5.5), the unsecured data
            // fields are encoded in ber-tlv and SM tags 'B2', 'B3', '84' and '85' shall be used for their encapsulation;
            // unless the use of tags '80', '81', '86' and '87' is specified at application level."
            // Only very few commands in ISO 7816-4 have odd INS numbers.
            // In this context we only use even commands so far, so having only DO'87' may be enough.

            let encrypted_data = sm.encrypt(&padded_data);
            debug!("encrypted_data: {:02x?}", encrypted_data);
            let do_tlv = if self.ins % 2 == 0 {
                // Tag is 0x87, "Padding-content indicator byte followed by cryptogram".
                // 0x01 is padding method 2 according to ISO 7816-4-2020+A1-2023, Table 53.
                let value = vec![[0x01].as_slice(), &encrypted_data].concat();
                ber::Tlv::new(
                    ber::Tag::try_from(0x87).unwrap(),
                    ber::Value::Primitive(value),
                )
            } else {
                // Tag is 0x85, "Cryptogram (plain value encoded in ber-tlv, but not
                // including SM DOs)". No padding-content indicator: the padding is
                // always method 2.
                ber::Tlv::new(
                    ber::Tag::try_from(0x85).unwrap(),
                    ber::Value::Primitive(encrypted_data),
                )
            }
            .unwrap();
            debug!("do_tlv: {:02x?}", do_tlv);
            secure_data.extend_from_slice(&do_tlv.to_vec());
        }

        if self.max_resp_len != 0 {
            // Tag is 0x97, "One or two bytes encoding Le in the unsecured C-RP (possibly empty)"
            let tag = ber::Tag::try_from(0x97).unwrap();

            // Value is the original Le
            let do_97_tlv = ber::Tlv::new(tag, ber::Value::Primitive(base_le.clone())).unwrap();
            debug!("do_97_tlv: {:02x?}", do_97_tlv);
            secure_data.extend_from_slice(&do_97_tlv.to_vec());
        }

        // Pad secure data so far with Padding Method 2
        debug!("unpadded secure_data: {:02x?}", secure_data);
        let padded_secure_data =
            sm.pad(&vec![sm.ssc(), padded_cmd.as_slice(), secure_data.as_slice()].concat());
        debug!("padded secure_data: {:02x?}", padded_secure_data);

        // Calculate the MAC for the secure data so far
        let secure_data_mac = sm.mac(&padded_secure_data);
        debug!("secure_data_mac: {:02x?}", secure_data_mac);

        // Tag is 0x97, "One or two bytes encoding Le in the unsecured C-RP (possibly empty, see 10.5)"
        let tag = ber::Tag::try_from(0x8E).unwrap();
        // Value is the dynamic length of the MAC (should be 8 bytes)

        let do_8e_tlv = ber::Tlv::new(tag, ber::Value::Primitive(secure_data_mac.clone())).unwrap();
        debug!("do_8e_tlv: {:02x?}", do_8e_tlv);
        secure_data.extend_from_slice(&do_8e_tlv.to_vec());
        debug!("final secure_data: {:02x?}", secure_data);

        // Outer Le is the most its form can say, to allow the full frame. A long command
        // makes the form extended as well, and there 256 would be a limit.
        let outer_le = if self.max_resp_len > 256 || secure_data.len() > 255 {
            MAX_EXTENDED_RESPONSE
        } else {
            256
        };
        let (lc, le) = Self::get_length_fields(secure_data.len(), outer_le);

        let apdu = vec![cmd, lc, secure_data, le].concat();
        return apdu;
    }

    /// Send APDU to the given smartcard
    ///
    /// Returns (RAPDU, status code)
    pub fn exchange(
        &mut self,
        smartcard: &mut Box<impl Smartcard + ?Sized>,
        error_on_status: bool,
    ) -> Result<(Vec<u8>, u16), ExchangeError> {
        return self.secure_exchange(smartcard, error_on_status, None);
    }

    /// Send APDU to the given smartcard, using secure communications if a
    /// session is supplied
    ///
    /// Returns (RAPDU, status code). With `error_on_status`, any status but
    /// 0x9000 is returned as an error instead.
    pub fn secure_exchange(
        &mut self,
        smartcard: &mut Box<impl Smartcard + ?Sized>,
        error_on_status: bool,
        mut sm: Option<&mut SecureMessaging>,
    ) -> Result<(Vec<u8>, u16), ExchangeError> {
        let mut done_exchanging = false;
        let mut resent_with_length = false;
        let mut rapdu_data: Vec<u8> = vec![];
        let mut status_code_bytes: Vec<u8> = vec![];
        while !done_exchanging {
            debug!("> APDU (secure: {:?}): {:x?}", sm.is_some(), self);
            let apdu_bytes = match sm {
                Some(ref mut sm) => self.secure_serialize(sm),
                None => self.serialize(),
            };

            // Nothing below this layer can carry on without a response. Not every
            // transport checks for the two status bytes, so that happens here too.
            rapdu_data = match smartcard.exchange_apdu(&apdu_bytes) {
                Some(rapdu_data) if rapdu_data.len() >= 2 => rapdu_data,
                _ => return Err(ExchangeError::NoResponse),
            };
            status_code_bytes = get_status_code_bytes(&rapdu_data);

            // - 2 bytes for status code
            let body = &rapdu_data[..rapdu_data.len() - 2];
            rapdu_data = match sm {
                Some(ref mut sm) => {
                    let status = u16::from_be_bytes([status_code_bytes[0], status_code_bytes[1]]);
                    unwrap_secure_response(body, status, sm)
                        .map_err(ExchangeError::SecureMessaging)?
                }
                None => body.to_vec(),
            };

            // ISO/IEC 7816-4 says:
            // If SW1 is set to '6C', then the process is aborted and before issuing
            // any other command, the same command may be re-issued using SW2
            // (exact number of available data bytes) as short Le field.
            //
            // Once, that is. The card has named the exact length, so a second 6C
            // means it will not answer this command at all, and asking again would
            // go on forever. It goes back to the caller like any other refusal.
            if status_code_bytes[0] == 0x6C && !resent_with_length {
                debug!(
                    "Got a SW1=6C, re-requesting {:?} with Le={:?}",
                    self, status_code_bytes[1]
                );
                resent_with_length = true;
                // A short Le of 0x00 means 256.
                self.max_resp_len = match status_code_bytes[1] {
                    0 => 256,
                    length => u32::from(length),
                };
            } else {
                if status_code_bytes[0] == 0x6C {
                    warn!(
                        "The card answered 6C again after being given the length it asked for, \
                         giving up on {:?}.",
                        self
                    );
                }
                done_exchanging = true;
            }
        }

        let status_code = u16::from_be_bytes(status_code_bytes.try_into().unwrap());

        // Intentionally not checking 61 here.
        // One shouldn't use error_on_status if you handle 61.
        if error_on_status && status_code != StatusCode::Ok as u16 {
            return Err(ExchangeError::UnexpectedStatus(status_code));
        }

        return Ok((rapdu_data, status_code));
    }
}

/// The largest file passauf will read. A face image in DG2 runs to tens of kilobytes;
/// a length past this is a header that is wrong, and reading it would take forever.
const MAX_FILE_LENGTH: usize = 1 << 20;

/// How long a file is, from the TLV header it opens with: tag, length, and value.
///
/// Returns None when the bytes so far are not a whole header, the length is the
/// indefinite form (which a file cannot use, having no end-of-contents to find), or the
/// file would be larger than [`MAX_FILE_LENGTH`].
fn file_length_from_header(data: &[u8]) -> Option<usize> {
    // A tag whose low five bits are all set continues while bit 8 of the next is set.
    let mut tag_length = 1;
    if data.first()? & 0x1F == 0x1F {
        while data.get(tag_length)? & 0x80 != 0 {
            tag_length += 1;
        }
        tag_length += 1;
    }
    let (field_length, value_length) = helpers::asn1_parse_len(data.get(tag_length..)?)?;
    // Checked: on a 32-bit device a length near u32::MAX would otherwise wrap to a
    // small total that passes the limit below.
    let total = (tag_length + usize::from(field_length))
        .checked_add(usize::try_from(value_length).ok()?)?;
    if total > MAX_FILE_LENGTH {
        return None;
    }
    return Some(total);
}

/// Select a file and read all of it.
///
/// Returns Ok(None) when the document does not have the file or would not hand it
/// over, which for most files is normal, and an error only when the exchange itself
/// failed.
pub fn select_and_read_file(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    dg_info: &types::DataGroup,
    sm: Option<&mut SecureMessaging>,
) -> Result<Option<Vec<u8>>, ExchangeError> {
    return select_and_read_file_reporting(smartcard, dg_info, sm, &mut |_, _| {});
}

/// [`select_and_read_file`], saying after each piece how many bytes have arrived and
/// how many the file has.
///
/// The length is the one in the file's own header, so nothing is said before that has
/// been read. In a file that is a list of objects it covers only the first of them.
pub fn select_and_read_file_reporting(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    dg_info: &types::DataGroup,
    mut sm: Option<&mut SecureMessaging>,
    on_bytes: &mut dyn FnMut(usize, usize),
) -> Result<Option<Vec<u8>>, ExchangeError> {
    info!("<d>Selecting {} ({})</>", dg_info.name, dg_info.description);
    let mut apdu = apdu_select_file_by_ef(dg_info.file_id);
    let (_, status_code) = apdu.secure_exchange(smartcard, false, sm.as_deref_mut())?;

    if status_code != StatusCode::Ok as u16 {
        warn!("{} not found (this is probably fine).", dg_info.name);
        return Ok(None);
    }

    info!("<d>Reading {} ({})</>", dg_info.name, dg_info.description);
    let mut total_data: Vec<u8> = vec![];
    // Just enough to read the ASN.1 header out of, and no more.
    //
    // ICAO 9303 gives no way to ask how long a file is, so the length has to be read out
    // of the file itself, and until it is known there is no way to tell how much is safe
    // to ask for. Asking for a full read up front looks like it would save a round trip
    // per file, and does the opposite: most of these files are a few dozen bytes, so the
    // request runs off the end and the document answers 0x6282 or 0x6C rather than 0x90.
    // Neither carries the header where this expects it, and every file fails at its
    // first exchange.
    //
    // Once the length is known, the reads below take as much as remains, up to
    // MAX_SECURE_READ. Those can never overrun, which is what makes them safe to enlarge
    // and this one not.
    let mut bytes_to_read: u16 = 0x05;
    let mut file_len: Option<usize> = None;
    loop {
        let offset = total_data.len();
        // P1 bit 8 set means P1 names a short EF, not the high byte of an offset, so
        // plain READ BINARY stops at 32 767 and the odd INS form takes over from
        // there (ICAO 9303 p10 section 3.6.6). Some documents will not let the two
        // overlap, so the plain form is never asked past that line either.
        let extended = offset > 0x7FFF;
        let mut apdu = if extended {
            // The data comes back inside a DO'53', whose header Le has to cover.
            let header = if bytes_to_read < 0x80 { 2 } else { 3 };
            apdu_read_binary_at_offset(offset, bytes_to_read + header)
        } else {
            apdu_read_binary(offset as u16, min(bytes_to_read, (0x8000 - offset) as u16))
        };
        let (apdu_data, status_code) = apdu.secure_exchange(smartcard, false, sm.as_deref_mut())?;
        let sw1 = (status_code >> 8) as u8;
        let apdu_data = if extended && !apdu_data.is_empty() {
            match unwrap_offset_read(&apdu_data) {
                Some(data) => data,
                None => {
                    warn!(
                        "{} answered a read past 32 KiB without the DO'53' it belongs in.",
                        dg_info.name
                    );
                    return Ok(None);
                }
            }
        } else {
            apdu_data
        };

        if sw1 != 0x90 && sw1 != 0x61 {
            debug!(
                "Reading {} stopped with status {:04X} ({}).",
                dg_info.name,
                status_code,
                status_text(status_code)
            );
            return Ok(None);
        }
        // A success that moves nothing would ask for the same bytes again forever.
        if apdu_data.is_empty() {
            warn!("{} answered a read with no data.", dg_info.name);
            return Ok(None);
        }
        total_data.extend(apdu_data);

        // ICAO 9303 gives no way to ask how long a file is, so the length comes
        // from the TLV header the file opens with.
        let length = match file_len {
            Some(length) => length,
            None => match file_length_from_header(&total_data) {
                Some(length) => {
                    if length > 5_000 {
                        info!(
                            "<d>{} seems quite large ({}b), this may take a bit.</>",
                            dg_info.name, length
                        );
                    }
                    file_len = Some(length);
                    length
                }
                None => {
                    warn!(
                        "{} does not open with a TLV header passauf can read.",
                        dg_info.name
                    );
                    return Ok(None);
                }
            },
        };

        debug!(
            "Reading file, file_len: {:?} total_data.len(): {:?}",
            length,
            total_data.len()
        );
        on_bytes(min(total_data.len(), length), length);
        if total_data.len() >= length {
            break;
        }
        let remaining = length - total_data.len();

        // ISO/IEC 7816-4 says:
        // If SW1 is set to '61', then the process is completed and before issuing
        // any other command, a get response command may be issued with the same CLA
        // and using SW2 (number of data bytes still available) as short Le field.
        let available = match (sw1, status_code & 0xFF) {
            (0x61, 0) => 256,
            (0x61, available) => available as usize,
            _ => usize::from(MAX_SECURE_READ),
        };
        // Past 32 767 the DO'53' header takes up to three bytes of what fits.
        let most = match total_data.len() > 0x7FFF {
            true => usize::from(MAX_SECURE_READ) - 3,
            false => usize::from(MAX_SECURE_READ),
        };
        bytes_to_read = min(min(available, remaining), most) as u16;
    }
    if let (true, Some(length)) = (dg_info.is_object_list(), file_len) {
        read_further_objects(smartcard, sm, &mut total_data, length)?;
    }
    debug!("Read file ({:?}b)", total_data.len());
    // The bytes themselves are the document: a face, a name, a date of birth. Knowing a
    // file arrived and how big it was is what diagnoses a read; the contents are only
    // ever wanted when chasing a parser bug, and that is worth having to ask for.
    trace!(
        "File contents ({:?}b): {:02x?}",
        total_data.len(),
        total_data
    );
    // only return data if it's not empty.
    return Ok(if total_data.is_empty() {
        None
    } else {
        Some(total_data)
    });
}

/// Read the objects after the first one, in a file that is a list of them.
///
/// `data` is what has been read so far and `end` where its first object ends. Nothing says
/// where such a file stops, so this goes object by object until the card has no more to
/// give, or gives padding. However it stops, `data` is left holding whole objects only.
fn read_further_objects(
    smartcard: &mut Box<impl Smartcard + ?Sized>,
    mut sm: Option<&mut SecureMessaging>,
    data: &mut Vec<u8>,
    mut end: usize,
) -> Result<(), ExchangeError> {
    /// More than any tag and length these files use.
    const LONGEST_HEADER: usize = 8;
    // Past this, plain READ BINARY would name another file.
    while end <= 0x7FFF {
        let object = &data[end..];
        let target = match object {
            [0x00 | 0xFF, ..] => break,
            // The shortest header there is.
            [] => end + 2,
            _ => match file_length_from_header(object) {
                Some(length) if object.len() >= length => {
                    end += length;
                    continue;
                }
                Some(length) => end + length,
                None if object.len() < LONGEST_HEADER => data.len() + 1,
                None => break,
            },
        };
        if data.len() > 0x7FFF {
            break;
        }
        let wanted = (target - data.len())
            .min(usize::from(MAX_SECURE_READ))
            .min(0x8000 - data.len());
        let mut apdu = apdu_read_binary(data.len() as u16, wanted as u16);
        let (more, status) = apdu.secure_exchange(smartcard, false, sm.as_deref_mut())?;
        // 62 is a warning, such as that the file ended before Le did.
        if more.is_empty() || !matches!(status >> 8, 0x90 | 0x61 | 0x62) {
            break;
        }
        data.extend(more);
    }
    data.truncate(end);
    return Ok(());
}

/// One secure messaging data object of a response, located in the bytes received.
struct SmObject {
    tag: u8,
    /// Where the object starts, tag included.
    start: usize,
    value: std::ops::Range<usize>,
}

/// Split a secured response body into its data objects, without re-encoding anything.
///
/// The MAC covers the bytes the card sent, so they have to stay exactly as sent: a
/// generic TLV parser would accept a non-minimal length and then encode it back
/// differently. Every SM tag is a single byte, and none of the objects ICAO 9303 uses
/// is constructed, so a small walker is all this needs.
fn split_sm_objects(body: &[u8]) -> Result<Vec<SmObject>, SmError> {
    let mut objects = vec![];
    let mut position = 0;
    while position < body.len() {
        let start = position;
        let tag = body[position];
        // A tag whose low five bits are all set continues into the next byte. No SM
        // object does that.
        if tag & 0x1F == 0x1F {
            return Err(SmError::Malformed);
        }
        position += 1;
        let first = *body.get(position).ok_or(SmError::Malformed)?;
        position += 1;
        let length = match first {
            0x00..=0x7F => usize::from(first),
            0x81 => {
                let length = *body.get(position).ok_or(SmError::Malformed)?;
                position += 1;
                usize::from(length)
            }
            0x82 => {
                let bytes = body.get(position..position + 2).ok_or(SmError::Malformed)?;
                position += 2;
                usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
            }
            _ => return Err(SmError::Malformed),
        };
        let end = position.checked_add(length).ok_or(SmError::Malformed)?;
        if end > body.len() {
            return Err(SmError::Malformed);
        }
        objects.push(SmObject {
            tag,
            start,
            value: position..end,
        });
        position = end;
    }
    return Ok(objects);
}

/// Authenticate and decrypt a secured response.
///
/// `body` is the response without its trailing status word, `status` that word.
/// Returns the plaintext of DO'87', or nothing when the response carried no data.
///
/// ICAO 9303 p11 section 9.8.4 lays a response out as [DO'87'] [DO'99'] DO'8E'. The
/// one exception, section 9.8.5, is a card that detected an SM error: it answers with
/// the bare status word. Other refusals sometimes come back bare as well. A bare status
/// is not authenticated, so it is only believed when it is a refusal; a bare 9000 or
/// 61XX would let anyone between the reader and the card say a command succeeded.
pub fn unwrap_secure_response(
    body: &[u8],
    status: u16,
    sm: &mut SecureMessaging,
) -> Result<Vec<u8>, SmError> {
    // Increment SSC when we receive a secure RAPDU
    sm.bump_ssc();
    debug!("post-bump ssc: {:02x?}", sm.ssc());

    sm.refused_in_the_clear = body.is_empty();
    if body.is_empty() {
        if status == StatusCode::Ok as u16 || status >> 8 == 0x61 {
            return Err(SmError::MissingMac);
        }
        debug!(
            "Unauthenticated refusal {:04X} under secure messaging",
            status
        );
        return Ok(vec![]);
    }

    let objects = split_sm_objects(body)?;

    // [DO'85' or DO'87'] [DO'99'] DO'8E', in that order, each at most once, and
    // nothing else. DO'85' answers an odd INS, DO'87' an even one.
    let tags: Vec<u8> = objects.iter().map(|object| object.tag).collect();
    let (data_object, do_99, do_8e) = match tags.as_slice() {
        [0x8E] => (None, None, &objects[0]),
        [0x85 | 0x87, 0x8E] => (Some(&objects[0]), None, &objects[1]),
        [0x99, 0x8E] => (None, Some(&objects[0]), &objects[1]),
        [0x85 | 0x87, 0x99, 0x8E] => (Some(&objects[0]), Some(&objects[1]), &objects[2]),
        tags if !tags.contains(&0x8E) => return Err(SmError::MissingMac),
        _ => return Err(SmError::Malformed),
    };

    // The MAC covers the SSC and every object before DO'8E', as they were received.
    let mac_input = sm.pad(&[sm.ssc(), &body[..do_8e.start]].concat());
    let expected_mac = sm.mac(&mac_input);
    debug!("expected mac: {:02x?}", expected_mac);
    if body[do_8e.value.clone()] != expected_mac[..] {
        return Err(SmError::MacMismatch);
    }

    // DO'99' is optional, but when it is there it is the status that was authenticated,
    // and the plain one after it is only a copy anyone could have changed.
    if let Some(do_99) = do_99 {
        if body[do_99.value.clone()] != status.to_be_bytes() {
            return Err(SmError::StatusMismatch);
        }
    }

    let Some(data_object) = data_object else {
        return Ok(vec![]);
    };
    let value = &body[data_object.value.clone()];
    let cryptogram = if data_object.tag == 0x87 {
        // The first byte is the padding-content indicator. ICAO 9303 only allows
        // 0x01, padding method 2.
        let Some((&0x01, cryptogram)) = value.split_first() else {
            return Err(SmError::BadCryptogram);
        };
        cryptogram
    } else {
        // DO'85' has no indicator; its padding is always method 2.
        value
    };
    if cryptogram.is_empty() {
        return Err(SmError::BadCryptogram);
    }
    let decrypted = sm.decrypt(cryptogram).ok_or(SmError::BadCryptogram)?;
    let unpadded = padding_method_2_unpad_checked(&decrypted).ok_or(SmError::BadCryptogram)?;
    trace!("decrypted response: {:02x?}", unpadded);
    return Ok(unpadded);
}

pub const P1_SELECT_BY_EF: u8 = 0x02;
pub const P1_SELECT_BY_NAME: u8 = 0x04;
pub const P2_PROPRIETARY: u8 = 0x0C;

/// What a status word means, in words, for messages a person reads.
///
/// Status words whose second byte is a parameter (61XX, 6CXX, 63CX in ISO/IEC 7816-4)
/// are described with that parameter. Any other value is named from [`StatusCode`], and
/// one that is not listed there is said to be unknown rather than guessed at.
pub fn status_text(status_code: u16) -> String {
    let [sw1, sw2] = status_code.to_be_bytes();
    return match (sw1, sw2) {
        (0x61, _) => format!("{} bytes still available", sw2),
        (0x6C, _) => format!("wrong length, {} bytes available", sw2),
        (0x63, 0xC0..=0xCF) => format!("verification failed, {} tries left", sw2 & 0x0F),
        _ => match StatusCode::from_repr(status_code) {
            Some(known) => words(known.into()),
            None => "a status passauf does not know".to_string(),
        },
    };
}

/// "SecurityStatusNotSatisfied" to "security status not satisfied".
fn words(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push(' ');
        }
        out.push(c.to_ascii_lowercase());
    }
    return out;
}

pub fn get_status_code_bytes(data: &Vec<u8>) -> Vec<u8> {
    let status_code_start = data.len() - 2;
    return data[status_code_start..status_code_start + 2].to_vec();
}

pub fn get_status_code(data: &Vec<u8>) -> u16 {
    let status_code_bytes = get_status_code_bytes(data);
    return u16::from_be_bytes(status_code_bytes.try_into().unwrap());
}

pub fn get_status_code_repr(status_code_num: u16, panic_on_non_ok: bool) -> StatusCode {
    let status_code_repr = StatusCode::from_repr(status_code_num).unwrap();
    let status_code_name: &'static str = status_code_repr.into();
    trace!("Status code: {:x?} ({})", status_code_num, status_code_name);
    if panic_on_non_ok {
        error!("Status code: {:x?} ({})", status_code_num, status_code_name);
        assert!(status_code_repr == StatusCode::Ok);
    }
    return status_code_repr;
}

pub fn apdu_select_file_by_name(name: Vec<u8>) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::SelectFile as u8,
        p1: P1_SELECT_BY_NAME,
        p2: P2_PROPRIETARY,
        data: name,
        max_resp_len: 0,
    };
}

/// SELECT the master file, which takes no data (ICAO 9303 p10 section 3.6.1.1)
pub fn apdu_select_master_file() -> ApduCommand {
    return ApduCommand {
        p1: 0x00,
        ..apdu_select_file_by_name(vec![])
    };
}

pub fn apdu_select_file_by_ef(file_id: u16) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::SelectFile as u8,
        p1: P1_SELECT_BY_EF,
        p2: P2_PROPRIETARY,
        data: file_id.to_be_bytes().to_vec(),
        max_resp_len: 0,
    };
}

/// READ RECORD, for one record of the file selected (ICAO 9303 p10 section 3.7.2)
#[cfg(feature = "pace")]
pub fn apdu_read_record(number: u8) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::ReadRecord as u8,
        p1: number,
        // P1 is a record number, in the current file.
        p2: 0x04,
        data: vec![],
        // A record is as long as it is, and nothing says how long beforehand.
        max_resp_len: MAX_EXTENDED_RESPONSE,
    };
}

pub fn apdu_read_binary(offset: u16, bytes_to_read: u16) -> ApduCommand {
    let offset_bytes = offset.to_be_bytes();
    return ApduCommand {
        cla: 0,
        ins: Command::ReadBinary as u8,
        p1: offset_bytes[0],
        p2: offset_bytes[1],
        data: vec![],
        max_resp_len: bytes_to_read.into(),
    };
}

/// READ BINARY at an offset past what P1-P2 can hold (ICAO 9303 p10 section 3.6.6).
///
/// The offset goes in a DO'54' as short as it can be, and the answer comes back
/// wrapped in a DO'53', which `bytes_to_read` has to leave room for.
pub fn apdu_read_binary_at_offset(offset: usize, bytes_to_read: u16) -> ApduCommand {
    let offset_bytes = (offset as u32).to_be_bytes();
    let first = offset_bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(offset_bytes.len() - 1);
    let significant = &offset_bytes[first..];
    return ApduCommand {
        cla: 0,
        ins: Command::ReadBinaryOffset as u8,
        // Zero in both: the currently selected EF.
        p1: 0,
        p2: 0,
        data: [&[0x54, significant.len() as u8][..], significant].concat(),
        max_resp_len: bytes_to_read.into(),
    };
}

/// The data inside the DO'53' an odd INS READ BINARY answers with.
fn unwrap_offset_read(response: &[u8]) -> Option<Vec<u8>> {
    if *response.first()? != 0x53 {
        return None;
    }
    let (field_length, length) = helpers::asn1_parse_len(response.get(1..)?)?;
    let start = 1 + usize::from(field_length);
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    return Some(response.get(start..end)?.to_vec());
}

pub fn apdu_get_challenge() -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::GetChallenge as u8,
        p1: 0,
        p2: 0,
        data: vec![],
        max_resp_len: 8, // rnd.ic is 8 bytes
    };
}

/// MSE:Set AT, which selects and initializes PACE (ICAO 9303 p11 section 4.4.4.1)
///
/// The data objects are 0x80 for the protocol OID, 0x83 for the password
/// reference, and 0x84 for the domain parameter ID when the document offers
/// more than one set and the choice would otherwise be ambiguous.
#[cfg(feature = "pace")]
pub fn apdu_mse_set_at(
    protocol_oid: &[u8],
    password_reference: u8,
    parameter_id: Option<u64>,
) -> ApduCommand {
    let mut data = vec![];
    // 0x80: cryptographic mechanism reference, the OID's value with the 0x06
    // tag omitted.
    data.extend_from_slice(&[0x80, protocol_oid.len() as u8]);
    data.extend_from_slice(protocol_oid);
    // 0x83: reference of a public key / secret key, i.e. which password.
    data.extend_from_slice(&[0x83, 0x01, password_reference]);
    // 0x84: reference of a private key, i.e. which domain parameters.
    if let Some(parameter_id) = parameter_id {
        data.extend_from_slice(&[0x84, 0x01, parameter_id as u8]);
    }

    return ApduCommand {
        cla: 0,
        ins: Command::ManageSecurityEnvironment as u8,
        // Set Authentication Template for mutual authentication.
        p1: 0xC1,
        p2: 0xA4,
        data,
        // MSE:Set AT returns no data.
        max_resp_len: 0,
    };
}

/// MSE:Set AT for Chip Authentication (ICAO 9303 p11 section 6.2.4.2)
///
/// `key_reference` says which of the chip's keys to use, when it numbers them.
#[cfg(feature = "pace")]
pub fn apdu_mse_set_at_internal(protocol_oid: &[u8], key_reference: Option<&[u8]>) -> ApduCommand {
    let mut data = helpers::encode_ber(&[0x80], protocol_oid);
    if let Some(key_reference) = key_reference {
        data.extend(helpers::encode_ber(&[0x84], key_reference));
    }
    return ApduCommand {
        cla: 0,
        ins: Command::ManageSecurityEnvironment as u8,
        // Set Authentication Template for internal authentication.
        p1: 0x41,
        p2: 0xA4,
        data,
        max_resp_len: 0,
    };
}

/// MSE:Set KAT, all of Chip Authentication with 3DES in one command (ICAO 9303 p11
/// section 6.2.4.1)
#[cfg(feature = "pace")]
pub fn apdu_mse_set_kat(ephemeral_public_key: &[u8], key_reference: Option<&[u8]>) -> ApduCommand {
    let mut data = helpers::encode_ber(&[0x91], ephemeral_public_key);
    if let Some(key_reference) = key_reference {
        data.extend(helpers::encode_ber(&[0x84], key_reference));
    }
    return ApduCommand {
        cla: 0,
        ins: Command::ManageSecurityEnvironment as u8,
        // Set Key Agreement Template for computation.
        p1: 0x41,
        p2: 0xA6,
        data,
        max_resp_len: 0,
    };
}

/// One GENERAL AUTHENTICATE of the PACE chain (ICAO 9303 p11 section 4.4.4.2)
///
/// The protocol data objects are wrapped in a Dynamic Authentication Data
/// object (tag 0x7C). Every command but the last one in the chain sets the
/// command chaining bit.
///
/// The chip answers a public key with one of its own, so a key long enough to make the
/// command extended (2048-bit DH) needs an answer longer than 256 bytes.
#[cfg(feature = "pace")]
pub fn apdu_general_authenticate(inner_data: Vec<u8>, is_last: bool) -> ApduCommand {
    let data = helpers::encode_ber(&[0x7C], &inner_data);
    return ApduCommand {
        cla: if is_last { 0 } else { CLA_COMMAND_CHAINING },
        ins: Command::GeneralAuthenticate as u8,
        // Keys and protocol implicitly known.
        p1: 0,
        p2: 0,
        // 256 is written as a single 0x00, as in the worked examples.
        max_resp_len: if data.len() > 255 {
            MAX_EXTENDED_RESPONSE
        } else {
            256
        },
        data,
    };
}

/// Ask the chip to sign a challenge (ICAO 9303 p11 section 6.1.3)
///
/// `extended` is for a signature too long for a short response.
#[cfg(feature = "pace")]
pub fn apdu_internal_authenticate(challenge: &[u8], extended: bool) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::InternalAuthenticate as u8,
        p1: 0,
        p2: 0,
        data: challenge.to_vec(),
        max_resp_len: if extended { MAX_EXTENDED_RESPONSE } else { 256 },
    };
}

/// MSE:Set DST, naming the key to check the next certificate with (ICAO 9303 p11 section
/// 7.1.5.1)
#[cfg(feature = "pace")]
pub fn apdu_mse_set_dst(key_reference: &[u8]) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::ManageSecurityEnvironment as u8,
        p1: 0x81,
        p2: 0xB6,
        data: helpers::encode_ber(&[0x83], key_reference),
        max_resp_len: 0,
    };
}

/// PSO:Verify Certificate (section 7.1.5.2)
#[cfg(feature = "pace")]
pub fn apdu_verify_certificate(body_and_signature: Vec<u8>) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::PerformSecurityOperation as u8,
        p1: 0x00,
        p2: 0xBE,
        data: body_and_signature,
        max_resp_len: 0,
    };
}

/// MSE:Set AT for Terminal Authentication, naming the terminal's key (section 7.1.5.3)
#[cfg(feature = "pace")]
pub fn apdu_mse_set_at_external(key_reference: &[u8]) -> ApduCommand {
    return ApduCommand {
        p2: 0xA4,
        ..apdu_mse_set_dst(key_reference)
    };
}

/// EXTERNAL AUTHENTICATE with the terminal's signature, which has no answer to wait for
/// (section 7.1.5.5)
#[cfg(feature = "pace")]
pub fn apdu_prove_terminal(signature: Vec<u8>) -> ApduCommand {
    return ApduCommand {
        max_resp_len: 0,
        ..apdu_external_authentication(signature)
    };
}

pub fn apdu_external_authentication(data: Vec<u8>) -> ApduCommand {
    return ApduCommand {
        cla: 0,
        ins: Command::ExternalAuthentication as u8,
        p1: 0,
        p2: 0,
        data: data,
        // magic length from ICAO 9303 p11 (0x28)
        max_resp_len: 40,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ICAO 9303 p11 section 9.8.4: DO'97' holds one byte for a short command and two
    /// for an extended one, and never the marker an unsecured command opens with.
    #[test]
    fn a_long_response_is_asked_for_in_extended_form() {
        let command = |max_resp_len| ApduCommand {
            cla: 0,
            ins: 0x88,
            p1: 0,
            p2: 0,
            data: vec![0xAA; 8],
            max_resp_len,
        };
        let plain = [&[0x00, 0x88, 0, 0, 0, 0, 8][..], &[0xAA; 8], &[0, 0]].concat();
        assert_eq!(command(MAX_EXTENDED_RESPONSE).serialize(), plain);

        let secured = |max_resp_len| {
            let mut sm = SecureMessaging::new_bac(vec![0x11; 16], vec![0x22; 16], 0);
            return command(max_resp_len).secure_serialize(&mut sm);
        };
        // A command only secure messaging makes long. DO'97' stays as it was.
        let mut sm = SecureMessaging::new_bac(vec![0x11; 16], vec![0x22; 16], 0);
        let mut grown = command(256);
        grown.data = vec![0xAA; 250];
        let grown = grown.secure_serialize(&mut sm);
        assert_eq!(grown[4], 0);
        assert_eq!(
            grown[grown.len() - 15..grown.len() - 12],
            [0x97, 0x01, 0x00]
        );
        assert_eq!(grown[grown.len() - 2..], [0x00, 0x00]);

        // DO'87' takes 19 bytes and DO'8E' 10.
        let short = secured(256);
        assert_eq!(short[4], 19 + 3 + 10);
        assert_eq!(short[5 + 19..5 + 22], [0x97, 0x01, 0x00]);
        assert_eq!(short.len(), 5 + 32 + 1);
        let long = secured(MAX_EXTENDED_RESPONSE);
        assert_eq!(long[4..7], [0, 0, 19 + 4 + 10]);
        assert_eq!(long[7 + 19..7 + 23], [0x97, 0x02, 0x00, 0x00]);
        assert_eq!(long[7 + 33..], [0x00, 0x00]);
    }

    #[test]
    fn status_text_names_listed_status_words() {
        assert_eq!(status_text(0x9000), "ok");
        assert_eq!(status_text(0x6982), "security status not satisfied");
        assert_eq!(status_text(0x6A80), "wrong data");
        assert_eq!(status_text(0x6A86), "incorrect p1 p2");
    }

    #[test]
    fn status_text_reads_the_parameter_byte() {
        assert_eq!(status_text(0x6110), "16 bytes still available");
        assert_eq!(status_text(0x6C00), "wrong length, 0 bytes available");
        assert_eq!(status_text(0x63C2), "verification failed, 2 tries left");
    }

    #[test]
    fn status_text_does_not_guess() {
        assert_eq!(status_text(0x6FFF), "a status passauf does not know");
    }

    #[test]
    fn unexpected_status_says_what_it_means() {
        assert_eq!(
            ExchangeError::UnexpectedStatus(0x6982).to_string(),
            "The card answered with status 6982 (security status not satisfied)."
        );
    }

    /// A card that answers every command through a closure, and counts them.
    struct FakeCard<F: FnMut(&[u8]) -> Option<Vec<u8>>> {
        answer: F,
        sent: usize,
    }

    impl<F: FnMut(&[u8]) -> Option<Vec<u8>>> Drop for FakeCard<F> {
        fn drop(&mut self) {}
    }

    impl<F: FnMut(&[u8]) -> Option<Vec<u8>>> Smartcard for FakeCard<F> {
        fn exchange_command(&mut self, data: &Vec<u8>) -> Option<Vec<u8>> {
            return self.exchange_apdu(data);
        }

        // Deliberately does not check the length, as PC/SC does not.
        fn exchange_apdu(&mut self, data: &Vec<u8>) -> Option<Vec<u8>> {
            self.sent += 1;
            return (self.answer)(data);
        }
    }

    fn fake_card<F: FnMut(&[u8]) -> Option<Vec<u8>>>(answer: F) -> Box<FakeCard<F>> {
        return Box::new(FakeCard { answer, sent: 0 });
    }

    /// A card that has left the field is an error to hand back, not a panic.
    #[test]
    fn no_response_is_an_error() {
        let mut card = fake_card(|_| None);
        assert_eq!(
            apdu_get_challenge().exchange(&mut card, false),
            Err(ExchangeError::NoResponse)
        );
    }

    /// One byte cannot hold a status word, and slicing two off it would underflow.
    #[test]
    fn a_response_without_a_status_word_is_an_error() {
        for response in [vec![], vec![0x90]] {
            let mut card = fake_card(move |_| Some(response.clone()));
            assert_eq!(
                apdu_get_challenge().exchange(&mut card, false),
                Err(ExchangeError::NoResponse)
            );
        }
    }

    /// Asking for anything but 0x9000 to be an error makes it one, rather than an
    /// assertion.
    #[test]
    fn error_on_status_returns_the_status() {
        let mut card = fake_card(|_| Some(vec![0x6A, 0x82]));
        assert_eq!(
            apdu_select_file_by_ef(0x011E).exchange(&mut card, true),
            Err(ExchangeError::UnexpectedStatus(0x6A82))
        );
        assert_eq!(
            apdu_select_file_by_ef(0x011E).exchange(&mut card, false),
            Ok((vec![], 0x6A82))
        );
    }

    /// A card that keeps answering 6C gets one resend with the length it named, and
    /// then its status back, rather than being asked forever.
    #[test]
    fn a_repeated_6c_is_resent_once() {
        let mut card = fake_card(|_| Some(vec![0x6C, 0x00]));
        let mut apdu = apdu_get_challenge();
        assert_eq!(apdu.exchange(&mut card, false), Ok((vec![], 0x6C00)));
        assert_eq!(card.sent, 2);
        // 6C00 names 256 bytes, not "no Le".
        assert_eq!(apdu.max_resp_len, 256);
    }

    /// The ordinary case: one 6C, then the answer.
    #[test]
    fn a_6c_is_resent_with_the_length_it_names() {
        let mut card = fake_card(|apdu: &[u8]| match apdu.last() {
            Some(0x04) => Some(vec![0xAA, 0xBB, 0xCC, 0xDD, 0x90, 0x00]),
            _ => Some(vec![0x6C, 0x04]),
        });
        assert_eq!(
            apdu_get_challenge().exchange(&mut card, false),
            Ok((vec![0xAA, 0xBB, 0xCC, 0xDD], 0x9000))
        );
        assert_eq!(card.sent, 2);
    }

    /// A file the document does not have is not an error, and a document that stopped
    /// answering is.
    #[test]
    fn reading_tells_a_missing_file_from_a_missing_card() {
        let dg_info = &types::DATA_GROUPS[0];

        let mut card = fake_card(|_| Some(vec![0x6A, 0x82]));
        assert_eq!(select_and_read_file(&mut card, dg_info, None), Ok(None));

        // Selecting works, reading does not.
        let mut card = fake_card(|apdu| match apdu[1] {
            0xA4 => Some(vec![0x90, 0x00]),
            _ => None,
        });
        assert_eq!(
            select_and_read_file(&mut card, dg_info, None),
            Err(ExchangeError::NoResponse)
        );
    }

    use crate::secure_messaging::SmAlgorithm;

    /// A reader's session and the card's copy of it, keyed alike and in step.
    fn session_pair(algorithm: SmAlgorithm) -> (SecureMessaging, SecureMessaging) {
        let make = || {
            SecureMessaging::new(
                algorithm,
                vec![0x11u8; algorithm.key_length()],
                vec![0x22u8; algorithm.key_length()],
            )
        };
        return (make(), make());
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let length = match value.len() {
            0..=0x7F => vec![value.len() as u8],
            _ => vec![0x81, value.len() as u8],
        };
        return [vec![tag], length, value.to_vec()].concat();
    }

    /// Wrap a response the way the card does, from the objects before DO'8E'.
    fn seal(card: &mut SecureMessaging, objects: Vec<u8>) -> Vec<u8> {
        let mac = card.mac(&card.pad(&[card.ssc(), &objects].concat()));
        return [objects, tlv(0x8E, &mac)].concat();
    }

    fn do_87(card: &SecureMessaging, plaintext: &[u8]) -> Vec<u8> {
        let cryptogram = card.encrypt(&card.pad(plaintext));
        return tlv(0x87, &[&[0x01u8][..], &cryptogram].concat());
    }

    #[test]
    fn a_sealed_response_decrypts_for_every_algorithm() {
        for algorithm in [
            SmAlgorithm::Tdes,
            SmAlgorithm::Aes128,
            SmAlgorithm::Aes192,
            SmAlgorithm::Aes256,
        ] {
            let (mut reader, mut card) = session_pair(algorithm);
            card.bump_ssc();
            let objects = [do_87(&card, b"passauf"), tlv(0x99, &[0x90, 0x00])].concat();
            let body = seal(&mut card, objects);
            assert_eq!(
                unwrap_secure_response(&body, 0x9000, &mut reader),
                Ok(b"passauf".to_vec())
            );
        }
    }

    #[test]
    fn data_without_a_mac_is_refused() {
        let (mut reader, mut card) = session_pair(SmAlgorithm::Aes128);
        card.bump_ssc();
        let body = [do_87(&card, b"forged"), tlv(0x99, &[0x90, 0x00])].concat();
        assert_eq!(
            unwrap_secure_response(&body, 0x9000, &mut reader),
            Err(SmError::MissingMac)
        );
        // Nor does plaintext dressed as nothing at all get through.
        let (mut reader, _) = session_pair(SmAlgorithm::Aes128);
        assert_eq!(
            unwrap_secure_response(&[0x30, 0x02, 0x01, 0x02], 0x9000, &mut reader),
            Err(SmError::MissingMac)
        );
    }

    #[test]
    fn a_bare_status_is_believed_only_as_a_refusal() {
        let (mut reader, _) = session_pair(SmAlgorithm::Aes128);
        assert_eq!(
            unwrap_secure_response(&[], 0x9000, &mut reader),
            Err(SmError::MissingMac)
        );
        assert_eq!(
            unwrap_secure_response(&[], 0x6110, &mut reader),
            Err(SmError::MissingMac)
        );
        assert_eq!(unwrap_secure_response(&[], 0x6A82, &mut reader), Ok(vec![]));
        assert_eq!(unwrap_secure_response(&[], 0x6988, &mut reader), Ok(vec![]));
    }

    #[test]
    fn a_wrong_mac_is_an_error_not_a_panic() {
        let (mut reader, mut card) = session_pair(SmAlgorithm::Tdes);
        card.bump_ssc();
        let mut body = seal(&mut card, tlv(0x99, &[0x90, 0x00]));
        let last = body.len() - 1;
        body[last] ^= 0x01;
        assert_eq!(
            unwrap_secure_response(&body, 0x9000, &mut reader),
            Err(SmError::MacMismatch)
        );
    }

    #[test]
    fn the_plain_status_must_match_the_authenticated_one() {
        let (mut reader, mut card) = session_pair(SmAlgorithm::Aes128);
        card.bump_ssc();
        let body = seal(&mut card, tlv(0x99, &[0x90, 0x00]));
        assert_eq!(
            unwrap_secure_response(&body, 0x6A82, &mut reader),
            Err(SmError::StatusMismatch)
        );
    }

    #[test]
    fn the_mac_covers_the_bytes_as_received() {
        // A non-minimal length is unusual but valid BER, and the card MACs it as sent.
        let (mut reader, mut card) = session_pair(SmAlgorithm::Aes128);
        card.bump_ssc();
        let cryptogram = card.encrypt(&card.pad(b"long form"));
        let value = [&[0x01u8][..], &cryptogram].concat();
        let objects = [
            vec![0x87, 0x81, value.len() as u8],
            value,
            tlv(0x99, &[0x90, 0x00]),
        ]
        .concat();
        let body = seal(&mut card, objects);
        assert_eq!(
            unwrap_secure_response(&body, 0x9000, &mut reader),
            Ok(b"long form".to_vec())
        );
    }

    #[test]
    fn malformed_responses_are_errors_not_panics() {
        let cases: [(&[u8], SmError); 6] = [
            // A three byte tag.
            (&[0x1F, 0x81, 0x01, 0x00], SmError::Malformed),
            // A length running past the end.
            (&[0x87, 0x10, 0x01], SmError::Malformed),
            (&[0x87], SmError::Malformed),
            (&[0x85, 0x00, 0x85, 0x00, 0x8E, 0x00], SmError::Malformed),
            // Out of order.
            (&[0x8E, 0x00, 0x99, 0x02, 0x90, 0x00], SmError::Malformed),
            // Twice.
            (&[0x8E, 0x00, 0x8E, 0x00], SmError::Malformed),
        ];
        for (body, error) in cases {
            let (mut reader, _) = session_pair(SmAlgorithm::Aes128);
            assert_eq!(
                unwrap_secure_response(body, 0x9000, &mut reader),
                Err(error),
                "{:02X?}",
                body
            );
        }
    }

    #[test]
    fn a_bad_cryptogram_is_an_error_not_a_panic() {
        for value in [
            vec![],
            vec![0x02, 0x00],
            vec![0x01],
            vec![0x01, 0x00, 0x00, 0x00],
        ] {
            let (mut reader, mut card) = session_pair(SmAlgorithm::Aes128);
            card.bump_ssc();
            let body = seal(
                &mut card,
                [tlv(0x87, &value), tlv(0x99, &[0x90, 0x00])].concat(),
            );
            assert_eq!(
                unwrap_secure_response(&body, 0x9000, &mut reader),
                Err(SmError::BadCryptogram),
                "{:02X?}",
                value
            );
        }
        // Whole blocks that do not end in padding method 2.
        let (mut reader, mut card) = session_pair(SmAlgorithm::Aes128);
        card.bump_ssc();
        let cryptogram = card.encrypt(&[0x41u8; 16]);
        let objects = [
            tlv(0x87, &[&[0x01u8][..], &cryptogram].concat()),
            tlv(0x99, &[0x90, 0x00]),
        ]
        .concat();
        let body = seal(&mut card, objects);
        assert_eq!(
            unwrap_secure_response(&body, 0x9000, &mut reader),
            Err(SmError::BadCryptogram)
        );
    }

    /// A card holding one file, answering SELECT and plain READ BINARY over it.
    fn file_card(file: Vec<u8>) -> Box<FakeCard<impl FnMut(&[u8]) -> Option<Vec<u8>>>> {
        return fake_card(move |apdu: &[u8]| {
            if apdu[1] == Command::SelectFile as u8 {
                return Some(vec![0x90, 0x00]);
            }
            let wanted = |le: u8| match le {
                0 => 256,
                length => usize::from(length),
            };
            let mut response = if apdu[1] == Command::ReadBinary as u8 {
                let offset = usize::from(u16::from_be_bytes([apdu[2], apdu[3]]));
                assert!(
                    offset <= 0x7FFF,
                    "offset {:X} would select by short EF",
                    offset
                );
                let end = min(offset + wanted(apdu[4]), file.len());
                // Documents that will not let the two forms overlap.
                assert!(end <= 0x8000, "plain READ BINARY past 32 767");
                file[offset.min(end)..end].to_vec()
            } else {
                assert_eq!(apdu[1], Command::ReadBinaryOffset as u8);
                // CLA INS P1 P2 Lc 54 L offset... Le
                let lc = usize::from(apdu[4]);
                let data = &apdu[5..5 + lc];
                assert_eq!(data[0], 0x54);
                let offset = data[2..]
                    .iter()
                    .fold(0usize, |offset, byte| (offset << 8) | usize::from(*byte));
                assert!(
                    offset > 0x7FFF,
                    "odd INS for an offset plain READ BINARY reaches"
                );
                let le = wanted(apdu[5 + lc]);
                let end = min(offset + le - 3, file.len());
                let chunk = &file[offset.min(end)..end];
                let mut wrapped = vec![0x53];
                if chunk.len() < 0x80 {
                    wrapped.push(chunk.len() as u8);
                } else {
                    wrapped.extend_from_slice(&[0x81, chunk.len() as u8]);
                }
                wrapped.extend_from_slice(chunk);
                assert!(wrapped.len() <= le, "the DO'53' overran Le");
                wrapped
            };
            response.extend_from_slice(&[0x90, 0x00]);
            return Some(response);
        });
    }

    fn some_file() -> &'static types::DataGroup {
        return &types::DATA_GROUPS[0];
    }

    #[test]
    fn reads_a_file_over_several_commands() {
        let body: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let file = [vec![0x75, 0x82, 0x02, 0x58], body].concat();
        let mut card = file_card(file.clone());
        assert_eq!(
            select_and_read_file(&mut card, some_file(), None),
            Ok(Some(file))
        );
    }

    #[test]
    fn says_how_much_of_a_file_has_arrived() {
        let file = [vec![0x75, 0x82, 0x02, 0x58], vec![0xAB; 600]].concat();
        let mut card = file_card(file.clone());
        let mut seen = Vec::new();
        select_and_read_file_reporting(&mut card, some_file(), None, &mut |read, length| {
            seen.push((read, length));
        })
        .unwrap();

        // The header alone, then at least two more pieces.
        assert_eq!(seen[0], (5, file.len()));
        assert!(seen.len() > 2, "{:?}", seen);
        assert!(seen.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(seen.iter().all(|(_, length)| *length == file.len()));
        assert_eq!(seen.last(), Some(&(file.len(), file.len())));
    }

    /// EF.DIR is one template after another, and only the first says how long it is.
    #[test]
    fn reads_every_object_of_a_list() {
        let dir = &types::DATA_GROUPS[types::DataGroupEnum::EFDir as usize];
        let application = |last: u8| {
            let mut template = vec![0x61, 0x09, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x02, 0x47];
            template.extend([0x10, last]);
            return template;
        };
        let long = [vec![0x7F, 0x66, 0x82, 0x01, 0x2C], vec![0x55; 300]].concat();
        let short = vec![0x43, 0x01, 0xB8];
        for (objects, trailing) in [
            (vec![application(1)], vec![]),
            (vec![application(1), application(2), application(3)], vec![]),
            (vec![application(1), long.clone(), application(2)], vec![]),
            // The first read takes five bytes, more than the first object here.
            (vec![short.clone(), short.clone(), application(1)], vec![]),
            (vec![application(1), short.clone()], vec![0x00; 40]),
            (vec![application(1), short.clone()], vec![0xFF; 40]),
            // One that claims more than the file has.
            (vec![application(1), short.clone()], vec![0x61, 0x20, 0x01]),
            (vec![application(1)], vec![0x61]),
        ] {
            let whole = objects.concat();
            let file = [whole.clone(), trailing].concat();
            for end_status in [[0x62, 0x82], [0x6B, 0x00], [0x67, 0x00]] {
                let file = file.clone();
                let mut card = fake_card(move |apdu: &[u8]| {
                    if apdu[1] == 0xA4 {
                        return Some(vec![0x90, 0x00]);
                    }
                    let offset = usize::from(u16::from_be_bytes([apdu[2], apdu[3]]));
                    let wanted = usize::from(apdu[4]);
                    let rest = &file[offset.min(file.len())..];
                    if rest.len() >= wanted {
                        return Some([&rest[..wanted], &[0x90, 0x00]].concat());
                    }
                    // A card that warns hands over what there is; the others refuse.
                    return Some(match end_status[0] {
                        0x62 => [rest, &end_status].concat(),
                        _ => end_status.to_vec(),
                    });
                });
                assert_eq!(
                    select_and_read_file(&mut card, dir, None),
                    Ok(Some(whole.clone()))
                );
            }
        }
    }

    /// Past 32 767 bytes plain READ BINARY would select a file by short EF instead,
    /// so the rest comes through the odd INS form.
    #[test]
    fn reads_a_file_past_32_kib() {
        let length = 40_000usize;
        let body: Vec<u8> = (0..length).map(|i| (i * 7) as u8).collect();
        let header = vec![0x75, 0x82, (length >> 8) as u8, length as u8];
        let file = [header, body].concat();
        let mut card = file_card(file.clone());
        assert_eq!(
            select_and_read_file(&mut card, some_file(), None),
            Ok(Some(file))
        );
    }

    #[test]
    fn the_offset_object_is_as_short_as_it_can_be() {
        assert_eq!(
            apdu_read_binary_at_offset(0x8000, 0x10).data,
            vec![0x54, 0x02, 0x80, 0x00]
        );
        assert_eq!(
            apdu_read_binary_at_offset(0x012345, 0x10).data,
            vec![0x54, 0x03, 0x01, 0x23, 0x45]
        );
    }

    /// DO'85' answers an odd INS, with no padding-content indicator.
    #[test]
    fn a_sealed_do_85_response_decrypts() {
        let (mut reader, mut card) = session_pair(SmAlgorithm::Aes128);
        card.bump_ssc();
        let cryptogram = card.encrypt(&card.pad(&[0x53, 0x02, 0xAB, 0xCD]));
        let body = seal(
            &mut card,
            [tlv(0x85, &cryptogram), tlv(0x99, &[0x90, 0x00])].concat(),
        );
        assert_eq!(
            unwrap_secure_response(&body, 0x9000, &mut reader),
            Ok(vec![0x53, 0x02, 0xAB, 0xCD])
        );
    }

    #[test]
    fn an_odd_ins_command_is_sent_in_do_85() {
        let (mut reader, _) = session_pair(SmAlgorithm::Aes128);
        let apdu = apdu_read_binary_at_offset(0x8000, 0x10).secure_serialize(&mut reader);
        // CLA INS P1 P2 Lc, then the first data object.
        assert_eq!(apdu[1], 0xB1);
        assert_eq!(apdu[5], 0x85);
        // 16 bytes of cryptogram, no indicator byte.
        assert_eq!(apdu[6], 0x10);
    }

    /// A success with nothing in it used to be asked for again, forever.
    #[test]
    fn an_empty_success_ends_the_read() {
        let mut card = fake_card(|_| Some(vec![0x90, 0x00]));
        assert_eq!(select_and_read_file(&mut card, some_file(), None), Ok(None));
        assert!(card.sent < 5);
    }

    /// Too little of a header to read a length from, an indefinite length, and a
    /// length past the cap all end the read instead of panicking.
    #[test]
    fn unreadable_headers_end_the_read() {
        for header in [
            vec![0x75],
            vec![0x75, 0x82, 0x01],
            vec![0x75, 0x80, 0x00, 0x00, 0x00],
            vec![0x75, 0x84, 0x00, 0x00, 0x10, 0x00],
            vec![0x75, 0x83, 0xFF, 0xFF, 0xFF],
        ] {
            let mut card = file_card(header.clone());
            assert_eq!(
                select_and_read_file(&mut card, some_file(), None),
                Ok(None),
                "{:02X?}",
                header
            );
        }
    }

    #[test]
    fn file_length_counts_tag_length_and_value() {
        assert_eq!(file_length_from_header(&[0x60, 0x16]), Some(0x18));
        assert_eq!(
            file_length_from_header(&[0x77, 0x82, 0x06, 0x00]),
            Some(0x604)
        );
        // Two byte tag.
        assert_eq!(
            file_length_from_header(&[0x7F, 0x61, 0x81, 0x80]),
            Some(0x84)
        );
        assert_eq!(file_length_from_header(&[]), None);
        assert_eq!(file_length_from_header(&[0x7F]), None);
    }

    /// A length near u32::MAX must be refused, not wrapped to something small on a
    /// 32-bit device.
    #[test]
    fn file_length_refuses_a_length_that_would_overflow() {
        assert_eq!(
            file_length_from_header(&[0x77, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]),
            None
        );
    }
}
