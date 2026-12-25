//! Reading a document from end to end.
//!
//! [`read_document`] runs the whole flow against an already-selected card:
//! read EF.CardAccess, authenticate with PACE or BAC, select the LDS1 applet,
//! then read and check every file the document says it has. It reports what it
//! found rather than printing it, so a caller that isn't a terminal can do
//! something else with the result.

use simplelog::{error, info, warn};
use std::fmt;
use std::path::{Path, PathBuf};

use crate::iso7816;
#[cfg(feature = "pace")]
use crate::lds2::Lds2Application;
#[cfg(feature = "pace")]
use crate::pace::ChipAuthenticationProof;
use crate::secure_messaging::SecureMessaging;
use crate::smartcard_abstractions::Smartcard;
#[cfg(feature = "pace")]
use crate::terminal_authentication::{self, SessionBinding, TerminalCredentials};
use crate::types::{self, DataGroupEnum, ParsedDataGroup};
#[cfg(feature = "pace")]
use crate::types::{SecurityInfo, SecurityInfoContent};
use crate::{helpers, icao9303, lds2};

/// What the reader knows about the document, which is what unlocks it.
///
/// Both are printed on the document itself: the MRZ fields in the machine
/// readable zone, the CAN usually somewhere on the front.
#[derive(Debug, Clone)]
pub enum AccessKey {
    /// The three MRZ fields. BAC accepts only this, PACE accepts it too.
    Mrz {
        document_number: String,
        /// YYMMDD
        date_of_birth: String,
        /// YYMMDD
        date_of_expiry: String,
    },
    /// The Card Access Number. PACE only, there is no BAC fallback for it.
    Can(String),
}

impl AccessKey {
    #[cfg(feature = "pace")]
    fn to_pace_password(&self) -> crate::pace::password::Password {
        return match self {
            AccessKey::Mrz {
                document_number,
                date_of_birth,
                date_of_expiry,
            } => crate::pace::password::Password::Mrz {
                document_number: document_number.clone(),
                date_of_birth: date_of_birth.clone(),
                date_of_expiry: date_of_expiry.clone(),
            },
            AccessKey::Can(card_access_number) => {
                crate::pace::password::Password::Can(card_access_number.clone())
            }
        };
    }
}

/// How much to read, and what to do with it.
#[derive(Debug, Clone)]
pub struct ReadOptions {
    pub access_key: AccessKey,
    /// Read the data groups that hold images (DG2/3/4 and DG5) as well.
    /// These are much larger than the rest, so a read that only wants the
    /// printed details is considerably quicker without them.
    pub read_binary_files: bool,
    /// Where to write each file's contents, if anywhere, with any images that are in it
    /// next to it. They are in [`FileRead::dumped`] either way, so a caller that would
    /// rather not have a document on disk leaves this out.
    pub dump_path: Option<PathBuf>,
    /// Prefixed to the name of everything in [`FileRead::dumped`], to keep documents apart.
    pub file_prefix: String,
    /// Have the parsers print what they found, which is the CLI's output.
    pub print: bool,
    /// When the document offers PACE and PACE fails, stop with
    /// [`SessionError::PaceFailed`] instead of falling back to BAC. Off by default,
    /// since BAC is what a reader without PACE would do anyway; a caller that wants to
    /// know a document refused PACE, rather than find it in the warnings, turns it on.
    pub require_pace: bool,
    /// Certificates and a key to run Terminal Authentication with, for the files only
    /// some readers may have. This can change what the chip accepts for good: see
    /// [`crate::terminal_authentication`].
    #[cfg(feature = "pace")]
    pub terminal: Option<TerminalCredentials>,
}

impl Default for ReadOptions {
    fn default() -> Self {
        return ReadOptions {
            access_key: AccessKey::Can(String::new()),
            read_binary_files: false,
            dump_path: None,
            file_prefix: "document".to_string(),
            print: false,
            require_pace: false,
            #[cfg(feature = "pace")]
            terminal: None,
        };
    }
}

/// Where a read has got to, for a caller that wants to say so.
#[derive(Debug, Clone)]
pub enum Progress {
    /// Reading EF.CardAccess to find out what the document offers.
    ReadingCardAccess,
    /// Running PACE or BAC.
    Authenticating,
    /// A session is up. The string names how it was established.
    Authenticated(String),
    /// Reading one file, named as the document names it, and which of how many it is.
    ///
    /// Only the data groups are counted: nothing says how many there are until EF.COM
    /// and EF.SOD, which come first, have been read. Sent again for the same file each
    /// time more of it arrives.
    ReadingFile(&'static str, Option<FileCount>),
    /// Checking that the chip holds the private key for a key it published, and showing it
    /// the terminal's certificates if there are any.
    ///
    /// Has the count of the last file while there are more to read once this is done.
    CheckingChip(Option<FileCount>),
    /// Holding the data groups against EF.SOD.
    Checking,
    Done,
}

/// Which file a read is on, counting from one, out of how many it will read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileCount {
    pub number: usize,
    pub total: usize,
    /// How many bytes of this file have arrived.
    pub bytes_read: usize,
    /// How many it has, or zero until its header has been read.
    pub file_length: usize,
}

impl fmt::Display for Progress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        return match self {
            Progress::ReadingCardAccess => write!(f, "Reading EF.CardAccess"),
            Progress::Authenticating => write!(f, "Authenticating"),
            Progress::Authenticated(method) => write!(f, "Authenticated with {}", method),
            Progress::ReadingFile(name, _) => write!(f, "Reading {}", name),
            Progress::CheckingChip(_) => write!(f, "Checking the chip"),
            Progress::Checking => write!(f, "Checking data group hashes"),
            Progress::Done => write!(f, "Done"),
        };
    }
}

/// A read that could not be started or could not get far enough to be useful.
///
/// Anything that only affects part of a document is reported in
/// [`DocumentRead`] instead, since the rest of the read is still worth having.
#[derive(Debug)]
pub enum SessionError {
    /// Neither PACE nor BAC established a session. Nearly always a wrong
    /// document number, date of birth, date of expiry or CAN.
    AuthenticationFailed(String),
    /// A CAN was given for a document that does not offer PACE. A CAN cannot be
    /// used with BAC, which wants the MRZ fields instead.
    CanNeedsPace,
    /// A CAN was given but this build has no PACE support.
    PaceUnavailable,
    /// The CAN given is not all digits, so it was not tried.
    InvalidCan,
    /// EF.COM did not come back, so there is no list of what to read.
    NoFileList,
    /// The document stopped answering part way through, almost always because it
    /// moved out of the reader's field. Worth trying again unchanged.
    CardLost,
    /// The document refused a step the read cannot go on without, with this status.
    UnexpectedStatus(u16),
    /// The document offers PACE, PACE failed, and [`ReadOptions::require_pace`] was set,
    /// so BAC was not tried.
    PaceFailed(String),
    /// BAC failed for a reason other than the details given, such as a document that
    /// will not start it.
    BacFailed(String),
    /// A response under secure messaging failed authentication. Either the radio link
    /// garbled it or something between reader and document altered it; either way the
    /// session is over.
    SecureMessaging(iso7816::SmError),
}

impl From<iso7816::ExchangeError> for SessionError {
    fn from(error: iso7816::ExchangeError) -> Self {
        return match error {
            iso7816::ExchangeError::NoResponse => SessionError::CardLost,
            iso7816::ExchangeError::UnexpectedStatus(status_code) => {
                SessionError::UnexpectedStatus(status_code)
            }
            iso7816::ExchangeError::SecureMessaging(error) => SessionError::SecureMessaging(error),
        };
    }
}

impl SessionError {
    /// A short, stable name for what went wrong.
    ///
    /// The app decides what to offer from this rather than from the sentence below:
    /// wrong details and a document that slipped are both "could not read it", but one
    /// of them is worth trying again unchanged and the other is not.
    pub fn kind(&self) -> &'static str {
        return match self {
            SessionError::AuthenticationFailed(_) => "authentication",
            SessionError::CanNeedsPace => "canNeedsPace",
            SessionError::PaceUnavailable => "paceUnavailable",
            SessionError::InvalidCan => "invalidCan",
            SessionError::NoFileList => "noFileList",
            SessionError::CardLost => "cardLost",
            SessionError::UnexpectedStatus(_) => "unexpectedStatus",
            SessionError::PaceFailed(_) => "paceFailed",
            SessionError::BacFailed(_) => "bacFailed",
            SessionError::SecureMessaging(_) => "secureMessaging",
        };
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        return match self {
            SessionError::AuthenticationFailed(detail) => {
                write!(f, "Could not authenticate with the document: {}", detail)
            }
            SessionError::CanNeedsPace => write!(
                f,
                "This document does not offer PACE, and a CAN cannot be used with BAC, which \
                 needs the document number, date of birth and date of expiry instead."
            ),
            SessionError::PaceUnavailable => write!(
                f,
                "A CAN needs PACE, which was disabled at compile time in this build."
            ),
            SessionError::InvalidCan => write!(
                f,
                "A CAN can only contain digits, so this one was not tried on the document."
            ),
            SessionError::BacFailed(detail) => {
                write!(f, "Basic Access Control failed: {}.", detail)
            }
            SessionError::NoFileList => write!(
                f,
                "Could not read EF.COM or EF.SOD, so there is no list of the document's data groups."
            ),
            SessionError::CardLost => write!(
                f,
                "The document stopped responding part way through, most likely because it \
                 moved out of the reader's field."
            ),
            SessionError::UnexpectedStatus(status_code) => write!(
                f,
                "The document refused a step that the read needs (status {:04X}, {}).",
                status_code,
                iso7816::status_text(*status_code)
            ),
            SessionError::PaceFailed(detail) => write!(
                f,
                "The document offers PACE but it failed, so the read stopped without falling \
                 back to BAC: {}",
                detail
            ),
            SessionError::SecureMessaging(error) => write!(
                f,
                "A response from the document could not be authenticated ({}), so the read \
                 stopped. Holding the document still and trying again usually helps; if it \
                 keeps happening, something may be interfering with the connection.",
                error
            ),
        };
    }
}

impl std::error::Error for SessionError {}

/// How the secure messaging session was established.
#[derive(Debug, Clone, PartialEq)]
pub enum Authentication {
    /// PACE, with the variant the document and we agreed on.
    Pace {
        algorithm: String,
    },
    Bac,
}

impl fmt::Display for Authentication {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        return match self {
            Authentication::Pace { algorithm } => write!(f, "PACE ({})", algorithm),
            Authentication::Bac => write!(f, "BAC"),
        };
    }
}

/// The two protocols that prove a chip holds its Chip Authentication key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipAuthenticationMethod {
    /// Chip Authentication Mapping, as part of PACE.
    Mapping,
    /// Chip Authentication on its own, after the files have been read.
    Standalone,
}

/// What Chip Authentication established, as part of PACE (CAM) or on its own.
///
/// It runs on its own only when CAM did not, since both prove the same thing.
///
/// A pass proves the chip holds the private key for the Chip Authentication key
/// it published. It does not prove that key belongs to a genuine document:
/// ICAO 9303 p11 sections 4.4.3.5.2 and 6.2.2 require Passive Authentication
/// alongside for that, and EF.SOD's signature is not verified here.
#[derive(Debug, Clone, PartialEq)]
pub enum ChipAuthentication {
    /// CAM did not run, and DG14 has no key to do it on its own.
    NotAttempted,
    /// The chip proved it holds the private key for the key published in
    /// `source`, over `curve`, which for DH describes the group instead.
    Passed {
        method: ChipAuthenticationMethod,
        source: String,
        curve: String,
    },
    /// CAM ran, but no key the document published matches the chip's mapping
    /// key, or the chip sent no usable proof to check. Or it ran on its own, and the
    /// chip did not follow to the new keys. The chip may not be genuine.
    Failed { method: ChipAuthenticationMethod },
    /// The document supports Chip Authentication on its own, but it could not be
    /// carried out, which says nothing either way. The warnings say why.
    Incomplete,
    /// CAM ran, but neither EF.CardSecurity nor DG14 gave a key that could be
    /// used, so there was nothing to check against.
    NoKeyAvailable,
}

impl ChipAuthentication {
    /// Of two outcomes from two key sources, the one that says more.
    ///
    /// A key that was checked and did not match says more than "there was no
    /// key to check", which in turn says more than not having looked. A pass
    /// beats all of them: one matching key is the whole check, and a document
    /// that publishes a key in EF.CardSecurity but not DG14 (or the reverse) is
    /// perfectly normal.
    pub fn strongest(self, other: ChipAuthentication) -> ChipAuthentication {
        fn rank(outcome: &ChipAuthentication) -> u8 {
            return match outcome {
                ChipAuthentication::NotAttempted => 0,
                ChipAuthentication::Incomplete => 1,
                ChipAuthentication::NoKeyAvailable => 1,
                ChipAuthentication::Failed { .. } => 2,
                ChipAuthentication::Passed { .. } => 3,
            };
        }
        return if rank(&other) > rank(&self) {
            other
        } else {
            self
        };
    }
}

/// What Active Authentication established: the chip signing a challenge with the key in
/// DG15.
///
/// It proves what Chip Authentication proves, with a key of its own, and has the same
/// limit: nothing here checks that the key was issued.
#[derive(Debug, Clone, PartialEq)]
pub enum ActiveAuthentication {
    /// The document has no DG15, or this build cannot run it.
    NotAttempted,
    /// The chip signed the challenge with the private key for its DG15 key.
    Passed {
        /// The key, e.g. "RSA, 1024-bit".
        key: String,
        /// The hash the signature used, e.g. "SHA-256".
        hash: String,
    },
    /// The chip's signature is not one the DG15 key made. The chip may not be genuine.
    Failed,
    /// The document supports it, but it could not be carried out, which says nothing
    /// either way. The warnings say why.
    Incomplete,
}

/// What Terminal Authentication came to: the reader proving to the chip that it may read
/// restricted files. It says nothing about the document.
#[derive(Debug, Clone, PartialEq)]
pub enum TerminalAuthentication {
    /// There were no certificates to run it with.
    NotAttempted,
    /// The chip accepted this terminal.
    Passed { terminal: String },
    /// It was not run or the chip refused. The warnings say why.
    Incomplete,
}

/// What holding a file's contents against EF.SOD established.
#[derive(Debug, Clone, PartialEq)]
pub enum HashCheck {
    /// EF.SOD was not read, so nothing could be checked.
    NoSecurityObject,
    /// EF.SOD records no hash for this file. EF.COM, EF.CardAccess and
    /// EF.CardSecurity are not covered by it at all.
    NotCovered,
    Matches,
    Mismatch {
        expected: Vec<u8>,
        actual: Vec<u8>,
    },
}

/// One file, as far as we got with it.
#[derive(Debug)]
pub struct FileRead {
    pub name: &'static str,
    pub description: &'static str,
    pub file_id: u16,
    /// The file's contents, or None when the document does not have it. A
    /// missing optional data group is normal.
    pub data: Option<Vec<u8>>,
    /// The parsed contents, when there is a parser for this file and it
    /// understood what it got.
    pub parsed: Option<ParsedDataGroup>,
    pub hash: HashCheck,
    /// What there is to keep of this file: its contents, then any images out of it.
    pub dumped: Vec<types::DumpedFile>,
}

impl FileRead {
    /// Whether the document actually had this file.
    pub fn present(&self) -> bool {
        return self.data.is_some();
    }
}

/// What the data group hashes in EF.SOD established across the document.
#[derive(Debug, Default)]
pub struct Integrity {
    /// Whether EF.SOD was read at all. Without it nothing below means anything.
    pub security_object_read: bool,
    /// The digest EF.SOD names, e.g. "SHA-256".
    pub hash_algorithm: Option<String>,
    /// Data groups whose contents were held against EF.SOD.
    pub checked: Vec<u64>,
    /// Of those, the ones that did not match.
    pub mismatched: Vec<u64>,
    /// Data groups EF.SOD covers that were never read, so nothing was checked.
    pub unchecked: Vec<u64>,
    /// Data groups that were read but that EF.SOD has no hash for. ICAO 9303 p10 has
    /// EF.SOD cover every data group a document holds, so nothing vouches for these,
    /// and adding a data group without touching EF.SOD looks exactly like this.
    pub uncovered: Vec<u64>,
    /// Data groups EF.SOD covers that EF.COM does not list. EF.COM is not
    /// signed, so this is what removing a data group would look like to a
    /// reader that trusts it.
    pub missing_from_ef_com: Vec<u64>,
}

impl Integrity {
    /// Whether every data group that was read matched EF.SOD.
    ///
    /// This is internal consistency, not authenticity: EF.SOD's own signature
    /// is not verified, so a document rewritten wholesale still passes. See
    /// the note in android/README.md about certificate chains.
    pub fn consistent(&self) -> bool {
        return self.security_object_read
            && !self.checked.is_empty()
            && self.mismatched.is_empty()
            && self.uncovered.is_empty();
    }

    /// File one data group's hash check under the right list.
    fn record(&mut self, dg_info: &types::DataGroup, hash: &HashCheck, warnings: &mut Vec<String>) {
        let number = u64::from(dg_info.dg_num);
        match hash {
            HashCheck::Matches => self.checked.push(number),
            HashCheck::Mismatch { .. } => {
                self.checked.push(number);
                self.mismatched.push(number);
            }
            HashCheck::NotCovered => {
                self.uncovered.push(number);
                let warning = format!(
                    "{} was read, but EF.SOD has no hash for it, so its contents could not be \
                     checked. EF.SOD is meant to cover every data group in the document.",
                    dg_info.name
                );
                warn!("{}", warning);
                warnings.push(warning);
            }
            HashCheck::NoSecurityObject => {}
        }
    }
}

/// Whether EF.CardAccess says what the signed files say it does.
///
/// EF.CardAccess is the one SecurityInfos file nothing signs, yet it is what PACE
/// is chosen from. ICAO 9303 p11 section 9.2.11 has DG14 and EF.CardSecurity
/// repeat its entries, and section 4.2 requires a reader to check it against one
/// of them. Neither signature is verified here (that is Passive Authentication),
/// so a match shows the files agree, not that they are genuine.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum CardAccessCheck {
    /// There was no EF.CardAccess, or this build cannot parse one.
    #[default]
    NotApplicable,
    /// Neither DG14 nor EF.CardSecurity was there to check it against.
    NoSignedCopy,
    /// Every entry is repeated in `sources`, and no PACE option is missing.
    Matches {
        sources: Vec<String>,
        /// Entries left out of the comparison because the standard keeps them out
        /// of every file a reader like this can open. See [`never_signed_for_us`].
        exempt: Vec<String>,
    },
    Differs {
        sources: Vec<String>,
        exempt: Vec<String>,
        /// Entries EF.CardAccess has that none of `sources` repeats.
        unconfirmed: Vec<String>,
        /// PACE entries a signed file has that EF.CardAccess leaves out, which is
        /// what stripping an option from EF.CardAccess would look like.
        missing_from_card_access: Vec<String>,
    },
}

/// Everything one read of a document produced.
#[derive(Debug)]
pub struct DocumentRead {
    /// How the session was established, or None when there was no session: a read
    /// rebuilt from files has no chip behind it and nothing to have authenticated with.
    pub authentication: Option<Authentication>,
    pub chip_authentication: ChipAuthentication,
    pub active_authentication: ActiveAuthentication,
    pub terminal_authentication: TerminalAuthentication,
    /// Every file that was attempted, in the order they were read.
    pub files: Vec<FileRead>,
    pub integrity: Integrity,
    pub card_access_check: CardAccessCheck,
    /// Things worth telling the user that aren't tied to one file.
    pub warnings: Vec<String>,
}

impl DocumentRead {
    /// One file by the name the document uses, e.g. "EF.DG1".
    pub fn file(&self, name: &str) -> Option<&FileRead> {
        return self.files.iter().find(|file| file.name == name);
    }

    /// The MRZ from DG1, when it was read and could be parsed.
    pub fn mrz(&self) -> Option<&types::MRZ> {
        return match self.file("EF.DG1")?.parsed.as_ref()? {
            ParsedDataGroup::EFDG1(dg1) => dg1.mrz.as_ref(),
            _ => None,
        };
    }
}

/// PACE was offered and did not work. With [`ReadOptions::require_pace`] the read stops
/// here; otherwise it goes on with BAC, and the caller finds the reason among the warnings
/// rather than only in the log, since the session it gets is not the one the document
/// offered first.
#[cfg(feature = "pace")]
fn pace_failed<T>(
    detail: String,
    options: &ReadOptions,
    warnings: &mut Vec<String>,
) -> Result<Option<T>, SessionError> {
    // A CAN only works through PACE, so there is nothing to fall back to, and
    // saying the document lacks PACE would be wrong: it offered PACE and the
    // attempt failed.
    if options.require_pace || matches!(options.access_key, AccessKey::Can(_)) {
        return Err(SessionError::PaceFailed(detail));
    }
    let warning = format!(
        "PACE failed ({}), so the session was set up with BAC instead.",
        detail
    );
    warn!("{}", warning);
    warnings.push(warning);
    return Ok(None);
}

/// Read a document from a card that has already been selected.
///
/// `progress` is called as the read moves along, for a caller that wants to say
/// what is happening; pass `&mut |_| {}` to ignore it.
pub fn read_document<S>(
    smartcard: &mut Box<S>,
    options: &ReadOptions,
    progress: &mut dyn FnMut(Progress),
) -> Result<DocumentRead, SessionError>
where
    S: Smartcard + ?Sized,
{
    let mut files: Vec<FileRead> = vec![];
    let mut warnings: Vec<String> = vec![];

    // A CAN is only usable through PACE, so a build without it can't get
    // anywhere. Say so before touching the card.
    if matches!(options.access_key, AccessKey::Can(_)) && !cfg!(feature = "pace") {
        return Err(SessionError::PaceUnavailable);
    }

    // A CAN is digits. Anything else cannot be the one printed on the document, and
    // trying it would spend one of the chip's PACE attempts for nothing.
    if let AccessKey::Can(ref card_access_number) = options.access_key {
        if card_access_number.is_empty()
            || !card_access_number
                .chars()
                .all(|character| character.is_ascii_digit())
        {
            return Err(SessionError::InvalidCan);
        }
    }

    // Read EF.CardAccess. Only PACE has any use for what's in it.
    progress(Progress::ReadingCardAccess);
    let card_access = read_one_file(
        smartcard,
        data_group(DataGroupEnum::EFCardAccess),
        options,
        None,
    )?;

    // A document can carry EF.CardAccess without offering PACE in it, so this
    // has to come from the parsed SecurityInfos rather than from the file
    // merely being readable.
    #[cfg(feature = "pace")]
    let parsed_card_access = match card_access.parsed {
        Some(ParsedDataGroup::EFCardAccess(ref parsed)) => Some(parsed.clone()),
        _ => None,
    };
    #[cfg(feature = "pace")]
    let pace_available = parsed_card_access
        .as_ref()
        .map_or(false, |card_access| card_access.supports_pace());
    // Without the feature there is no parser for EF.CardAccess, so we cannot
    // tell what the document offers, only that we cannot use it.
    #[cfg(not(feature = "pace"))]
    let pace_available = false;

    let card_access_present = card_access.present();
    files.push(card_access);

    if !pace_available {
        // Both arms compile either way, so this stays one readable block.
        let warning = if !cfg!(feature = "pace") && card_access_present {
            // EF.CardAccess exists purely to carry PACE parameters, so a
            // document that has one almost certainly supports PACE. Blaming the
            // document here would send the user looking in the wrong place.
            "This build of passauf has no PACE support, but this eMRTD has an EF.CardAccess, so \
             it almost certainly supports PACE. Falling back to BAC, which will fail if the \
             document is PACE-only."
        } else {
            "PACE isn't available on this eMRTD, authenticating with BAC."
        };
        warn!("{}", warning);
        warnings.push(warning.to_string());
    }

    // Read the rest of the files under the master file, which need no session.
    for dg_info in types::DATA_GROUPS.iter() {
        if dg_info.name == "EF.CardAccess"
            // EF.CardSecurity needs PACE, so it is read further down.
            || dg_info.name == "EF.CardSecurity"
            || dg_info.in_lds1
            || (dg_info.pace_only && !pace_available)
        {
            continue;
        }
        progress(Progress::ReadingFile(dg_info.name, None));
        files.push(read_one_file(smartcard, dg_info, options, None)?);
    }

    #[cfg(feature = "pace")]
    let has_credentials = options.terminal.is_some();
    #[cfg(not(feature = "pace"))]
    let has_credentials = false;
    if !has_credentials {
        lds2::warn_unread(
            &lds2::listed(&files).unwrap_or_default(),
            lds2::NEEDS_TERMINAL_AUTHENTICATION,
            &mut warnings,
        );
    }

    // Authenticate, preferring PACE when the document offers a variant we can
    // run, and falling back to BAC otherwise.
    //
    // PACE runs here, before the eMRTD applet is selected, which is the order
    // ICAO 9303 p11 Appendix J gives and which leaves the master file selected
    // so EF.CardSecurity can be read afterwards. BAC is the other way round: it
    // authenticates against the applet, so that path selects it first.
    progress(Progress::Authenticating);

    // What Terminal Authentication signs later on.
    #[cfg(feature = "pace")]
    let mut session_keys = SessionBinding::default();

    #[cfg(feature = "pace")]
    let pace_result = match (pace_available, &parsed_card_access) {
        (true, Some(parsed_card_access)) => {
            let pace_password = options.access_key.to_pace_password();
            match crate::pace::select_pace_info(parsed_card_access.pace_infos().as_slice()) {
                Ok(pace_info) => {
                    let algorithm = pace_info.algorithm.to_string();
                    let authorization = options
                        .terminal
                        .as_ref()
                        .map(|_| terminal_authentication::inspection_system_authorization());
                    match crate::pace::do_pace_authentication(
                        smartcard,
                        &pace_info,
                        &pace_password,
                        authorization.as_deref(),
                    ) {
                        Ok(established) => {
                            session_keys.chip_identifier = established.chip_key;
                            session_keys.terminal_key = Some(established.terminal_key);
                            session_keys.authorities = established.authorities;
                            Some((established.sm, established.proof, algorithm))
                        }
                        // BAC would only find the same card not answering.
                        Err(crate::pace::PaceError::Exchange(error)) => return Err(error.into()),
                        // The chip refused the password. BAC derives its key from the
                        // same details, so falling back would only spend a second
                        // attempt on a key already known to be wrong.
                        Err(crate::pace::PaceError::AuthenticationFailed) => {
                            return Err(SessionError::AuthenticationFailed(
                                "the document refused the key derived from the details given"
                                    .to_string(),
                            ))
                        }
                        Err(error) => pace_failed(error.to_string(), options, &mut warnings)?,
                    }
                }
                Err(error) => pace_failed(error.to_string(), options, &mut warnings)?,
            }
        }
        _ => None,
    };
    #[cfg(not(feature = "pace"))]
    let pace_result: Option<(SecureMessaging, (), String)> = None;

    #[cfg_attr(not(feature = "pace"), allow(unused_mut))]
    let mut chip_authentication = ChipAuthentication::NotAttempted;
    // Chip Authentication Mapping hands back a check that can only be completed
    // once DG14 has been read, which needs secure messaging to be up first.
    #[cfg(feature = "pace")]
    let mut pending_chip_authentication: Option<crate::pace::PendingChipAuthentication> = None;
    // Whether the chip sent something to hold against its keys at all.
    #[cfg(feature = "pace")]
    let mut chip_proof_checked = false;

    let (mut sm, authentication) = match pace_result {
        Some((mut sm, proof, algorithm)) => {
            // Still at the master file, and secure messaging is up, so this is
            // the one moment EF.CardSecurity can be read. It is where ICAO 9303
            // p11 Appendix I takes the PACE-CAM key from, and a document can
            // publish a key here that DG14 never mentions. It is read after any
            // PACE, not only CAM, since it lists the document's cryptography and
            // is a signed copy of EF.CardAccess. A document without one answers
            // "not found" under secure messaging, which leaves the session up.
            #[cfg(feature = "pace")]
            {
                progress(Progress::ReadingFile("EF.CardSecurity", None));
                let card_security = read_one_file(
                    smartcard,
                    data_group(DataGroupEnum::EFCardSecurity),
                    options,
                    Some(&mut sm),
                )?;

                if let ChipAuthenticationProof::Unusable(reason) = &proof {
                    let warning = format!(
                        "Chip Authentication FAILED: {}. The chip may not be genuine.",
                        reason
                    );
                    warn!("{}", warning);
                    warnings.push(warning);
                    chip_authentication = ChipAuthentication::Failed {
                        method: ChipAuthenticationMethod::Mapping,
                    };
                }
                if let ChipAuthenticationProof::Pending(pending) = proof {
                    chip_proof_checked = true;
                    chip_authentication = match card_security.parsed {
                        Some(ParsedDataGroup::EFCardSecurity(ref parsed)) => {
                            verify_chip_authentication(
                                &pending,
                                &parsed.chip_authentication_public_keys(),
                                "EF.CardSecurity",
                            )
                        }
                        _ => ChipAuthentication::NoKeyAvailable,
                    };

                    // Not settled yet, so DG14 gets a turn once we are inside LDS1.
                    if !matches!(chip_authentication, ChipAuthentication::Passed { .. }) {
                        pending_chip_authentication = Some(pending);
                    }
                }

                files.push(card_security);
            }
            #[cfg(not(feature = "pace"))]
            let _ = proof;

            // Selecting the applet now happens over secure messaging.
            info!("Selecting eMRTD LDS1 applet");
            let mut select = iso7816::apdu_select_file_by_name(icao9303::AID_MRTD_LDS1.to_vec());
            select.secure_exchange(smartcard, true, Some(&mut sm))?;
            (sm, Authentication::Pace { algorithm })
        }
        None => {
            let (document_number, date_of_birth, date_of_expiry) = match &options.access_key {
                AccessKey::Mrz {
                    document_number,
                    date_of_birth,
                    date_of_expiry,
                } => (document_number, date_of_birth, date_of_expiry),
                // A CAN is only ever usable through PACE, so there is nothing
                // to fall back to.
                AccessKey::Can(_) => return Err(SessionError::CanNeedsPace),
            };
            if pace_available {
                warn!("Falling back to BAC.");
            }
            // BAC authenticates against the applet, so it has to be selected
            // first, and plainly.
            info!("Selecting eMRTD LDS1 applet");
            let mut select = iso7816::apdu_select_file_by_name(icao9303::AID_MRTD_LDS1.to_vec());
            select.exchange(smartcard, true)?;
            let sm = match icao9303::do_bac_authentication(
                smartcard,
                document_number,
                date_of_birth,
                date_of_expiry,
            ) {
                Ok(sm) => sm,
                Err(icao9303::BacError::Exchange(error)) => return Err(error.into()),
                Err(icao9303::BacError::Protocol(detail)) => {
                    return Err(SessionError::BacFailed(detail))
                }
                // The document derived a different key from the one we did. It cannot
                // say which of the three fields was wrong, only that the result did
                // not match.
                Err(icao9303::BacError::AuthenticationFailed) => {
                    return Err(SessionError::AuthenticationFailed(
                        "the document refused the key derived from the details given".to_string(),
                    ))
                }
            };
            #[cfg(feature = "pace")]
            {
                let number = icao9303::pad_document_number(&document_number.to_uppercase());
                session_keys.chip_identifier = icao9303::append_check_digit(&number).into_bytes();
            }
            (sm, Authentication::Bac)
        }
    };

    progress(Progress::Authenticated(authentication.to_string()));

    // Read EF.COM, which lists the data groups the document says it has.
    progress(Progress::ReadingFile("EF.COM", None));
    let ef_com_read = read_one_file(
        smartcard,
        data_group(DataGroupEnum::EFCom),
        options,
        Some(&mut sm),
    )?;
    let ef_com = match ef_com_read.parsed {
        Some(ParsedDataGroup::EFCom(ref ef_com)) => Some(ef_com.clone()),
        _ => None,
    };
    files.push(ef_com_read);

    // Read EF.SOD, which records a hash of every data group. It is not itself
    // listed in EF.COM's tag list, so it has to be asked for by name.
    progress(Progress::ReadingFile("EF.SOD", None));
    let ef_sod_read = read_one_file(
        smartcard,
        data_group(DataGroupEnum::EFSod),
        options,
        Some(&mut sm),
    )?;
    let security_object = match ef_sod_read.parsed {
        Some(ParsedDataGroup::EFSOD(ref security_object)) => Some(security_object.clone()),
        _ => {
            warn!("Could not read EF.SOD, so data group hashes cannot be checked.");
            warnings.push("Could not read EF.SOD, so data group hashes cannot be checked.".into());
            None
        }
    };
    files.push(ef_sod_read);

    let mut integrity = Integrity {
        security_object_read: security_object.is_some(),
        hash_algorithm: security_object
            .as_ref()
            .map(|security_object| security_object.hash_algorithm.to_string()),
        ..Default::default()
    };

    if security_object.is_some() {
        mark_files_read_before_the_security_object(&mut files);
    }

    // What the read loop below goes by: EF.COM, or without it the data groups EF.SOD has
    // hashes for, which is the same list for any document that agrees with itself.
    let listed_tags = match (&ef_com, &security_object) {
        (Some(ef_com), _) => ef_com.data_group_tag_list.clone(),
        (None, Some(security_object)) => {
            let warning = "EF.COM, the document's list of its data groups, could not be read, so \
                           the list in EF.SOD was used instead."
                .to_string();
            warn!("{}", warning);
            warnings.push(warning);
            data_group_tags(security_object)
        }
        (None, None) => return Err(SessionError::NoFileList),
    };

    // EF.SOD covers the data groups but not EF.COM, so the two can disagree
    // about which are present. Saying so is worthwhile: EF.COM is what the read
    // loop below trusts.
    if let (Some(ef_com), Some(security_object)) = (&ef_com, &security_object) {
        integrity.missing_from_ef_com = data_groups_missing_from_ef_com(ef_com, security_object);
        warn_missing_from_ef_com(
            &integrity.missing_from_ef_com,
            ", so it will not be read",
            &mut warnings,
        );
    }

    // Read everything under the LDS1 applet that the document says is there. What needs
    // Terminal Authentication waits until that has run, if it is going to.
    #[cfg(feature = "pace")]
    let waits = |dg_info: &types::DataGroup| dg_info.eac_only && options.terminal.is_some();
    #[cfg(not(feature = "pace"))]
    let waits = |_: &types::DataGroup| false;
    #[cfg_attr(not(feature = "pace"), allow(unused_variables))]
    let (to_wait, to_read): (Vec<_>, Vec<_>) = types::DATA_GROUPS
        .iter()
        .filter(|dg_info| {
            dg_info.name != "EF.COM"
                && dg_info.name != "EF.SOD"
                && dg_info.in_lds1
                && !dg_info.pace_only
                && (!dg_info.is_binary || options.read_binary_files)
                && listed_tags.contains(&dg_info.tag)
        })
        .partition(|dg_info| waits(dg_info));
    let total = to_read.len() + to_wait.len();
    #[cfg(feature = "pace")]
    let read_so_far = (!to_wait.is_empty()).then_some(FileCount {
        number: to_read.len(),
        total,
        bytes_read: 0,
        file_length: 0,
    });
    for (index, dg_info) in to_read.into_iter().enumerate() {
        let count = FileCount {
            number: index + 1,
            total,
            bytes_read: 0,
            file_length: 0,
        };
        progress(Progress::ReadingFile(dg_info.name, Some(count)));
        let mut file = read_one_file_reporting(
            smartcard,
            dg_info,
            options,
            Some(&mut sm),
            &mut |bytes_read, file_length| {
                let count = FileCount {
                    bytes_read,
                    file_length,
                    ..count
                };
                progress(Progress::ReadingFile(dg_info.name, Some(count)));
            },
        )?;

        // Hash what was actually read and hold it against EF.SOD.
        if let (Some(ref security_object), Some(ref file_data)) = (&security_object, &file.data) {
            file.hash = check_data_group_hash(security_object, dg_info, file_data);
            integrity.record(dg_info, &file.hash, &mut warnings);
        }

        // DG14 carries the chip's static Chip Authentication key, which is what
        // a pending PACE-CAM check has been waiting for.
        #[cfg(feature = "pace")]
        if let Some(pending) = pending_chip_authentication.take() {
            match file.parsed {
                // A DG14 that EF.SOD does not vouch for proves nothing about the chip:
                // a forged chip could publish its own key there and pass. That covers a
                // DG14 that does not match, one EF.SOD has no hash for, and any DG14
                // at all when EF.SOD could not be read.
                Some(ParsedDataGroup::EFDG14(_)) if file.hash != HashCheck::Matches => {
                    let warning = format!(
                        "{}, so its Chip Authentication key was not used and the chip could not \
                         be checked.",
                        not_vouched_for("DG14", &file.hash)
                    );
                    warn!("{}", warning);
                    warnings.push(warning);
                    chip_authentication =
                        chip_authentication.strongest(ChipAuthentication::NoKeyAvailable);
                }
                Some(ParsedDataGroup::EFDG14(ref dg14)) => {
                    chip_authentication =
                        chip_authentication.strongest(verify_chip_authentication(
                            &pending,
                            &dg14.chip_authentication_public_keys(),
                            "DG14",
                        ));
                    // Both files have had their turn, and neither had a key to try.
                    if chip_authentication == ChipAuthentication::NoKeyAvailable {
                        let warning = "Chip Authentication Mapping was used, but neither \
                                       EF.CardSecurity nor DG14 has a usable key to check it \
                                       against, so the chip could not be checked."
                            .to_string();
                        warn!("{}", warning);
                        warnings.push(warning);
                    }
                }
                // Not DG14, so keep waiting.
                _ => pending_chip_authentication = Some(pending),
            }
        }

        files.push(file);
    }

    #[cfg(feature = "pace")]
    if pending_chip_authentication.is_some() {
        let warning = "Chip Authentication Mapping was used, but the document has no readable \
                       DG14 to check it against, so the chip could not be checked."
            .to_string();
        warn!("{}", warning);
        warnings.push(warning);
        chip_authentication = chip_authentication.strongest(ChipAuthentication::NoKeyAvailable);
    }

    // Said once, here, whichever file the failure came from. A key in EF.CardSecurity
    // that did not match stays a failure when DG14 then turns out to be missing or
    // not vouched for, and those paths only warn that the chip is unverified, which
    // is a weaker thing to be told than that a check was made and failed.
    #[cfg(feature = "pace")]
    if chip_proof_checked && matches!(chip_authentication, ChipAuthentication::Failed { .. }) {
        let warning = "Chip Authentication FAILED: no key checked from EF.CardSecurity or DG14 \
                       matches the chip's mapping key. The chip may not be genuine."
            .to_string();
        warn!("{}", warning);
        warnings.push(warning);
    }

    // Everything worth having has been read by now, so a chip that drops the session or
    // the connection over this costs nothing.
    #[cfg_attr(not(feature = "pace"), allow(unused_mut))]
    let mut active_authentication = ActiveAuthentication::NotAttempted;
    #[cfg_attr(not(feature = "pace"), allow(unused_mut))]
    let mut terminal_authentication = TerminalAuthentication::NotAttempted;
    #[cfg(feature = "pace")]
    {
        // There whenever the document lists it, whether or not reading it worked.
        let listed = |name: &str| files.iter().any(|file| file.name == name);
        let (lists_dg14, lists_dg15) = (listed("EF.DG14"), listed("EF.DG15"));
        let mut session = SessionAfter::Up;
        let mapping_offered = parsed_card_access.as_ref().is_some_and(|card_access| {
            card_access.pace_infos().iter().any(|pace_info| {
                pace_info.algorithm.mapping == crate::pace::oids::Mapping::ChipAuthentication
            })
        });
        // Ours from PACE only counts for Terminal Authentication if the chip proved itself
        // with the mapping.
        if !matches!(chip_authentication, ChipAuthentication::Passed { .. }) {
            session_keys.terminal_key = None;
        }

        // The LDS2 applications need it run in the master file. The rights it gives there
        // hold in every application.
        if let Some(credentials) = options.terminal.as_ref().filter(|_| {
            authentication != Authentication::Bac
                && offers_terminal_authentication(
                    &files,
                    mapping_offered,
                    session_keys.terminal_key.is_some(),
                )
        }) {
            progress(Progress::CheckingChip(read_so_far));
            session = select_application(smartcard, &mut sm, None, &mut warnings);
            if session == SessionAfter::Up {
                if chip_authentication == ChipAuthentication::NotAttempted {
                    let check = run_chip_authentication(
                        smartcard,
                        &mut sm,
                        &files,
                        KeySource::CardSecurity,
                        mapping_offered,
                        &mut warnings,
                    );
                    chip_authentication = check.outcome;
                    session = check.session;
                    session_keys.terminal_key = check.terminal_key;
                }
                if session != SessionAfter::Ended && session_keys.terminal_key.is_some() {
                    (terminal_authentication, session) = run_terminal_authentication(
                        smartcard,
                        &mut sm,
                        credentials,
                        &session_keys,
                        &mut warnings,
                    );
                }
                if session != SessionAfter::Ended {
                    let aid = Some(icao9303::AID_MRTD_LDS1.as_slice());
                    session = select_application(smartcard, &mut sm, aid, &mut warnings);
                }
            } else if session == SessionAfter::Doubtful {
                // Only the SELECT was refused, and the passport application is still there.
                session = SessionAfter::Up;
            }
        }

        let unchecked = matches!(
            chip_authentication,
            ChipAuthentication::NotAttempted | ChipAuthentication::Incomplete
        );
        if unchecked && session != SessionAfter::Ended && lists_dg14 {
            progress(Progress::CheckingChip(read_so_far));
            let check = run_chip_authentication(
                smartcard,
                &mut sm,
                &files,
                KeySource::Dg14,
                mapping_offered,
                &mut warnings,
            );
            chip_authentication = chip_authentication.strongest(check.outcome);
            session = check.session;
            session_keys.terminal_key = check.terminal_key;
        }

        if let Some(credentials) = &options.terminal {
            if terminal_authentication == TerminalAuthentication::NotAttempted {
                (terminal_authentication, session) = authenticate_in_passport_application(
                    smartcard,
                    &mut sm,
                    session,
                    credentials,
                    &mut session_keys,
                    &files,
                    &mut warnings,
                );
            }
            let first = total - to_wait.len() + 1;
            for (index, dg_info) in to_wait.into_iter().enumerate() {
                if session == SessionAfter::Ended {
                    let warning = format!(
                        "{} was not read, because the session with the document had ended.",
                        dg_info.name
                    );
                    warn!("{}", warning);
                    warnings.push(warning);
                    continue;
                }
                let count = FileCount {
                    number: first + index,
                    total,
                    bytes_read: 0,
                    file_length: 0,
                };
                progress(Progress::ReadingFile(dg_info.name, Some(count)));
                let report = &mut |bytes_read, file_length| {
                    let count = FileCount {
                        bytes_read,
                        file_length,
                        ..count
                    };
                    progress(Progress::ReadingFile(dg_info.name, Some(count)));
                };
                let file =
                    read_one_file_reporting(smartcard, dg_info, options, Some(&mut sm), report);
                match file {
                    Ok(mut file) => {
                        if let (Some(security_object), Some(file_data)) =
                            (&security_object, &file.data)
                        {
                            file.hash = check_data_group_hash(security_object, dg_info, file_data);
                            integrity.record(dg_info, &file.hash, &mut warnings);
                        }
                        // Back among the others, where it would have been.
                        let next = files.iter().position(|other| {
                            types::DATA_GROUPS.iter().any(|info| {
                                info.in_lds1
                                    && info.name == other.name
                                    && info.dg_num > dg_info.dg_num
                            })
                        });
                        files.insert(next.unwrap_or(files.len()), file);
                    }
                    Err(error) => {
                        let warning = format!("{} could not be read. {}", dg_info.name, error);
                        warn!("{}", warning);
                        warnings.push(warning);
                        session = SessionAfter::Ended;
                    }
                }
            }
        }
        // Whatever the other established: it is another key and another protocol. It goes
        // second because a long signature is the likelier of the two to be more than the
        // reader can carry.
        if lists_dg15 {
            progress(Progress::CheckingChip(None));
            active_authentication =
                run_active_authentication(smartcard, &mut sm, session, &files, &mut warnings);
        }
        // Last of all, as it leaves the passport application.
        if has_credentials {
            let listed = lds2::listed(&files);
            let accepted = matches!(
                terminal_authentication,
                TerminalAuthentication::Passed { .. }
            );
            if accepted && session != SessionAfter::Ended {
                read_lds2(
                    smartcard,
                    &mut sm,
                    options,
                    listed.as_deref(),
                    &mut files,
                    &mut warnings,
                    progress,
                );
            } else {
                lds2::warn_unread(
                    &listed.unwrap_or_default(),
                    "were not read, as they need Terminal Authentication",
                    &mut warnings,
                );
            }
        }
    }

    // Anything EF.SOD covers that we never read stays unchecked.
    progress(Progress::Checking);
    if let Some(ref security_object) = security_object {
        integrity.unchecked = security_object
            .data_group_hashes
            .iter()
            .filter(|data_group_hash| {
                !integrity
                    .checked
                    .contains(&data_group_hash.data_group_number)
            })
            .map(|data_group_hash| data_group_hash.data_group_number)
            .collect();
    }

    let card_access_check = check_card_access(&files, &mut warnings);

    progress(Progress::Done);
    return Ok(DocumentRead {
        authentication: Some(authentication),
        chip_authentication,
        active_authentication,
        terminal_authentication,
        files,
        integrity,
        card_access_check,
        warnings,
    });
}

/// Rebuild a read from files that were saved earlier.
///
/// Files are matched to data groups by name: a dump is written as `<prefix>-EF_DG1.bin`,
/// so the part after the last dash says which file it is. Anything unrecognised is
/// ignored rather than guessed at.
///
/// **Nothing about a session is reported, because there was none.** These are bytes off
/// a disk, and how a chip was authenticated months ago on someone else's phone says
/// nothing about the archive in front of you now. Remembering that in the file and
/// replaying it later would be asserting something that was true once.
///
/// What *can* still be checked is checked, and means exactly what it always did: the
/// data groups are hashed and held against the EF.SOD sitting beside them. That is a
/// property of the archive itself and needs no document present. It shows the set is
/// internally consistent — the same thing it shows after a live read, and no more.
pub fn read_from_files(files: &[(String, Vec<u8>)]) -> DocumentRead {
    let mut reads: Vec<FileRead> = vec![];
    let mut warnings: Vec<String> = vec![];

    #[cfg(feature = "pace")]
    let lds2_files = lds2::files().iter().map(|file| &file.info);
    #[cfg(not(feature = "pace"))]
    let lds2_files = std::iter::empty();
    for dg_info in types::DATA_GROUPS.iter().chain(lds2_files) {
        let wanted = dump_name(dg_info.name);
        let Some((source, data)) = files
            .iter()
            .find(|(name, _)| file_stem_names(name) == wanted)
        else {
            continue;
        };

        let parsed = (dg_info.parser)(data, dg_info, false);

        // The pictures a data group carries are not sitting in it ready to look at, so
        // they are taken out again here as after a live read, under the names they had.
        let base = Path::new(source)
            .file_stem()
            .map_or(wanted, |stem| stem.to_string_lossy().into_owned());
        let dumped = (dg_info.dumper)(data, &parsed, &base);

        reads.push(FileRead {
            name: dg_info.name,
            description: dg_info.description,
            file_id: dg_info.file_id,
            data: Some(data.clone()),
            parsed,
            hash: HashCheck::NoSecurityObject,
            dumped,
        });
    }

    if reads.is_empty() {
        warnings.push("No data groups were recognised in that file.".to_string());
    }

    let security_object = reads.iter().find_map(|file| match file.parsed {
        Some(ParsedDataGroup::EFSOD(ref security_object)) => Some(security_object.clone()),
        _ => None,
    });

    let mut integrity = Integrity {
        security_object_read: security_object.is_some(),
        hash_algorithm: security_object
            .as_ref()
            .map(|security_object| security_object.hash_algorithm.to_string()),
        ..Default::default()
    };

    if security_object.is_some() {
        // EF.COM, EF.CardAccess and EF.SOD itself are not covered by EF.SOD, and saying
        // "no security object" about them when there plainly is one reads as a failure
        // rather than as the nothing it is. The live path does the same.
        mark_files_read_before_the_security_object(&mut reads);
    }

    if let Some(ref security_object) = security_object {
        for file in reads.iter_mut() {
            let dg_info = types::DATA_GROUPS
                .iter()
                .find(|candidate| candidate.name == file.name);
            let (dg_info, file_data) = match (dg_info, &file.data) {
                (Some(dg_info), Some(file_data)) => (dg_info, file_data),
                _ => continue,
            };
            if !dg_info.in_lds1 || dg_info.name == "EF.COM" || dg_info.name == "EF.SOD" {
                continue;
            }
            file.hash = check_data_group_hash(security_object, dg_info, file_data);
            integrity.record(dg_info, &file.hash, &mut warnings);
        }

        let ef_com = reads.iter().find_map(|file| match file.parsed {
            Some(ParsedDataGroup::EFCom(ref ef_com)) => Some(ef_com),
            _ => None,
        });
        if let Some(ef_com) = ef_com {
            integrity.missing_from_ef_com =
                data_groups_missing_from_ef_com(ef_com, security_object);
            // Whether the data group is in the archive all the same is beside the point,
            // so unlike a live read this says nothing about it being read.
            warn_missing_from_ef_com(&integrity.missing_from_ef_com, "", &mut warnings);
        }

        integrity.unchecked = security_object
            .data_group_hashes
            .iter()
            .filter(|data_group_hash| {
                !integrity
                    .checked
                    .contains(&data_group_hash.data_group_number)
            })
            .map(|data_group_hash| data_group_hash.data_group_number)
            .collect();
    } else {
        warnings.push(
            "There is no EF.SOD in that file, so the data groups cannot be checked against \
             anything."
                .to_string(),
        );
    }

    #[cfg(feature = "pace")]
    lds2::check_signatures(&mut reads, &mut warnings);
    let card_access_check = check_card_access(&reads, &mut warnings);

    return DocumentRead {
        authentication: None,
        chip_authentication: ChipAuthentication::NotAttempted,
        active_authentication: ActiveAuthentication::NotAttempted,
        terminal_authentication: TerminalAuthentication::NotAttempted,
        files: reads,
        integrity,
        card_access_check,
        warnings,
    };
}

/// The name a file is dumped under: its own name with the characters a filename
/// cannot carry swapped out. The dot would read as an extension, and the slash in
/// EF.ATR/INFO as a directory that does not exist, so that dump failed outright.
fn dump_name(name: &str) -> String {
    return name.replace(['.', '/'], "_");
}

/// The data group a dumped file is named after, e.g. "EF_DG1" from "L898902C3-EF_DG1.bin".
///
/// Taken from after the last dash rather than by searching for a name inside the string,
/// because "EF_DG1" is a prefix of "EF_DG11" and the wrong one would win.
fn file_stem_names(filename: &str) -> String {
    let stem = filename.rsplit('/').next().unwrap_or(filename);
    let stem = stem.split('.').next().unwrap_or(stem);
    return stem.rsplit('-').next().unwrap_or(stem).to_string();
}

/// The entry in [`types::DATA_GROUPS`] for a known file.
fn data_group(file: DataGroupEnum) -> &'static types::DataGroup {
    return &types::DATA_GROUPS[file as usize];
}

/// Select, read, parse and (if asked) dump one file.
///
/// A file the document does not have is a FileRead with no data. An error means the
/// exchange failed, and the rest of the read would fail the same way.
fn read_one_file<S>(
    smartcard: &mut Box<S>,
    dg_info: &'static types::DataGroup,
    options: &ReadOptions,
    sm: Option<&mut SecureMessaging>,
) -> Result<FileRead, iso7816::ExchangeError>
where
    S: Smartcard + ?Sized,
{
    return read_one_file_reporting(smartcard, dg_info, options, sm, &mut |_, _| {});
}

/// [`read_one_file`], passing on how much of the file has arrived.
fn read_one_file_reporting<S>(
    smartcard: &mut Box<S>,
    dg_info: &'static types::DataGroup,
    options: &ReadOptions,
    sm: Option<&mut SecureMessaging>,
    on_bytes: &mut dyn FnMut(usize, usize),
) -> Result<FileRead, iso7816::ExchangeError>
where
    S: Smartcard + ?Sized,
{
    let data = iso7816::select_and_read_file_reporting(smartcard, dg_info, sm, on_bytes)?;
    return Ok(finish_file(dg_info, data, options, options.print));
}

/// Write files into a directory, which has to exist.
fn write_files(files: &[types::DumpedFile], directory: &Path) -> std::io::Result<()> {
    for file in files {
        let path = directory.join(&file.name);
        let mut target = std::fs::File::create(&path)?;
        std::io::Write::write_all(&mut target, &file.data)?;
        target.sync_all()?;
        info!("<magenta>Saved to {}</>", path.to_string_lossy());
    }
    return Ok(());
}

/// Parse what was read of a file, and (if asked) write it out.
fn finish_file(
    dg_info: &'static types::DataGroup,
    data: Option<Vec<u8>>,
    options: &ReadOptions,
    print: bool,
) -> FileRead {
    let mut parsed = None;
    let mut dumped = vec![];

    if let Some(ref file_data) = data {
        parsed = (dg_info.parser)(file_data, dg_info, print);

        let filename = dump_name(&format!("{}-{}", options.file_prefix, dg_info.name));
        dumped = (dg_info.dumper)(file_data, &parsed, &filename);
        // Now rather than at the end, so that a read which fails later leaves these behind.
        if let Some(ref dump_path) = options.dump_path {
            if let Err(error) = write_files(&dumped, dump_path) {
                warn!("Could not write {} out: {}", dg_info.name, error);
            }
        }
    }

    return FileRead {
        name: dg_info.name,
        description: dg_info.description,
        file_id: dg_info.file_id,
        data,
        parsed,
        hash: HashCheck::NoSecurityObject,
        dumped,
    };
}

/// Read the LDS2 applications, over a session whose terminal the chip has accepted.
///
/// `listed` are the ones EF.DIR has, or None when there was no EF.DIR, and then each is
/// tried. Never an error, as what goes wrong here takes nothing away from the rest.
#[cfg(feature = "pace")]
fn read_lds2<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    options: &ReadOptions,
    listed: Option<&[Lds2Application]>,
    files: &mut Vec<FileRead>,
    warnings: &mut Vec<String>,
    progress: &mut dyn FnMut(Progress),
) where
    S: Smartcard + ?Sized,
{
    let mut warn_that = |warning: String| {
        warn!("{}", warning);
        warnings.push(warning);
    };
    let before = files.len();
    for application in listed.unwrap_or(&Lds2Application::ALL) {
        let mut select = iso7816::apdu_select_file_by_name(application.identifier().to_vec());
        match select.secure_exchange(smartcard, false, Some(sm)) {
            Ok((_, status)) if status == iso7816::StatusCode::Ok as u16 => {}
            // A chip refuses it when the certificates give no right to anything inside.
            Ok((_, status)) if listed.is_some() => {
                warn_that(format!(
                    "The document has {} (LDS2), but refused to open them ({:04X}, {}). The \
                     terminal's certificates have to give access to them.",
                    application.contents(),
                    status,
                    iso7816::status_text(status)
                ));
                continue;
            }
            Ok(_) => continue,
            Err(error) => {
                warn_that(format!(
                    "The document's {} (LDS2) could not be read. {}",
                    application.contents(),
                    error
                ));
                break;
            }
        }
        let read = read_lds2_application(smartcard, sm, options, *application, files, progress);
        if let Err(error) = read {
            warn_that(format!(
                "Reading the document's {} (LDS2) was cut short. {}",
                application.contents(),
                error
            ));
            break;
        }
    }
    lds2::check_signatures(files, warnings);
    if files
        .iter()
        .any(|file| file.name == "EF.SOD" && file.present())
    {
        mark_files_read_before_the_security_object(&mut files[before..]);
    }
    #[cfg(feature = "cli")]
    if options.print {
        for file in files[before..].iter() {
            let info = lds2::files()
                .iter()
                .find(|info| info.info.name == file.name);
            if let (Some(info), Some(parsed)) = (info, &file.parsed) {
                crate::dg_parsers::lds2::fancy_print(&info.info, parsed);
            }
        }
    }
}

/// Read the files of the LDS2 application that is selected.
#[cfg(feature = "pace")]
fn read_lds2_application<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    options: &ReadOptions,
    application: Lds2Application,
    files: &mut Vec<FileRead>,
    progress: &mut dyn FnMut(Progress),
) -> Result<(), iso7816::ExchangeError>
where
    S: Smartcard + ?Sized,
{
    let wanted = lds2::files().iter().filter(|file| {
        file.application == application && (!file.info.is_binary || options.read_binary_files)
    });
    for file in wanted {
        let info = &file.info;
        // Asked for on its own first. There can be 64 of these, most of them missing or
        // out of bounds, and none of that is worth a word.
        let (_, status) = iso7816::apdu_select_file_by_ef(info.file_id).secure_exchange(
            smartcard,
            false,
            Some(sm),
        )?;
        if status != iso7816::StatusCode::Ok as u16 {
            continue;
        }
        progress(Progress::ReadingFile(info.name, None));
        let data = if file.has_records {
            Some(read_records(smartcard, sm)?)
        } else {
            iso7816::select_and_read_file(smartcard, info, Some(sm))?
        };
        files.push(finish_file(info, data, options, false));
    }
    return Ok(());
}

/// Every record of the file selected, one after the other.
#[cfg(feature = "pace")]
fn read_records<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
) -> Result<Vec<u8>, iso7816::ExchangeError>
where
    S: Smartcard + ?Sized,
{
    /// ICAO 9303 p10 sections 5.1 and 5.2 allow no more in a file.
    const MOST_RECORDS: u8 = 254;
    let mut records = vec![];
    for number in 1..=MOST_RECORDS {
        let (record, status) =
            iso7816::apdu_read_record(number).secure_exchange(smartcard, false, Some(sm))?;
        if status != iso7816::StatusCode::Ok as u16 {
            // 6A83 is that there is no such record.
            if status != 0x6A83 {
                warn!("Reading record {} ended with {:04X}.", number, status);
            }
            break;
        }
        let length = crate::dg_parsers::lds2::record_length(&record);
        records.extend(&record[..length]);
    }
    return Ok(records);
}

/// Hold EF.CardAccess against the signed files that repeat it, and warn about
/// anything that does not line up.
///
/// DG14 only counts when it matches EF.SOD: one that does not is not the file the
/// issuer signed, and agreeing with it would prove nothing.
#[cfg(feature = "pace")]
fn check_card_access(files: &[FileRead], warnings: &mut Vec<String>) -> CardAccessCheck {
    let card_access = files.iter().find_map(|file| match file.parsed {
        Some(ParsedDataGroup::EFCardAccess(ref parsed)) => Some(parsed),
        _ => None,
    });
    let card_access = match card_access {
        Some(card_access) => card_access,
        None => return CardAccessCheck::NotApplicable,
    };

    let mut signed: Vec<(&str, &[types::SecurityInfo])> = vec![];
    for file in files.iter() {
        match file.parsed {
            // Only a DG14 that EF.SOD vouches for: one that does not match, that EF.SOD
            // has no hash for, or that there was no EF.SOD to check is anyone's file.
            Some(ParsedDataGroup::EFDG14(ref dg14)) if file.hash == HashCheck::Matches => {
                signed.push(("DG14", &dg14.security_infos))
            }
            Some(ParsedDataGroup::EFCardSecurity(ref card_security)) => {
                signed.push(("EF.CardSecurity", &card_security.security_infos))
            }
            _ => {}
        }
    }

    let check = compare_card_access(&card_access.security_infos, &signed);
    match &check {
        CardAccessCheck::NoSignedCopy if card_access.supports_pace() => {
            let warning = "Neither DG14 nor EF.CardSecurity could be used to check EF.CardAccess, \
                           so the PACE options it lists are unconfirmed. ICAO 9303 requires DG14 \
                           on a document that offers PACE."
                .to_string();
            warn!("{}", warning);
            warnings.push(warning);
        }
        CardAccessCheck::Differs {
            sources,
            unconfirmed,
            missing_from_card_access,
            ..
        } => {
            for entry in unconfirmed.iter() {
                let warning = format!(
                    "EF.CardAccess lists {}, but {} does not. EF.CardAccess is the only one of \
                     these files that is not signed, so this entry is unconfirmed.",
                    entry,
                    sources.join(" or ")
                );
                warn!("{}", warning);
                warnings.push(warning);
            }
            for entry in missing_from_card_access.iter() {
                let warning = format!(
                    "EF.CardAccess does not list {}, but a file that is meant to be signed does. \
                     EF.CardAccess is not signed, so someone may have removed a PACE option from \
                     it. It can also be a mistake by the issuer.",
                    entry
                );
                warn!("{}", warning);
                warnings.push(warning);
            }
        }
        _ => {}
    }
    return check;
}

#[cfg(not(feature = "pace"))]
fn check_card_access(_files: &[FileRead], _warnings: &mut Vec<String>) -> CardAccessCheck {
    return CardAccessCheck::NotApplicable;
}

/// Whether an EF.CardAccess entry is one no signed file we can read will repeat.
///
/// TR-03110 Part 3 A.1.2.2 has EF.CardSecurity repeat "all SecurityInfos
/// contained in CardAccess except PrivilegedTerminalInfo". That entry's signed
/// copy is in EF.ChipSecurity, which only authenticated privileged terminals may
/// read, and German documents leave it out of DG14 as well. Calling it
/// unconfirmed would flag every compliant eID card and residence permit.
#[cfg(feature = "pace")]
fn never_signed_for_us(entry: &types::SecurityInfo) -> bool {
    return matches!(
        entry.content,
        types::SecurityInfoContent::PrivilegedTerminal(_)
    );
}

/// Compare EF.CardAccess's entries with those of the signed files.
///
/// Entries are compared by their encoding. DER allows one encoding per value, and
/// the standard has the signed files carry a copy of each entry, so anything
/// short of identical bytes is a difference worth reporting.
///
/// Both directions are checked, but only PACE entries count in the second: DG14
/// legitimately carries Chip and Terminal Authentication entries that EF.CardAccess
/// has no reason to, whereas a PACE option missing from EF.CardAccess is one a
/// reader would never be offered.
#[cfg(feature = "pace")]
fn compare_card_access(
    card_access: &[types::SecurityInfo],
    signed: &[(&str, &[types::SecurityInfo])],
) -> CardAccessCheck {
    use crate::dg_parsers::security_infos::describe_security_info;
    use crate::types::SecurityInfoContent;

    if signed.is_empty() {
        return CardAccessCheck::NoSignedCopy;
    }
    let sources: Vec<String> = signed.iter().map(|(name, _)| name.to_string()).collect();
    let describe = |entry: &types::SecurityInfo| {
        let (label, value) = describe_security_info(entry);
        format!("{} ({})", label, value)
    };

    let exempt: Vec<String> = card_access
        .iter()
        .filter(|entry| never_signed_for_us(entry))
        .map(describe)
        .collect();
    let unconfirmed: Vec<String> = card_access
        .iter()
        .filter(|entry| !never_signed_for_us(entry))
        .filter(|entry| {
            !signed
                .iter()
                .any(|(_, infos)| infos.iter().any(|signed| signed.der == entry.der))
        })
        .map(describe)
        .collect();

    let mut missing_seen: Vec<&[u8]> = vec![];
    let mut missing_from_card_access: Vec<String> = vec![];
    for (_, infos) in signed.iter() {
        for entry in infos.iter() {
            let is_pace = matches!(
                entry.content,
                SecurityInfoContent::Pace(_) | SecurityInfoContent::PaceDomainParameters(_)
            );
            if !is_pace
                || card_access.iter().any(|unsigned| unsigned.der == entry.der)
                || missing_seen.contains(&entry.der.as_slice())
            {
                continue;
            }
            missing_seen.push(&entry.der);
            missing_from_card_access.push(describe(entry));
        }
    }

    if unconfirmed.is_empty() && missing_from_card_access.is_empty() {
        return CardAccessCheck::Matches { sources, exempt };
    }
    return CardAccessCheck::Differs {
        sources,
        exempt,
        unconfirmed,
        missing_from_card_access,
    };
}

/// Why a data group whose hash did not match cannot be relied on.
#[cfg(feature = "pace")]
fn not_vouched_for(name: &str, hash: &HashCheck) -> String {
    return match hash {
        HashCheck::Mismatch { .. } => format!("{} does not match its hash in EF.SOD", name),
        HashCheck::NotCovered => format!("EF.SOD has no hash for {}", name),
        _ => format!("EF.SOD could not be read to check {} against", name),
    };
}

/// What Chip Authentication left of the session it ran over.
#[cfg(feature = "pace")]
#[derive(Clone, Copy, PartialEq)]
enum SessionAfter {
    Up,
    /// The chip may have ended it. ICAO 9303 p11 section 9.8.5 has it do so when it answers
    /// in the clear, but some chips refuse that way and carry on.
    Doubtful,
    Ended,
}

/// The file whose key Chip Authentication runs with, which goes with the application that
/// is selected.
#[cfg(feature = "pace")]
#[derive(Clone, Copy, PartialEq)]
enum KeySource {
    /// In the passport application.
    Dg14,
    /// In the master file.
    CardSecurity,
}

#[cfg(feature = "pace")]
impl KeySource {
    fn name(&self) -> &'static str {
        return match self {
            KeySource::Dg14 => "DG14",
            KeySource::CardSecurity => "EF.CardSecurity",
        };
    }

    fn file_id(&self) -> u16 {
        return data_group(match self {
            KeySource::Dg14 => DataGroupEnum::EFDg14,
            KeySource::CardSecurity => DataGroupEnum::EFCardSecurity,
        })
        .file_id;
    }
}

/// What a run of Chip Authentication came to.
#[cfg(feature = "pace")]
struct ChipCheck {
    outcome: ChipAuthentication,
    session: SessionAfter,
    /// Our key, for Terminal Authentication to sign. None unless it passed.
    terminal_key: Option<Vec<u8>>,
}

/// The entries of EF.CardSecurity, when it was read.
#[cfg(feature = "pace")]
fn card_security_infos(files: &[FileRead]) -> Option<&[SecurityInfo]> {
    return files.iter().find_map(|file| match &file.parsed {
        Some(ParsedDataGroup::EFCardSecurity(parsed)) => Some(parsed.security_infos.as_slice()),
        _ => None,
    });
}

/// Whether Terminal Authentication can be run in the master file: EF.CardSecurity has it,
/// and the chip has proved itself or can do so there (ICAO 9303 p11 section 9.2.10).
#[cfg(feature = "pace")]
fn offers_terminal_authentication(
    files: &[FileRead],
    mapping_offered: bool,
    chip_proved: bool,
) -> bool {
    use crate::chip_authentication::{offer, Offer};

    let Some(security_infos) = card_security_infos(files) else {
        return false;
    };
    let listed = security_infos.iter().any(|entry| {
        matches!(
            entry.content,
            SecurityInfoContent::TerminalAuthentication(_)
        )
    });
    return listed
        && (chip_proved || matches!(offer(security_infos, mapping_offered), Offer::Usable(_)));
}

/// Select an application, or without an identifier the master file. Never an error, as
/// what goes wrong here takes nothing away from what has been read.
///
/// Doubtful is a refusal, after which the application before is still selected.
#[cfg(feature = "pace")]
fn select_application<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    identifier: Option<&[u8]>,
    warnings: &mut Vec<String>,
) -> SessionAfter
where
    S: Smartcard + ?Sized,
{
    let mut select = match identifier {
        Some(identifier) => iso7816::apdu_select_file_by_name(identifier.to_vec()),
        None => iso7816::apdu_select_master_file(),
    };
    let warning = match select.secure_exchange(smartcard, false, Some(sm)) {
        Ok((_, status)) if status == iso7816::StatusCode::Ok as u16 => return SessionAfter::Up,
        Ok((_, status)) => {
            let warning = format!(
                "The document refused to select {} ({:04X}, {}).",
                match identifier {
                    Some(_) => "the passport application",
                    None => "its master file, where Terminal Authentication would have been run",
                },
                status,
                iso7816::status_text(status)
            );
            (warning, SessionAfter::Doubtful)
        }
        Err(error) => (error.to_string(), SessionAfter::Ended),
    };
    warn!("{}", warning.0);
    warnings.push(warning.0);
    return warning.1;
}

/// Run Terminal Authentication where the passport data is, with the authorities EF.CVCA
/// names if PACE did not name any.
#[cfg(feature = "pace")]
fn authenticate_in_passport_application<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    session: SessionAfter,
    credentials: &TerminalCredentials,
    session_keys: &mut SessionBinding,
    files: &[FileRead],
    warnings: &mut Vec<String>,
) -> (TerminalAuthentication, SessionAfter)
where
    S: Smartcard + ?Sized,
{
    if session == SessionAfter::Ended {
        let warning = "Terminal Authentication was not run, because the session with the \
                       document had ended."
            .to_string();
        warn!("{}", warning);
        warnings.push(warning);
        return (TerminalAuthentication::Incomplete, session);
    }
    if session_keys.authorities.is_empty() && session_keys.terminal_key.is_some() {
        let file_id = files.iter().find_map(|file| match &file.parsed {
            Some(ParsedDataGroup::EFDG14(dg14)) => {
                dg14.security_infos
                    .iter()
                    .find_map(|entry| match &entry.content {
                        SecurityInfoContent::TerminalAuthentication(info) => info.ef_cvca.clone(),
                        _ => None,
                    })
            }
            _ => None,
        });
        match terminal_authentication::read_trusted_authorities(smartcard, sm, file_id.as_deref()) {
            Ok(authorities) => session_keys.authorities = authorities,
            Err(error) => {
                let warning = format!("Terminal Authentication was cut short. {}", error);
                warn!("{}", warning);
                warnings.push(warning);
                return (TerminalAuthentication::Incomplete, SessionAfter::Ended);
            }
        }
    }
    return run_terminal_authentication(smartcard, sm, credentials, session_keys, warnings);
}

/// Show the chip that this reader may have its restricted files.
///
/// Never an error, for the same reason as [`run_chip_authentication`].
#[cfg(feature = "pace")]
fn run_terminal_authentication<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    credentials: &TerminalCredentials,
    session_keys: &SessionBinding,
    warnings: &mut Vec<String>,
) -> (TerminalAuthentication, SessionAfter)
where
    S: Smartcard + ?Sized,
{
    use crate::terminal_authentication::Failure;

    let terminal = credentials.terminal().holder();
    info!("<d>Starting Terminal Authentication</>");
    let (warning, session) =
        match terminal_authentication::run(smartcard, sm, credentials, session_keys) {
            Ok(()) => {
                info!(
                    "<green>Terminal Authentication passed</> (the chip accepted {}).",
                    helpers::for_terminal(&terminal)
                );
                return (
                    TerminalAuthentication::Passed { terminal },
                    SessionAfter::Up,
                );
            }
            Err(Failure::Unsuitable(reason)) => (
                format!("Terminal Authentication was not run, because {}.", reason),
                SessionAfter::Up,
            ),
            Err(Failure::Refused { step, status }) => (
                format!(
                    "Terminal Authentication did not succeed: the chip refused {} ({:04X}, {}).",
                    step,
                    status,
                    iso7816::status_text(status)
                ),
                if sm.refused_in_the_clear {
                    SessionAfter::Doubtful
                } else {
                    SessionAfter::Up
                },
            ),
            Err(Failure::Interrupted(error)) => (
                format!("Terminal Authentication was cut short. {}", error),
                SessionAfter::Ended,
            ),
        };
    // Names in certificates are whatever the certificates say.
    warn!("{}", helpers::for_terminal(&warning));
    warnings.push(warning);
    return (TerminalAuthentication::Incomplete, session);
}

/// Run Chip Authentication on its own.
///
/// Never an error: by now the document has been read, and what goes wrong here takes
/// nothing away from that. Also returns what became of the session.
#[cfg(feature = "pace")]
fn run_chip_authentication<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    files: &[FileRead],
    source: KeySource,
    mapping_offered: bool,
    warnings: &mut Vec<String>,
) -> ChipCheck
where
    S: Smartcard + ?Sized,
{
    use crate::chip_authentication::{self, Failure, Offer};

    let mut warn_that = |warning: String| {
        warn!("{}", warning);
        warnings.push(warning);
    };

    let without_key = |outcome, session| ChipCheck {
        outcome,
        session,
        terminal_key: None,
    };

    let found = match source {
        KeySource::Dg14 => files.iter().find_map(|file| match &file.parsed {
            Some(ParsedDataGroup::EFDG14(dg14)) => {
                Some((dg14.security_infos.as_slice(), Some(&file.hash)))
            }
            _ => None,
        }),
        // Signed on its own, so EF.SOD has no hash for it.
        KeySource::CardSecurity => card_security_infos(files).map(|infos| (infos, None)),
    };
    let Some((security_infos, hash)) = found else {
        warn_that(format!(
            "The document lists {} but it could not be read, so any Chip Authentication it \
             supports was not run.",
            source.name()
        ));
        return without_key(ChipAuthentication::Incomplete, SessionAfter::Up);
    };
    let variant = match chip_authentication::offer(security_infos, mapping_offered) {
        Offer::None => return without_key(ChipAuthentication::NotAttempted, SessionAfter::Up),
        Offer::Unsupported(reason) => {
            warn_that(format!(
                "The document supports Chip Authentication, but {}, so it was not run.",
                reason
            ));
            return without_key(ChipAuthentication::Incomplete, SessionAfter::Up);
        }
        Offer::Usable(variant) => variant,
    };
    // As with CAM: a key nobody vouches for is one a forged chip could have put there.
    if let Some(hash) = hash.filter(|hash| **hash != HashCheck::Matches) {
        warn_that(format!(
            "{}, so Chip Authentication was not run with its key and the chip could not be \
             checked.",
            not_vouched_for(source.name(), hash)
        ));
        return without_key(ChipAuthentication::Incomplete, SessionAfter::Up);
    }

    info!("<d>Starting Chip Authentication</>");
    match chip_authentication::run(smartcard, sm, &variant, source.file_id()) {
        Ok(terminal_key) => {
            info!(
                "<green>Chip Authentication passed</> (the chip holds the private key for its \
                 {} key, {}).",
                source.name(),
                variant.group
            );
            info!(
                "<d>Note: passauf cannot tell who issued that key without Passive \
                 Authentication, so this does not prove that the document is genuine.</>"
            );
            let passed = ChipAuthentication::Passed {
                method: ChipAuthenticationMethod::Standalone,
                source: source.name().to_string(),
                curve: variant.group.to_string(),
            };
            return ChipCheck {
                outcome: passed,
                session: SessionAfter::Up,
                terminal_key: Some(terminal_key),
            };
        }
        Err(Failure::NotProven(reason)) => {
            warn_that(format!(
                "Chip Authentication FAILED: {}. The chip may not be genuine.",
                reason
            ));
            let failed = ChipAuthentication::Failed {
                method: ChipAuthenticationMethod::Standalone,
            };
            return without_key(failed, SessionAfter::Ended);
        }
        Err(Failure::Refused(status)) => {
            warn_that(format!(
                "The document has a Chip Authentication key, but its chip refused to run Chip \
                 Authentication ({:04X}, {}). Some chips may just do this, but a copy without \
                 the private key could do the same.",
                status,
                iso7816::status_text(status)
            ));
            let session = if sm.refused_in_the_clear {
                SessionAfter::Doubtful
            } else {
                SessionAfter::Up
            };
            return without_key(ChipAuthentication::Incomplete, session);
        }
        Err(Failure::Interrupted(error)) => {
            let mut warning = format!(
                "Chip Authentication was cut short, so the chip could not be checked. {}",
                error
            );
            if variant.needs_extended_length() {
                warning.push_str(
                    " Its key needs an extended length command, which not every reader can send.",
                );
            }
            warn_that(warning);
            return without_key(ChipAuthentication::Incomplete, SessionAfter::Ended);
        }
    }
}

/// Run Active Authentication with the key in DG15.
///
/// Never an error, for the same reason as [`run_chip_authentication`].
#[cfg(feature = "pace")]
fn run_active_authentication<S>(
    smartcard: &mut Box<S>,
    sm: &mut SecureMessaging,
    session: SessionAfter,
    files: &[FileRead],
    warnings: &mut Vec<String>,
) -> ActiveAuthentication
where
    S: Smartcard + ?Sized,
{
    use crate::active_authentication::{self, Failure, Key};
    use crate::dg_parsers::public_keys::describe_public_key;

    let mut incomplete = |warning: String| {
        warn!("{}", warning);
        warnings.push(warning);
        return ActiveAuthentication::Incomplete;
    };

    let dg15 = files.iter().find_map(|file| match &file.parsed {
        Some(ParsedDataGroup::EFDG15(dg15)) => Some((dg15, &file.hash)),
        _ => None,
    });
    let Some((dg15, hash)) = dg15 else {
        return incomplete(
            "The document lists DG15 but it could not be read, so Active Authentication was \
             not run."
                .to_string(),
        );
    };
    let key = match Key::from_public_key(&dg15.public_key) {
        Ok(key) => key,
        Err(reason) => {
            return incomplete(format!(
                "The document supports Active Authentication, but {}, so it was not run.",
                reason
            ))
        }
    };
    if *hash != HashCheck::Matches {
        return incomplete(format!(
            "{}, so Active Authentication was not run with its key.",
            not_vouched_for("DG15", hash)
        ));
    }
    if session == SessionAfter::Ended {
        return incomplete(
            "Active Authentication was not run, because the session with the document ended \
             before it."
                .to_string(),
        );
    }

    info!("<d>Starting Active Authentication</>");
    match active_authentication::run(smartcard, sm, &key) {
        Ok(signature_hash) => {
            let description = describe_public_key(&dg15.public_key);
            info!(
                "<green>Active Authentication passed</> (the chip signed a challenge with its \
                 DG15 key, {}).",
                helpers::for_terminal(&description)
            );
            info!(
                "<d>Note: passauf cannot tell who issued that key without Passive \
                 Authentication, so this does not prove that the document is genuine.</>"
            );
            return ActiveAuthentication::Passed {
                key: description,
                hash: signature_hash.to_string(),
            };
        }
        Err(Failure::NotProven) => {
            let warning = "Active Authentication FAILED: the chip's signature was not made with \
                           the key in DG15. The chip may not be genuine."
                .to_string();
            warn!("{}", warning);
            warnings.push(warning);
            return ActiveAuthentication::Failed;
        }
        // The refusal may only mean that there was no session left to ask over, so it says
        // nothing about the chip.
        Err(Failure::Refused(status)) if session == SessionAfter::Doubtful => {
            return incomplete(format!(
                "Active Authentication could not be run ({:04X}, {}). The session with the \
                 document had probably ended when the chip refused an earlier step.",
                status,
                iso7816::status_text(status)
            ))
        }
        Err(Failure::Refused(status)) => {
            return incomplete(format!(
                "The document has an Active Authentication key, but its chip refused to sign \
                 ({:04X}, {}). Some chips may just do this, but a copy without the private key \
                 could do the same.",
                status,
                iso7816::status_text(status)
            ))
        }
        Err(Failure::Interrupted(error)) => {
            let mut warning = format!("Active Authentication was cut short. {}", error);
            if key.needs_extended_length(sm.algorithm) {
                warning.push_str(
                    " Its signature needs an extended length response, which not every reader \
                     can receive.",
                );
            }
            return incomplete(warning);
        }
    }
}

/// Complete a PACE-CAM check against the keys a file offers.
///
/// A pass proves the chip holds the private key for the Chip Authentication key
/// it presented. It does not prove that key belongs to a genuine document:
/// ICAO 9303 p11 section 4.4.3.5.2 requires Passive Authentication alongside
/// CAM for that, and while EF.SOD's hashes are checked, its signature is not.
#[cfg(feature = "pace")]
fn verify_chip_authentication(
    pending: &crate::pace::PendingChipAuthentication,
    keys: &[types::ef_cardaccess::ChipAuthenticationPublicKeyInfo],
    source: &str,
) -> ChipAuthentication {
    if keys.is_empty() {
        simplelog::debug!("{} offers no chip authentication public key.", source);
        return ChipAuthentication::NoKeyAvailable;
    }

    // A chip may hold several keys, so simply try each. Filtering by the
    // domain parameter ID first would be wrong: a chip is free to spell its
    // curve out as explicit domain parameters instead of naming a standardized
    // one, and then there is no ID to compare. verify() validates the point
    // against the curve PACE ran over anyway, so a key that belongs to some
    // other curve is rejected there.
    for key_info in keys.iter() {
        if pending.verify(&key_info.public_key) {
            info!(
                "<green>Chip Authentication passed</> (the chip holds the private key for its \
                 {} key on {}).",
                source,
                pending.curve()
            );
            info!(
                "<d>Note: passauf cannot tell who issued that key without Passive \
                 Authentication, so this does not prove that the document is genuine.</>"
            );
            return ChipAuthentication::Passed {
                method: ChipAuthenticationMethod::Mapping,
                source: source.to_string(),
                curve: pending.curve().to_string(),
            };
        }
    }

    simplelog::debug!(
        "No key in {} matches the chip's mapping key ({} tried).",
        source,
        keys.len()
    );
    return ChipAuthentication::Failed {
        method: ChipAuthenticationMethod::Mapping,
    };
}

/// Hold one data group's contents against the hash EF.SOD records for it.
fn check_data_group_hash(
    security_object: &types::EFSOD,
    dg_info: &types::DataGroup,
    file_data: &[u8],
) -> HashCheck {
    let expected = match security_object
        .data_group_hashes
        .iter()
        .find(|data_group_hash| data_group_hash.data_group_number == u64::from(dg_info.dg_num))
    {
        Some(expected) => expected,
        // EF.SOD says nothing about this data group, which is not an error in
        // itself but does mean nothing was checked.
        None => return HashCheck::NotCovered,
    };

    // The hash covers the file exactly as read, outer tag included.
    let actual = security_object.hash_algorithm.hash(file_data);
    if actual == expected.hash {
        info!(
            "<green>{} matches its {} hash in EF.SOD.</>",
            dg_info.name, security_object.hash_algorithm
        );
        return HashCheck::Matches;
    }

    error!(
        "<red>{} does NOT match its hash in EF.SOD.</> Expected {}, got {}.",
        dg_info.name,
        hex(&expected.hash),
        hex(&actual)
    );
    return HashCheck::Mismatch {
        expected: expected.hash.clone(),
        actual,
    };
}

/// Correct the reason the files read before EF.SOD went unchecked.
///
/// EF.CardAccess, EF.DIR, EF.COM and EF.SOD itself are all read before there is
/// a security object to hold anything against, so each one is left saying it
/// was not checked because EF.SOD was not read. Once EF.SOD *has* been read,
/// that reads as a contradiction next to the data groups reporting matches.
/// None of them is a data group, and EF.SOD records no hash for any of them, so
/// the honest reason is that it does not cover them.
fn mark_files_read_before_the_security_object(files: &mut [FileRead]) {
    for file in files.iter_mut() {
        if file.hash == HashCheck::NoSecurityObject {
            file.hash = HashCheck::NotCovered;
        }
    }
}

/// The tags of the data groups EF.SOD has hashes for, as EF.COM would list them.
fn data_group_tags(security_object: &types::EFSOD) -> Vec<u8> {
    return types::DATA_GROUPS
        .iter()
        .filter(|dg_info| dg_info.in_lds1 && dg_info.dg_num > 0)
        .filter(|dg_info| {
            security_object
                .data_group_hashes
                .iter()
                .any(|hash| hash.data_group_number == u64::from(dg_info.dg_num))
        })
        .map(|dg_info| dg_info.tag)
        .collect();
}

/// Report where EF.COM's file list and EF.SOD's hash list disagree.
///
/// EF.SOD is signed and EF.COM is not, so EF.COM listing fewer data groups than
/// EF.SOD covers is the interesting direction: it is what removing a data group
/// from a document would look like to a reader that trusts EF.COM.
fn data_groups_missing_from_ef_com(
    ef_com: &types::EFCom,
    security_object: &types::EFSOD,
) -> Vec<u64> {
    let mut missing: Vec<u64> = vec![];
    for data_group_hash in security_object.data_group_hashes.iter() {
        let dg_info = types::DATA_GROUPS.iter().find(|dg_info| {
            dg_info.in_lds1 && u64::from(dg_info.dg_num) == data_group_hash.data_group_number
        });
        match dg_info {
            Some(dg_info) if !ef_com.data_group_tag_list.contains(&dg_info.tag) => {
                missing.push(data_group_hash.data_group_number)
            }
            _ => continue,
        }
    }
    return missing;
}

/// Warn about each data group EF.SOD covers and EF.COM leaves out.
///
/// `consequence` follows the finding itself, for what it meant to this read.
fn warn_missing_from_ef_com(missing: &[u64], consequence: &str, warnings: &mut Vec<String>) {
    for data_group_number in missing.iter() {
        let warning = format!(
            "EF.SOD covers DG{} but EF.COM does not list it{}. EF.SOD does not cover EF.COM, so \
             its signature cannot show whether an entry was removed from EF.COM.",
            data_group_number, consequence
        );
        warn!("{}", warning);
        warnings.push(warning);
    }
}

/// Render bytes as lowercase hex, for the places a digest has to be shown.
pub fn hex(data: &[u8]) -> String {
    return data.iter().map(|byte| format!("{:02x}", byte)).collect();
}

/// A filename component that keeps one document's dump apart from another's.
///
/// The document number is the obvious choice; a CAN read has none to hand, so
/// the clock stands in.
pub fn file_prefix_for(access_key: &AccessKey) -> String {
    return match access_key {
        AccessKey::Mrz {
            document_number, ..
        } => document_number.clone(),
        AccessKey::Can(_) => helpers::unix_time().to_string(),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icao9303::DocumentHashAlgorithm;
    use crate::types::parsed_data_groups::DataGroupHash;

    const FAILED: ChipAuthentication = ChipAuthentication::Failed {
        method: ChipAuthenticationMethod::Mapping,
    };

    /// A card whose EF.CardAccess offers PACE (ECDH-GM, AES-128, P-256) and which refuses
    /// MSE:Set AT with 6A80. Every other file is missing, and GET CHALLENGE, the first
    /// step of BAC, is refused too, so a read can only end in an error. Returns the card
    /// and a flag that says whether BAC was tried.
    #[cfg(feature = "pace")]
    fn card_refusing_pace() -> (Box<dyn Smartcard>, std::rc::Rc<std::cell::Cell<bool>>) {
        return card_failing_pace(None);
    }

    /// A PACE document that either refuses MSE:Set AT (a protocol failure) or,
    /// with `password_refusal`, accepts it and then answers the first GENERAL
    /// AUTHENTICATE with that status, which is how a chip refuses the password.
    #[cfg(feature = "pace")]
    fn card_failing_pace(
        password_refusal: Option<[u8; 2]>,
    ) -> (Box<dyn Smartcard>, std::rc::Rc<std::cell::Cell<bool>>) {
        const CARD_ACCESS: [u8; 22] = [
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0C,
        ];
        let bac_tried = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = bac_tried.clone();
        let mut selected_card_access = false;
        let card = crate::smartcard_abstractions::CallbackSmartcard::new(move |apdu: &[u8]| {
            let ok = [0x90, 0x00];
            return Some(match apdu[1] {
                // SELECT: by file ID only EF.CardAccess exists; the applet by name does.
                0xA4 if apdu[2] == 0x02 && apdu.len() >= 7 => {
                    selected_card_access = apdu[5..7] == [0x01, 0x1C];
                    if selected_card_access {
                        ok.to_vec()
                    } else {
                        vec![0x6A, 0x82]
                    }
                }
                0xA4 => ok.to_vec(),
                0xB0 if selected_card_access => {
                    let offset = usize::from(u16::from_be_bytes([apdu[2], apdu[3]]));
                    let wanted = match apdu.last() {
                        Some(0) | None => 256,
                        Some(n) => *n as usize,
                    };
                    let end = (offset + wanted).min(CARD_ACCESS.len());
                    [&CARD_ACCESS[offset.min(end)..end], &ok[..]].concat()
                }
                0xB0 => vec![0x6A, 0x82],
                // MSE:Set AT, the first step of PACE.
                0x22 if password_refusal.is_some() => ok.to_vec(),
                0x22 => vec![0x6A, 0x80],
                // GENERAL AUTHENTICATE.
                0x86 => password_refusal.unwrap().to_vec(),
                // GET CHALLENGE, the first step of BAC.
                0x84 => {
                    flag.set(true);
                    vec![0x69, 0x82]
                }
                _ => vec![0x6D, 0x00],
            });
        });
        return (Box::new(card), bac_tried);
    }

    #[cfg(feature = "pace")]
    fn mrz_options(require_pace: bool) -> ReadOptions {
        return ReadOptions {
            access_key: AccessKey::Mrz {
                document_number: "L898902C3".to_string(),
                date_of_birth: "740812".to_string(),
                date_of_expiry: "120415".to_string(),
            },
            require_pace,
            ..Default::default()
        };
    }

    /// Every file's dump name is a plain filename, with no directory in it.
    #[test]
    fn dump_names_have_no_path_separators() {
        assert_eq!(dump_name("EF.ATR/INFO"), "EF_ATR_INFO");
        for dg_info in types::DATA_GROUPS.iter() {
            let name = dump_name(dg_info.name);
            assert!(
                !name.contains(['/', '.']),
                "{} dumps as {}",
                dg_info.name,
                name
            );
            assert_eq!(file_stem_names(&format!("L898902C3-{}.bin", name)), name);
        }
    }

    #[test]
    fn the_pace_failed_message_reads_as_one_sentence() {
        assert_eq!(
            SessionError::PaceFailed("the chip said no".to_string()).to_string(),
            "The document offers PACE but it failed, so the read stopped without \
             falling back to BAC: the chip said no"
        );
    }

    /// A CAN that is not all ASCII digits is refused before anything is sent.
    #[test]
    fn a_can_that_is_not_digits_never_reaches_the_card() {
        for can in ["", "12345a", "١٢٣٤٥٦", "123 456"] {
            let sent = std::rc::Rc::new(std::cell::Cell::new(0));
            let counter = sent.clone();
            let mut card = Box::new(crate::smartcard_abstractions::CallbackSmartcard::new(
                move |_: &[u8]| {
                    counter.set(counter.get() + 1);
                    None
                },
            ));
            let options = ReadOptions {
                access_key: AccessKey::Can(can.to_string()),
                ..Default::default()
            };
            let result = read_document(&mut card, &options, &mut |_| {});
            if cfg!(feature = "pace") {
                assert!(matches!(result, Err(SessionError::InvalidCan)), "{:?}", can);
            }
            assert_eq!(sent.get(), 0, "{:?} was sent to the card", can);
        }
    }

    /// By default a refused PACE is followed by BAC, as before.
    #[cfg(feature = "pace")]
    #[test]
    fn a_refused_pace_falls_back_to_bac_by_default() {
        let (mut card, bac_tried) = card_refusing_pace();
        let result = read_document(&mut card, &mrz_options(false), &mut |_| {});
        // The card refuses GET CHALLENGE, before any key is involved, so the details
        // given must not get the blame.
        assert!(
            matches!(result, Err(SessionError::BacFailed(_))),
            "expected BacFailed, got {:?}",
            result.err()
        );
        assert!(bac_tried.get(), "BAC was not tried after PACE failed");
    }

    /// A refused password ends the read: BAC would use a key derived from the
    /// same details and only spend a second attempt.
    #[cfg(feature = "pace")]
    #[test]
    fn a_refused_pace_password_does_not_fall_back_to_bac() {
        // Refused outright, and refused with two attempts left.
        for refusal in [[0x63, 0x00], [0x63, 0xC2]] {
            let (mut card, bac_tried) = card_failing_pace(Some(refusal));
            let result = read_document(&mut card, &mrz_options(false), &mut |_| {});
            assert!(
                matches!(result, Err(SessionError::AuthenticationFailed(_))),
                "expected AuthenticationFailed, got {:?}",
                result.err()
            );
            assert!(
                !bac_tried.get(),
                "BAC was tried after the password was refused"
            );
        }
    }

    /// A wrong CAN is reported as a failed authentication, not as a document
    /// without PACE.
    #[cfg(feature = "pace")]
    #[test]
    fn a_refused_can_is_reported_as_an_authentication_failure() {
        let (mut card, _) = card_failing_pace(Some([0x63, 0x00]));
        let options = ReadOptions {
            access_key: AccessKey::Can("123456".to_string()),
            ..Default::default()
        };
        let result = read_document(&mut card, &options, &mut |_| {});
        assert!(
            matches!(result, Err(SessionError::AuthenticationFailed(_))),
            "expected AuthenticationFailed, got {:?}",
            result.err()
        );
    }

    /// A CAN on a document whose PACE fails for another reason is reported as
    /// a PACE failure, since the document does offer PACE.
    #[cfg(feature = "pace")]
    #[test]
    fn a_can_whose_pace_fails_is_not_blamed_on_the_document() {
        let (mut card, _) = card_refusing_pace();
        let options = ReadOptions {
            access_key: AccessKey::Can("123456".to_string()),
            ..Default::default()
        };
        let result = read_document(&mut card, &options, &mut |_| {});
        assert!(
            matches!(result, Err(SessionError::PaceFailed(_))),
            "expected PaceFailed, got {:?}",
            result.err()
        );
    }

    /// With require_pace, a refused PACE ends the read, and BAC is never started.
    #[cfg(feature = "pace")]
    #[test]
    fn a_refused_pace_stops_the_read_when_pace_is_required() {
        let (mut card, bac_tried) = card_refusing_pace();
        let result = read_document(&mut card, &mrz_options(true), &mut |_| {});
        assert!(
            matches!(result, Err(SessionError::PaceFailed(_))),
            "expected PaceFailed, got {:?}",
            result.err()
        );
        assert!(!bac_tried.get(), "BAC was tried although PACE was required");
    }

    fn security_object(
        hash_algorithm: DocumentHashAlgorithm,
        hashes: Vec<(u64, Vec<u8>)>,
    ) -> types::EFSOD {
        return types::EFSOD {
            hash_algorithm,
            data_group_hashes: hashes
                .into_iter()
                .map(|(data_group_number, hash)| DataGroupHash {
                    data_group_number,
                    hash,
                })
                .collect(),
            #[cfg(feature = "pace")]
            signer: Default::default(),
        };
    }

    fn named_data_group(name: &str) -> &'static types::DataGroup {
        return types::DATA_GROUPS
            .iter()
            .find(|dg_info| dg_info.name == name)
            .unwrap();
    }

    /// A data group whose contents hash to the value EF.SOD records passes.
    #[test]
    fn matching_hash_passes() {
        let contents = b"a data group, as read off the chip";
        let expected = DocumentHashAlgorithm::Sha256.hash(contents);
        let sod = security_object(DocumentHashAlgorithm::Sha256, vec![(1, expected)]);

        assert_eq!(
            check_data_group_hash(&sod, named_data_group("EF.DG1"), contents),
            HashCheck::Matches
        );
    }

    /// A single altered byte has to be caught, which is the whole point.
    #[test]
    fn altered_contents_fail() {
        let contents = b"a data group, as read off the chip";
        let expected = DocumentHashAlgorithm::Sha256.hash(contents);
        let sod = security_object(DocumentHashAlgorithm::Sha256, vec![(1, expected.clone())]);

        let mut tampered = contents.to_vec();
        tampered[0] ^= 0x01;
        assert_eq!(
            check_data_group_hash(&sod, named_data_group("EF.DG1"), &tampered),
            HashCheck::Mismatch {
                expected,
                actual: DocumentHashAlgorithm::Sha256.hash(&tampered),
            }
        );
    }

    /// A data group EF.SOD says nothing about is reported as unchecked rather
    /// than as a pass, so it cannot be counted as verified.
    #[test]
    fn a_data_group_absent_from_the_security_object_is_unchecked() {
        let sod = security_object(DocumentHashAlgorithm::Sha256, vec![(1, vec![0u8; 32])]);
        assert_eq!(
            check_data_group_hash(&sod, named_data_group("EF.DG2"), b"anything"),
            HashCheck::NotCovered
        );
    }

    /// A data group EF.SOD does not cover is said out loud, and the read is not
    /// called consistent while one is there.
    #[test]
    fn an_uncovered_data_group_is_not_consistent() {
        let mut integrity = Integrity {
            security_object_read: true,
            ..Default::default()
        };
        let mut warnings = vec![];
        integrity.record(
            named_data_group("EF.DG1"),
            &HashCheck::Matches,
            &mut warnings,
        );
        assert!(integrity.consistent());
        integrity.record(
            named_data_group("EF.DG11"),
            &HashCheck::NotCovered,
            &mut warnings,
        );
        assert_eq!(integrity.uncovered, vec![11]);
        assert!(!integrity.consistent());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("EF.DG11"), "{}", warnings[0]);
    }

    /// The hash algorithm comes from EF.SOD, so an older SHA-1 document works
    /// the same way.
    #[test]
    fn honours_the_algorithm_the_document_names() {
        let contents = b"a data group";
        let sod = security_object(
            DocumentHashAlgorithm::Sha1,
            vec![(1, DocumentHashAlgorithm::Sha1.hash(contents))],
        );
        assert_eq!(
            check_data_group_hash(&sod, named_data_group("EF.DG1"), contents),
            HashCheck::Matches
        );

        // The same contents under the wrong algorithm must not pass.
        let wrong = security_object(
            DocumentHashAlgorithm::Sha256,
            vec![(1, DocumentHashAlgorithm::Sha1.hash(contents))],
        );
        assert!(matches!(
            check_data_group_hash(&wrong, named_data_group("EF.DG1"), contents),
            HashCheck::Mismatch { .. }
        ));
    }

    /// The files read before EF.SOD must not go on claiming it was never read,
    /// which sits badly next to the data groups underneath them reporting
    /// matches against it.
    #[test]
    fn files_read_before_the_security_object_are_reported_as_uncovered() {
        fn file(name: &'static str, hash: HashCheck) -> FileRead {
            return FileRead {
                name,
                description: "",
                file_id: 0,
                data: Some(vec![]),
                parsed: None,
                hash,
                dumped: vec![],
            };
        }

        let mut files = vec![
            file("EF.CardAccess", HashCheck::NoSecurityObject),
            file("EF.COM", HashCheck::NoSecurityObject),
            file("EF.DG1", HashCheck::Matches),
            file(
                "EF.DG2",
                HashCheck::Mismatch {
                    expected: vec![1],
                    actual: vec![2],
                },
            ),
        ];
        mark_files_read_before_the_security_object(&mut files);

        assert_eq!(files[0].hash, HashCheck::NotCovered);
        assert_eq!(files[1].hash, HashCheck::NotCovered);
        // A real outcome is never overwritten.
        assert_eq!(files[2].hash, HashCheck::Matches);
        assert!(matches!(files[3].hash, HashCheck::Mismatch { .. }));
    }

    /// A document can publish its Chip Authentication key in EF.CardSecurity,
    /// in DG14, or in both, so the two sources have to be combined rather than
    /// the second overwriting the first.
    #[test]
    fn keeps_the_more_informative_chip_authentication_outcome() {
        let passed = ChipAuthentication::Passed {
            method: ChipAuthenticationMethod::Mapping,
            source: "DG14".to_string(),
            curve: "brainpoolP256r1".to_string(),
        };

        // A match anywhere is the whole check, so nothing later can undo it.
        assert_eq!(passed.clone().strongest(FAILED), passed);
        assert_eq!(
            ChipAuthentication::NoKeyAvailable.strongest(passed.clone()),
            passed
        );

        // A key that was checked and did not match says more than the other
        // source having had no key to offer.
        assert_eq!(FAILED.strongest(ChipAuthentication::NoKeyAvailable), FAILED);
        assert_eq!(
            ChipAuthentication::NotAttempted.strongest(ChipAuthentication::NoKeyAvailable),
            ChipAuthentication::NoKeyAvailable
        );
    }

    /// A document that stops answering ends the read with an error a caller can act
    /// on, instead of a panic only catch_unwind would stop.
    #[test]
    fn a_card_that_stops_answering_is_reported_as_lost() {
        let mut smartcard: Box<dyn Smartcard> = Box::new(
            crate::smartcard_abstractions::CallbackSmartcard::new(|_| None),
        );
        let options = ReadOptions {
            access_key: AccessKey::Mrz {
                document_number: "L898902C3".to_string(),
                date_of_birth: "740812".to_string(),
                date_of_expiry: "120415".to_string(),
            },
            ..Default::default()
        };
        assert!(matches!(
            read_document(&mut smartcard, &options, &mut |_| {}),
            Err(SessionError::CardLost)
        ));
    }

    /// EF.COM is not covered by EF.SOD's signature, so a data group dropped
    /// from its list would otherwise go unnoticed.
    #[test]
    fn spots_data_groups_missing_from_ef_com() {
        let sod = security_object(
            DocumentHashAlgorithm::Sha256,
            vec![(1, vec![0u8; 32]), (2, vec![0u8; 32])],
        );
        // EF.COM lists only DG1 (tag 0x61), while EF.SOD covers DG1 and DG2.
        let ef_com = types::EFCom {
            lds_version: None,
            unicode_version: None,
            data_group_tag_list: vec![0x61],
        };
        assert_eq!(data_groups_missing_from_ef_com(&ef_com, &sod), vec![2]);

        // With both listed, nothing is missing.
        let ef_com = types::EFCom {
            lds_version: None,
            unicode_version: None,
            data_group_tag_list: vec![0x61, 0x75],
        };
        assert!(data_groups_missing_from_ef_com(&ef_com, &sod).is_empty());
    }
}

#[cfg(test)]
pub(crate) mod import_tests {
    use super::*;
    use crate::helpers::encode_ber;
    use sha2::Digest;

    fn ber(tag: u8, body: &[u8]) -> Vec<u8> {
        return encode_ber(&[tag], &body.to_vec());
    }

    /// The smallest EF.SOD that names a hash algorithm and one data group hash.
    pub(crate) fn sod_over(hashes: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut entries = vec![];
        for (number, hash) in hashes {
            entries.extend(ber(
                0x30,
                &[ber(0x02, &[*number]), ber(0x04, hash)].concat(),
            ));
        }
        let lds = ber(
            0x30,
            &[
                ber(0x02, &[0x00]),
                // SHA-256
                ber(
                    0x30,
                    &ber(
                        0x06,
                        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
                    ),
                ),
                ber(0x30, &entries),
            ]
            .concat(),
        );
        let encap = ber(
            0x30,
            &[
                ber(0x06, &crate::dg_parsers::cms::OID_LDS_SECURITY_OBJECT),
                ber(0xA0, &ber(0x04, &lds)),
            ]
            .concat(),
        );
        let signed = ber(0x30, &[ber(0x02, &[0x03]), ber(0x31, &[]), encap].concat());
        let content = ber(
            0x30,
            &[
                ber(
                    0x06,
                    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02],
                ),
                ber(0xA0, &signed),
            ]
            .concat(),
        );
        return ber(0x77, &content);
    }

    /// A read off a disk checks its data groups against the security object beside them,
    /// exactly as a read off a chip does. That check is about the files, so it survives
    /// being carried around in an archive; the session it was first read over does not.
    #[test]
    fn an_imported_read_is_checked_against_its_own_security_object() {
        let dg1 = b"\x61\x0BP<UTOTEST".to_vec();
        let digest = sha2::Sha256::digest(&dg1).to_vec();
        let files = vec![
            ("X-EF_DG1.bin".to_string(), dg1),
            ("X-EF_SOD.bin".to_string(), sod_over(&[(1, digest)])),
        ];

        let read = read_from_files(&files);

        assert!(
            read.integrity.security_object_read,
            "the security object beside the files was not found"
        );
        assert_eq!(read.integrity.hash_algorithm, Some("SHA-256".to_string()));
        assert_eq!(read.integrity.checked, vec![1]);
        assert!(read.integrity.mismatched.is_empty());
        assert!(matches!(
            read.file("EF.DG1").unwrap().hash,
            HashCheck::Matches
        ));
        // Nothing about a session, because there was none.
        assert!(read.authentication.is_none());
    }

    /// EF.COM leaving out a data group EF.SOD covers is worth the same warning whether
    /// the two came off a chip or out of an archive.
    #[test]
    fn an_import_flags_data_groups_ef_com_leaves_out() {
        // EF.COM listing DG1 only, beside an EF.SOD that covers DG1 and DG14.
        let ef_com = ber(0x60, &encode_ber(&[0x5C], &vec![0x61]));
        let hashes = [(1, vec![0; 32]), (14, vec![0; 32])];
        let files = vec![
            ("X-EF_COM.bin".to_string(), ef_com),
            ("X-EF_SOD.bin".to_string(), sod_over(&hashes)),
        ];

        let read = read_from_files(&files);

        assert_eq!(read.integrity.missing_from_ef_com, vec![14]);
        assert!(read
            .warnings
            .iter()
            .any(|warning| warning.contains("covers DG14 but EF.COM does not list it.")));
    }

    /// The app hands over absolute paths out of its own cache, and the directories on
    /// the way there carry dots and dashes of their own.
    #[test]
    fn finds_the_data_group_in_a_real_path() {
        assert_eq!(file_stem_names("X-EF_DG1.bin"), "EF_DG1");
        assert_eq!(
            file_stem_names(
                "/data/user/0/zone.ave.passauf/cache/documents/1754-imported/L898902C3-EF_SOD.bin"
            ),
            "EF_SOD"
        );
        // A document number with a dash in it must not take the name with it.
        assert_eq!(file_stem_names("/tmp/AB-12-EF_DG11.bin"), "EF_DG11");
        // And EF_DG1 must not answer for EF_DG11.
        assert_ne!(file_stem_names("/tmp/X-EF_DG11.bin"), "EF_DG1");
    }

    /// EF.SOD does not cover itself or EF.COM, and calling that "no security object"
    /// when one is right there reads as a failure rather than as the nothing it is.
    #[test]
    fn files_the_security_object_does_not_cover_say_so() {
        let dg1 = b"\x61\x0BP<UTOTEST".to_vec();
        let digest = sha2::Sha256::digest(&dg1).to_vec();
        let files = vec![
            ("X-EF_DG1.bin".to_string(), dg1),
            ("X-EF_SOD.bin".to_string(), sod_over(&[(1, digest)])),
        ];
        let read = read_from_files(&files);
        assert_eq!(read.file("EF.SOD").unwrap().hash, HashCheck::NotCovered);
        assert_eq!(read.file("EF.DG1").unwrap().hash, HashCheck::Matches);
    }

    /// An archive someone edited has to fail the same way a tampered chip would.
    #[test]
    fn an_altered_data_group_still_fails() {
        let digest = sha2::Sha256::digest(b"\x61\x0BP<UTOTEST".to_vec()).to_vec();
        let files = vec![
            ("X-EF_DG1.bin".to_string(), b"\x61\x0BP<UTOELSE".to_vec()),
            ("X-EF_SOD.bin".to_string(), sod_over(&[(1, digest)])),
        ];

        let read = read_from_files(&files);
        assert_eq!(read.integrity.mismatched, vec![1]);
    }
}

#[cfg(all(test, feature = "pace"))]
mod card_access_tests {
    use super::*;
    use crate::dg_parsers::security_infos::parse_security_infos;
    use iso7816_tlv::ber;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    /// Parse entries given as hex, one per SecurityInfo.
    fn infos(entries: &[&str]) -> Vec<types::SecurityInfo> {
        let tlvs: Vec<ber::Tlv> = entries
            .iter()
            .map(|entry| ber::Tlv::parse(&hex(entry)).0.unwrap())
            .collect();
        return parse_security_infos(&tlvs);
    }

    // The two PACEInfos off a Reiseausweis für Ausländer, both BrainpoolP256r1.
    const PACE_GM: &str = "3012 060A 04007F00070202040202 020102 02010D";
    const PACE_CAM: &str = "3012 060A 04007F00070202040602 020102 02010D";
    // A ChipAuthenticationInfo, which DG14 carries and EF.CardAccess need not.
    const CA_INFO: &str = "3012 060A 04007F00070202030202 020101 02010D";

    #[test]
    fn matches_when_dg14_repeats_everything() {
        let card_access = infos(&[PACE_GM, PACE_CAM]);
        let dg14 = infos(&[PACE_GM, PACE_CAM, CA_INFO]);
        assert_eq!(
            compare_card_access(&card_access, &[("DG14", &dg14)]),
            CardAccessCheck::Matches {
                sources: vec!["DG14".to_string()],
                exempt: vec![],
            }
        );
    }

    /// The downgrade case: a PACE option the signed file lists has been taken
    /// out of EF.CardAccess.
    #[test]
    fn notices_a_pace_option_missing_from_card_access() {
        let card_access = infos(&[PACE_GM]);
        let dg14 = infos(&[PACE_GM, PACE_CAM, CA_INFO]);
        match compare_card_access(&card_access, &[("DG14", &dg14)]) {
            CardAccessCheck::Differs {
                unconfirmed,
                missing_from_card_access,
                ..
            } => {
                assert!(unconfirmed.is_empty());
                // Only the PACE entry; DG14's Chip Authentication entry is its own business.
                assert_eq!(missing_from_card_access.len(), 1);
                assert!(missing_from_card_access[0].contains("id-PACE-ECDH-CAM-AES-CBC-CMAC-128"));
            }
            other => panic!("Expected a difference, got {:?}", other),
        }
    }

    /// An entry only EF.CardAccess has cannot be confirmed by anything.
    #[test]
    fn notices_an_entry_no_signed_file_repeats() {
        let card_access = infos(&[PACE_GM, PACE_CAM]);
        let dg14 = infos(&[PACE_GM]);
        match compare_card_access(&card_access, &[("DG14", &dg14)]) {
            CardAccessCheck::Differs { unconfirmed, .. } => {
                assert_eq!(unconfirmed.len(), 1);
                assert!(unconfirmed[0].contains("CAM"));
            }
            other => panic!("Expected a difference, got {:?}", other),
        }
    }

    /// Same protocol, different parameter: not the same entry.
    #[test]
    fn compares_whole_entries_not_just_protocols() {
        let card_access = infos(&["3012 060A 04007F00070202040202 020102 02010C"]);
        let dg14 = infos(&[PACE_GM]);
        assert!(matches!(
            compare_card_access(&card_access, &[("DG14", &dg14)]),
            CardAccessCheck::Differs { .. }
        ));
    }

    /// Either signed file is enough to confirm an entry, as section 4.2 allows.
    #[test]
    fn either_signed_file_confirms_an_entry() {
        let card_access = infos(&[PACE_GM, PACE_CAM]);
        let dg14 = infos(&[PACE_GM]);
        let card_security = infos(&[PACE_CAM]);
        assert_eq!(
            compare_card_access(
                &card_access,
                &[("DG14", &dg14), ("EF.CardSecurity", &card_security)]
            ),
            CardAccessCheck::Matches {
                sources: vec!["DG14".to_string(), "EF.CardSecurity".to_string()],
                exempt: vec![],
            }
        );
    }

    /// TR-03110 keeps PrivilegedTerminalInfo out of every file a reader without
    /// privileged access can open, so its absence is expected, as on a German
    /// residence permit. It is reported as exempt rather than unconfirmed.
    #[test]
    fn does_not_expect_privileged_terminal_info_to_be_repeated() {
        const PRIVILEGED_TERMINAL: &str =
            "3020 0608 04007F0007020208 3114 3012 060A 04007F00070202030202 020102 020102";
        let card_access = infos(&[PACE_GM, PRIVILEGED_TERMINAL]);
        let card_security = infos(&[PACE_GM, CA_INFO]);
        match compare_card_access(&card_access, &[("EF.CardSecurity", &card_security)]) {
            CardAccessCheck::Matches { exempt, .. } => {
                assert_eq!(exempt.len(), 1);
                assert!(exempt[0].starts_with("Privileged terminal (id-PT)"));
            }
            other => panic!("Expected a match, got {:?}", other),
        }
    }

    #[test]
    fn says_so_when_there_is_nothing_to_compare_with() {
        assert_eq!(
            compare_card_access(&infos(&[PACE_GM]), &[]),
            CardAccessCheck::NoSignedCopy
        );
    }

    fn file(name: &'static str, data: Vec<u8>, hash: HashCheck) -> FileRead {
        let dg_info = types::DATA_GROUPS
            .iter()
            .find(|dg_info| dg_info.name == name)
            .unwrap();
        return FileRead {
            name,
            description: dg_info.description,
            file_id: dg_info.file_id,
            parsed: (dg_info.parser)(&data, dg_info, false),
            data: Some(data),
            hash,
            dumped: vec![],
        };
    }

    /// A DG14 that does not match EF.SOD is not what the issuer signed, so
    /// agreeing with it would prove nothing.
    #[test]
    fn ignores_a_dg14_that_does_not_match_ef_sod() {
        let card_access = hex(&format!("3114 {}", PACE_GM));
        let dg14 = hex(&format!("6E16 3114 {}", PACE_GM));
        let mut warnings = vec![];

        let files = vec![
            file("EF.CardAccess", card_access.clone(), HashCheck::NotCovered),
            file("EF.DG14", dg14.clone(), HashCheck::Matches),
        ];
        assert!(matches!(
            check_card_access(&files, &mut warnings),
            CardAccessCheck::Matches { .. }
        ));
        assert!(warnings.is_empty());

        let files = vec![
            file("EF.CardAccess", card_access, HashCheck::NotCovered),
            file(
                "EF.DG14",
                dg14,
                HashCheck::Mismatch {
                    expected: vec![1],
                    actual: vec![2],
                },
            ),
        ];
        assert_eq!(
            check_card_access(&files, &mut warnings),
            CardAccessCheck::NoSignedCopy
        );
        // And the reader is told, since the document offers PACE.
        assert_eq!(warnings.len(), 1);
    }

    /// Nor does one that EF.SOD has no hash for, or one with no EF.SOD to check:
    /// only a DG14 that matches is the issuer's.
    #[test]
    fn ignores_a_dg14_that_ef_sod_does_not_vouch_for() {
        for hash in [HashCheck::NotCovered, HashCheck::NoSecurityObject] {
            let files = vec![
                file(
                    "EF.CardAccess",
                    hex(&format!("3114 {}", PACE_GM)),
                    HashCheck::NotCovered,
                ),
                file(
                    "EF.DG14",
                    hex(&format!("6E16 3114 {}", PACE_GM)),
                    hash.clone(),
                ),
            ];
            let mut warnings = vec![];
            assert_eq!(
                check_card_access(&files, &mut warnings),
                CardAccessCheck::NoSignedCopy,
                "{:?}",
                hash
            );
        }
    }
}

/// Whole reads of a document in software, opened with BAC.
#[cfg(all(test, feature = "pace"))]
mod chip_check_tests {
    use super::*;
    use crate::chip_authentication::Group;
    use crate::helpers::encode_ber;
    use crate::icao9303::DocumentHashAlgorithm;
    use crate::pace::domain::EcCurve;
    use crate::pace::oids::PaceAlgorithm;
    use crate::pace::software_chip::SoftwareChip;
    use crate::test_document::{
        chip_authentication_info, chip_authentication_key, dg14, dh_chip_authentication_info,
        dh_chip_authentication_key, dh_explicit, dh_key_pair_in, dh_standardized, key_pair,
        ChipKey, Document, Issuer, DATE_OF_BIRTH, DATE_OF_EXPIRY, DOCUMENT_NUMBER,
        RFC3526_2048_PRIME,
    };
    use crate::types::ef_cardaccess::DhParameters;

    const FAILED: ChipAuthentication = ChipAuthentication::Failed {
        method: ChipAuthenticationMethod::Standalone,
    };
    const AES_128: u8 = 2;
    const TDES: u8 = 1;
    /// The standardized ID of BrainpoolP256r1.
    const BRAINPOOL_P256: u8 = 13;

    fn read(document: Document) -> (DocumentRead, std::rc::Rc<std::cell::RefCell<Document>>) {
        let (mut card, document) = document.present();
        let read = read_document(&mut card, &options(), &mut |_| {}).unwrap();
        return (read, document);
    }

    /// What a progress bar goes by: one step per data group, from one up to the total.
    #[test]
    fn progress_counts_the_data_groups() {
        let (mut card, _document) = with_dg15(
            genuine(AES_128, None),
            crate::active_authentication::tests::ec_chip().0,
        )
        .present();
        let mut counts = Vec::new();
        let mut finished = Vec::new();
        let read = read_document(&mut card, &options(), &mut |stage| {
            if let Progress::ReadingFile(name, Some(count)) = stage {
                if count.file_length == 0 {
                    counts.push((name, count.number, count.total));
                } else {
                    // Always about the file just announced, and never past its end.
                    assert_eq!(counts.last(), Some(&(name, count.number, count.total)));
                    assert!(count.bytes_read <= count.file_length);
                    if count.bytes_read == count.file_length {
                        finished.push(name);
                    }
                }
            }
        })
        .unwrap();

        let data_groups: Vec<_> = read
            .files
            .iter()
            .map(|file| file.name)
            .filter(|name| name.contains("DG"))
            .collect();
        let expected: Vec<_> = data_groups
            .iter()
            .enumerate()
            .map(|(index, name)| (*name, index + 1, data_groups.len()))
            .collect();
        assert!(!expected.is_empty());
        assert_eq!(counts, expected);
        assert_eq!(finished, data_groups);
    }

    fn options() -> ReadOptions {
        return ReadOptions {
            access_key: AccessKey::Mrz {
                document_number: DOCUMENT_NUMBER.to_string(),
                date_of_birth: DATE_OF_BIRTH.to_string(),
                date_of_expiry: DATE_OF_EXPIRY.to_string(),
            },
            ..Default::default()
        };
    }

    /// A document with a key on BrainpoolP256r1 and one ChipAuthenticationInfo.
    fn genuine(cipher_arc: u8, key_id: Option<u8>) -> Document {
        let (secret, public) = key_pair(EcCurve::BrainpoolP256r1);
        let mut document = Document::with_data_groups(&[(
            14,
            dg14(&[
                chip_authentication_info(cipher_arc, key_id),
                chip_authentication_key(BRAINPOOL_P256, &public, key_id),
            ]),
        )]);
        document.chip_key = Some(ChipKey {
            group: Group::Ec(EcCurve::BrainpoolP256r1),
            secret,
            knows_set_kat: true,
        });
        return document;
    }

    fn passed() -> ChipAuthentication {
        return ChipAuthentication::Passed {
            method: ChipAuthenticationMethod::Standalone,
            source: "DG14".to_string(),
            curve: EcCurve::BrainpoolP256r1.to_string(),
        };
    }

    #[test]
    fn a_genuine_chip_passes_with_every_cipher() {
        for cipher_arc in 1..=4 {
            let (read, _) = read(genuine(cipher_arc, None));
            assert_eq!(read.chip_authentication, passed(), "cipher {}", cipher_arc);
            assert!(read.warnings.iter().all(|w| !w.contains("Chip Auth")));
        }
    }

    /// EF.SOD lists the same data groups, so a document without a usable EF.COM still
    /// reads, checks and all.
    #[test]
    fn reads_a_document_without_ef_com() {
        for ef_com in [None, Some(vec![0x04, 0x01, 0x00])] {
            let mut document = genuine(AES_128, None);
            document.files.remove(&0x011E);
            document.files.extend(ef_com.map(|data| (0x011E, data)));
            let (read, _) = read(document);
            assert!(read.file("EF.DG14").unwrap().present());
            assert_eq!(read.integrity.checked, vec![14]);
            assert!(read.integrity.missing_from_ef_com.is_empty());
            assert_eq!(read.chip_authentication, passed());
            assert!(read.warnings.iter().any(|w| w.starts_with("EF.COM, the")));
        }
    }

    #[test]
    fn a_document_with_no_list_at_all_is_an_error() {
        let mut document = genuine(AES_128, None);
        document.files.remove(&0x011E);
        document.files.remove(&0x011D);
        let (mut card, _) = document.present();
        let result = read_document(&mut card, &options(), &mut |_| {});
        assert!(matches!(result, Err(SessionError::NoFileList)));
    }

    /// DH, however the group is given, with either sequence of commands. The 2048-bit keys
    /// make for extended length commands.
    #[test]
    fn a_genuine_chip_passes_with_dh() {
        let standardized =
            |id| crate::types::ef_cardaccess::DomainParameters::Standardized(id).dh_group();
        let prime: Vec<u8> = (0..RFC3526_2048_PRIME.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&RFC3526_2048_PRIME[i..i + 2], 16).unwrap())
            .collect();
        let x942 = standardized(0).unwrap();
        let mut known = standardized(2).unwrap();
        known.order = None;
        let pkcs3 = DhParameters {
            prime,
            generator: vec![0x02],
            order: None,
        };
        std::thread::scope(|scope| {
            for (parameters, algorithm) in [
                (standardized(1).unwrap(), dh_standardized(1)),
                (x942.clone(), dh_explicit(&x942)),
                (known.clone(), dh_explicit(&known)),
                (pkcs3.clone(), dh_explicit(&pkcs3)),
            ] {
                scope.spawn(move || {
                    let (group, secret, public) = dh_key_pair_in(parameters);
                    let key = dh_chip_authentication_key(&algorithm, &public);
                    for (cipher_arc, knows_set_kat, copied) in [
                        (TDES, true, false),
                        (TDES, false, false),
                        (AES_128, true, false),
                        (4, true, false),
                        (TDES, true, true),
                        (AES_128, true, true),
                    ] {
                        let dg14 = dg14(&[dh_chip_authentication_info(cipher_arc), key.clone()]);
                        let mut document = Document::with_data_groups(&[(14, dg14)]);
                        document.chip_key = Some(ChipKey {
                            group: group.clone(),
                            secret: if copied { vec![0x03] } else { secret.clone() },
                            knows_set_kat,
                        });
                        let (read, _) = read(document);
                        let expected = match copied {
                            true => FAILED,
                            false => ChipAuthentication::Passed {
                                method: ChipAuthenticationMethod::Standalone,
                                source: "DG14".to_string(),
                                curve: group.to_string(),
                            },
                        };
                        assert_eq!(read.chip_authentication, expected, "{:?}", read.warnings);
                    }
                });
            }
        });
    }

    /// The commands of ICAO 9303 p11 sections 6.2.4.1 and 6.2.4.2, objects in order.
    #[test]
    fn the_commands_are_the_ones_the_standard_lays_out() {
        let (_, document) = read(genuine(AES_128, Some(5)));
        let document = document.borrow();
        let sent: Vec<_> = document
            .received
            .iter()
            .filter(|(header, _)| [0x22, 0x86].contains(&header[1]))
            .collect();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0, [0x0C, 0x22, 0x41, 0xA4]);
        let set_at = [
            0x80, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x02, 0x84, 0x01,
            0x05,
        ];
        assert_eq!(sent[0].1, set_at);
        assert_eq!(sent[1].0, [0x0C, 0x86, 0x00, 0x00]);
        assert_eq!(sent[1].1[..5], [0x7C, 0x43, 0x80, 0x41, 0x04]);

        let (_, document) = read(genuine(TDES, Some(5)));
        let document = document.borrow();
        let set_kat = document
            .received
            .iter()
            .find(|(header, _)| header[1] == 0x22)
            .unwrap();
        assert_eq!(set_kat.0, [0x0C, 0x22, 0x41, 0xA6]);
        assert_eq!(set_kat.1[..3], [0x91, 0x41, 0x04]);
        assert_eq!(set_kat.1[67..], [0x84, 0x01, 0x05]);
    }

    /// ICAO 9303 p11 section 8.5, note 1.
    #[test]
    fn a_chip_without_set_kat_gets_the_other_sequence() {
        let mut document = genuine(TDES, None);
        document.chip_key.as_mut().unwrap().knows_set_kat = false;
        let (read, document) = read(document);
        assert_eq!(read.chip_authentication, passed());
        assert!(document.borrow().instructions().contains(&0x86));
    }

    /// The case all of this is for: the files are right, and the private key is not.
    #[test]
    fn a_copy_without_the_private_key_fails() {
        for cipher_arc in [TDES, AES_128] {
            let mut document = genuine(cipher_arc, None);
            document.chip_key.as_mut().unwrap().secret = key_pair(EcCurve::BrainpoolP256r1).0;
            let (read, _) = read(document);
            assert_eq!(read.chip_authentication, FAILED);
            assert!(read.warnings.iter().any(|w| w.contains("FAILED")));
            // What was read stays read.
            assert_eq!(read.integrity.checked, vec![14]);
        }
    }

    #[test]
    fn a_chip_that_refuses_or_leaves_is_inconclusive() {
        let mut refusing = genuine(AES_128, None);
        refusing.chip_key = None;
        let mut leaving = genuine(AES_128, None);
        leaving.vanishes_at = Some(0x86);
        for (document, reason) in [(refusing, "refused"), (leaving, "cut short")] {
            let (read, _) = read(document);
            assert_eq!(read.chip_authentication, ChipAuthentication::Incomplete);
            assert!(read.warnings.iter().any(|w| w.contains(reason)));
            assert_eq!(read.integrity.checked, vec![14]);
        }
    }

    /// A chip that ends the session over Chip Authentication has not refused to sign, and
    /// one that only refuses in the clear can still do so.
    #[test]
    fn a_session_lost_to_chip_authentication_is_not_a_refusal_to_sign() {
        use crate::active_authentication::tests::ec_chip;
        for keeps_session in [false, true] {
            let (dg15, signer) = ec_chip();
            let mut document = with_dg15(genuine(AES_128, None), dg15);
            document.signer = Some(signer);
            document.refuses_in_the_clear = Some((0x22, keeps_session));
            let (read, _) = read(document);
            assert_eq!(read.chip_authentication, ChipAuthentication::Incomplete);
            let passed = matches!(
                read.active_authentication,
                ActiveAuthentication::Passed { .. }
            );
            assert_eq!(passed, keeps_session, "{:?}", read.warnings);
            let said = |text: &str| read.warnings.iter().any(|w| w.contains(text));
            assert!(!said("refused to sign"));
            assert_eq!(said("had probably ended"), !keeps_session);
        }
    }

    /// Nothing else would say that there is more on the chip than was read.
    #[test]
    fn says_when_a_document_has_travel_records() {
        let mut document = genuine(AES_128, None);
        let aid = lds2::Lds2Application::TravelRecords.identifier();
        document
            .files
            .insert(0x2F00, encode_ber(&[0x61], &encode_ber(&[0x4F], &aid)));
        let (read, _) = read(document);
        assert!(read
            .warnings
            .iter()
            .any(|warning| warning.contains("travel records")));
    }

    /// A key EF.SOD does not vouch for is one a forged chip could have put there.
    #[test]
    fn a_dg14_that_does_not_match_is_not_used() {
        let mut document = genuine(AES_128, None);
        let (secret, public) = key_pair(EcCurve::BrainpoolP256r1);
        document.files.insert(
            0x010E,
            dg14(&[
                chip_authentication_info(AES_128, None),
                chip_authentication_key(BRAINPOOL_P256, &public, None),
            ]),
        );
        document.chip_key.as_mut().unwrap().secret = secret;
        let (read, document) = read(document);
        assert_eq!(read.chip_authentication, ChipAuthentication::Incomplete);
        assert!(!document.borrow().instructions().contains(&0x22));
    }

    #[test]
    fn a_document_without_a_key_is_not_asked() {
        let (read, _) = read(Document::with_data_groups(&[]));
        assert_eq!(read.chip_authentication, ChipAuthentication::NotAttempted);
        assert!(read.warnings.iter().all(|w| !w.contains("Chip Auth")));
    }

    /// The same document, with a DG15 and a chip that signs for it.
    fn with_dg15(mut document: Document, dg15: Vec<u8>) -> Document {
        let dg14 = document.files.remove(&0x010E).unwrap();
        let mut both = Document::with_data_groups(&[(14, dg14), (15, dg15)]);
        both.chip_key = document.chip_key.take();
        return both;
    }

    /// Both checks run, and the second one over the session the first one set up.
    #[test]
    fn chip_and_active_authentication_both_run() {
        use crate::active_authentication::tests::{ec_chip, rsa_chip};
        for cipher_arc in [TDES, AES_128] {
            for ((dg15, signer), key, hash) in [
                (
                    rsa_chip(1024, DocumentHashAlgorithm::Sha1),
                    "RSA, 1024-bit",
                    "SHA-1",
                ),
                (
                    rsa_chip(2048, DocumentHashAlgorithm::Sha256),
                    "RSA, 2048-bit",
                    "SHA-256",
                ),
                (ec_chip(), "EC, NIST P-256 (named curve)", "SHA-256"),
            ] {
                let mut document = with_dg15(genuine(cipher_arc, None), dg15);
                document.signer = Some(signer);
                let (read, _) = read(document);
                assert_eq!(read.chip_authentication, passed());
                let ActiveAuthentication::Passed { key: k, hash: h } = &read.active_authentication
                else {
                    panic!("{:?}, {:?}", read.active_authentication, read.warnings);
                };
                assert_eq!((k.as_str(), h.as_str()), (key, hash));
            }
        }
    }

    #[test]
    fn a_chip_that_signs_with_another_key_fails() {
        use crate::active_authentication::tests::ec_chip;
        let mut document = Document::with_data_groups(&[(15, ec_chip().0)]);
        document.signer = Some(ec_chip().1);
        let (read, _) = read(document);
        assert_eq!(read.active_authentication, ActiveAuthentication::Failed);
        assert_eq!(read.chip_authentication, ChipAuthentication::NotAttempted);
        assert_eq!(read.integrity.checked, vec![15]);
    }

    #[test]
    fn active_authentication_that_cannot_run_is_inconclusive() {
        use crate::active_authentication::tests::ec_chip;
        let refusing = Document::with_data_groups(&[(15, ec_chip().0)]);
        let mut swapped = Document::with_data_groups(&[(15, ec_chip().0)]);
        let (dg15, signer) = ec_chip();
        swapped.files.insert(0x010F, dg15);
        swapped.signer = Some(signer);
        // Fails Chip Authentication, which takes the session with it.
        let (dg15, signer) = ec_chip();
        let mut ended = with_dg15(genuine(AES_128, None), dg15);
        ended.chip_key.as_mut().unwrap().secret = key_pair(EcCurve::BrainpoolP256r1).0;
        ended.signer = Some(signer);
        for (document, reason) in [
            (refusing, "refused to sign"),
            (swapped, "does not match its hash"),
            (ended, "session with the document ended"),
        ] {
            let (read, _) = read(document);
            assert_eq!(read.active_authentication, ActiveAuthentication::Incomplete);
            assert!(
                read.warnings.iter().any(|w| w.contains(reason)),
                "{:?}",
                read.warnings
            );
        }
    }

    const FINGERPRINTS: [u8; 4] = [0x63, 0x02, 0xAB, 0xCD];

    /// An issuer, and options with a terminal it lets read everything.
    fn issuer_and_terminal() -> (Issuer, ReadOptions) {
        let (root, verifier, terminal) = (
            Issuer::new("UTCVCA00001"),
            Issuer::new("UTDV00001"),
            Issuer::new("UTIS00001"),
        );
        let certificates = [
            verifier.certify(&terminal, 0x03),
            root.certify(&verifier, 0x83),
        ];
        let options = ReadOptions {
            read_binary_files: true,
            terminal: Some(TerminalCredentials::new(&certificates, &terminal.key_file()).unwrap()),
            ..options()
        };
        return (root, options);
    }

    /// A document with fingerprints that only terminals `root` vouches for may have.
    fn with_fingerprints(root: &Issuer) -> Document {
        let (secret, public) = key_pair(EcCurve::BrainpoolP256r1);
        let mut document = Document::with_data_groups(&[
            (3, FINGERPRINTS.to_vec()),
            (
                14,
                dg14(&[
                    chip_authentication_info(AES_128, None),
                    chip_authentication_key(BRAINPOOL_P256, &public, None),
                ]),
            ),
        ]);
        document.chip_key = Some(ChipKey {
            group: Group::Ec(EcCurve::BrainpoolP256r1),
            secret,
            knows_set_kat: false,
        });
        document
            .trusted
            .insert(root.name.as_bytes().to_vec(), root.public.clone());
        // EF.CVCA
        let mut authorities = encode_ber(&[0x42], root.name.as_bytes());
        authorities.resize(36, 0);
        document.files.insert(0x011C, authorities);
        return document;
    }

    /// The same, opened with PACE, and with a signed copy of its key in the master file.
    fn with_master_file(root: &Issuer) -> Document {
        let mut document = with_fingerprints(root);
        // id-PACE-ECDH-GM-AES-CBC-CMAC-128, version 2, BrainpoolP256r1
        let oid = [4, 0, 0x7F, 0, 7, 2, 2, 4, 2, 2];
        let pace = [encode_ber(&[0x06], &oid), vec![2, 1, 2, 2, 1, 13]].concat();
        let pace = encode_ber(&[0x30], &pace);
        document
            .other_files
            .insert((0, 0x011C), encode_ber(&[0x31], &pace));
        // id-TA
        let terminal_oid = [4, 0, 0x7F, 0, 7, 2, 2, 2];
        let terminal = [encode_ber(&[0x06], &terminal_oid), vec![2, 1, 2]].concat();
        let terminal = encode_ber(&[0x30], &terminal);
        let dg14 = helpers::parse_tlv(&document.files[&0x010E]).unwrap();
        let chip = helpers::get_tlv_constructed_value(&dg14)[0].clone();
        let infos = [helpers::get_tlv_value_bytes(&chip), terminal, pace].concat();
        document.other_files.insert(
            (0, 0x011D),
            crate::dg_parsers::ef_cardsecurity::tests::wrap_in_signed_data(encode_ber(
                &[0x31],
                &infos,
            )),
        );
        document.pace = Some(SoftwareChip::new(
            "123456",
            PaceAlgorithm::from_oid_bytes(&oid).unwrap(),
        ));
        return document;
    }

    fn read_with(document: Document, options: &ReadOptions) -> (DocumentRead, Document) {
        let (mut card, document) = document.present();
        let read = read_document(&mut card, options, &mut |_| {}).unwrap();
        drop(card);
        let document = std::rc::Rc::try_unwrap(document).ok().unwrap().into_inner();
        return (read, document);
    }

    fn accepted() -> TerminalAuthentication {
        return TerminalAuthentication::Passed {
            terminal: "UTIS00001".to_string(),
        };
    }

    /// The files that wait for the terminal are in the count from the start, and the
    /// checks they wait for say how far it has got.
    #[test]
    fn progress_counts_the_files_that_wait_for_the_terminal() {
        let (root, options) = issuer_and_terminal();
        for document in [with_fingerprints(&root), with_master_file(&root)] {
            let options = ReadOptions {
                access_key: match document.pace {
                    Some(_) => AccessKey::Can("123456".to_string()),
                    None => options.access_key.clone(),
                },
                ..options.clone()
            };
            let (mut card, _document) = document.present();
            let mut stages = Vec::new();
            read_document(&mut card, &options, &mut |stage| match stage {
                Progress::ReadingFile(name, Some(count)) if count.file_length == 0 => {
                    stages.push((name, count.number, count.total));
                }
                Progress::CheckingChip(count) => {
                    let count = count.expect("There is a file left to read");
                    stages.push(("check", count.number, count.total));
                }
                _ => {}
            })
            .unwrap();
            stages.dedup();
            assert_eq!(
                stages,
                [("EF.DG14", 1, 2), ("check", 1, 2), ("EF.DG3", 2, 2)]
            );
        }
    }

    #[test]
    fn a_terminal_the_chip_accepts_reads_the_fingerprints() {
        let (root, options) = issuer_and_terminal();
        let (read, document) = read_with(with_fingerprints(&root), &options);
        assert_eq!(
            read.terminal_authentication,
            accepted(),
            "{:?}",
            read.warnings
        );
        assert!(document.terminal_accepted);
        let fingerprints = read.file("EF.DG3").unwrap();
        assert_eq!(fingerprints.data.as_deref(), Some(&FINGERPRINTS[..]));
        assert_eq!(fingerprints.hash, HashCheck::Matches);
        assert_eq!(read.integrity.checked, [14, 3]);
        // Read last, and listed where it belongs.
        let names: Vec<&str> = read.files.iter().map(|file| file.name).collect();
        assert_eq!(names[names.len() - 2..], ["EF.DG3", "EF.DG14"]);
    }

    #[test]
    fn nothing_is_shown_to_the_chip_without_certificates() {
        let (root, mut options) = issuer_and_terminal();
        options.terminal = None;
        let (read, document) = read_with(with_fingerprints(&root), &options);
        assert_eq!(
            read.terminal_authentication,
            TerminalAuthentication::NotAttempted
        );
        assert!(!read.file("EF.DG3").unwrap().present());
        assert!(!document.instructions().contains(&0x2A));
    }

    /// What goes wrong costs the restricted files and nothing else.
    #[test]
    fn a_terminal_the_chip_does_not_accept_still_reads_the_rest() {
        let (root, options) = issuer_and_terminal();
        let other = Issuer::new("UTCVCA00002");
        // The name fits and the key does not.
        let impostor = Issuer::new("UTCVCA00001");
        let mut copy = with_fingerprints(&root);
        copy.chip_key.as_mut().unwrap().secret = key_pair(EcCurve::BrainpoolP256r1).0;
        let mut taken_away = with_fingerprints(&root);
        taken_away.vanishes_at = Some(0x2A);
        for (document, reason) in [
            (with_fingerprints(&other), "trusts UTCVCA00002"),
            (
                with_fingerprints(&impostor),
                "refused the certificate of UTDV00001 (6300",
            ),
            (copy, "session with the document had ended"),
            (taken_away, "Terminal Authentication was cut short"),
        ] {
            let (read, document) = read_with(document, &options);
            assert_eq!(
                read.terminal_authentication,
                TerminalAuthentication::Incomplete
            );
            assert!(
                read.warnings.iter().any(|w| w.contains(reason)),
                "{:?}",
                read.warnings
            );
            assert!(!document.terminal_accepted);
            assert!(read.file("EF.DG3").map_or(true, |file| !file.present()));
            assert!(read.file("EF.DG14").unwrap().present());
        }
    }

    /// LDS2 needs it there, and the rights last into the passport application.
    #[test]
    fn terminal_authentication_runs_in_the_master_file() {
        let (root, mut options) = issuer_and_terminal();
        options.access_key = AccessKey::Can("123456".to_string());
        for refuses_master_file in [false, true] {
            let mut document = with_master_file(&root);
            document.refuses_master_file = refuses_master_file;
            // Only PACE can say what the chip trusts.
            document.files.remove(&0x011C);
            let (read, _) = read_with(document, &options);
            assert_eq!(
                read.terminal_authentication,
                accepted(),
                "{:?}",
                read.warnings
            );
            assert!(read.file("EF.DG3").unwrap().present());
            let ChipAuthentication::Passed { source, .. } = &read.chip_authentication else {
                panic!("{:?}", read.chip_authentication);
            };
            let expected = if refuses_master_file {
                "DG14"
            } else {
                "EF.CardSecurity"
            };
            assert_eq!(source, expected);
        }
    }

    /// A document with one entry stamp and one set of additional biometrics.
    fn with_lds2(root: &Issuer) -> Document {
        use crate::dg_parsers::lds2::tests::{certificate_record, travel_record, travel_template};
        let mut document = with_master_file(root);
        let application = |last| {
            let aid = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, last];
            return encode_ber(&[0x61], &encode_ber(&[0x4F], &aid));
        };
        document
            .files
            .insert(0x2F00, [application(1), application(3)].concat());
        let stamp = |date| travel_record(&travel_template(date), &[1; 64], 1);
        document.records.insert(
            (1, 0x0101),
            vec![
                stamp(b"20260102"),
                // Longer than a short answer has room for.
                [stamp(b"20260304"), vec![0; 300]].concat(),
            ],
        );
        document.records.insert((1, 0x0102), vec![]);
        // A certificate the stamps name and that did not sign them.
        document.records.insert(
            (1, 0x011A),
            vec![certificate_record(&key_pair(EcCurve::BrainpoolP256r1).1)],
        );
        let biometrics = encode_ber(&[0x5F, 0x2E], &[0xAB; 700]);
        document
            .other_files
            .insert((3, 0x0207), encode_ber(&[0x7F, 0x2E], &biometrics));
        return document;
    }

    #[test]
    fn reads_the_lds2_applications() {
        let (root, mut options) = issuer_and_terminal();
        options.access_key = AccessKey::Can("123456".to_string());
        let directory = std::env::temp_dir().join(format!("passauf-lds2-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        options.dump_path = Some(directory.clone());
        let (live, _) = read_with(with_lds2(&root), &options);

        // What the read hands over is also what was written, and nothing else was.
        let mut saved: Vec<(String, Vec<u8>)> = live
            .files
            .iter()
            .flat_map(|file| &file.dumped)
            .map(|file| (file.name.clone(), file.data.clone()))
            .collect();
        let mut written: Vec<(String, Vec<u8>)> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                return (name, std::fs::read(entry.path()).unwrap());
            })
            .collect();
        std::fs::remove_dir_all(&directory).unwrap();
        saved.sort();
        written.sort();
        assert!(!saved.is_empty());
        assert!(saved == written);

        // What was saved reads the same as what came from the chip.
        let again = read_from_files(&saved);

        for read in [&live, &again] {
            let Some(ParsedDataGroup::SignedRecords(stamps)) =
                &read.file("EF.EntryRecords").unwrap().parsed
            else {
                panic!("{:?}", read.warnings);
            };
            let dates: Vec<&str> = stamps
                .iter()
                .flat_map(|stamp| &stamp.fields)
                .filter(|(label, _)| label == "Date")
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(dates, ["2026-01-02", "2026-03-04"]);
            assert!(read
                .warnings
                .iter()
                .any(|w| w.starts_with("2 of the 2 signatures in EF.EntryRecords")));
            let biometrics = read.file("EF.Biometrics7").unwrap();
            assert!(biometrics.parsed.is_some());
            assert_eq!(biometrics.hash, HashCheck::NotCovered);
            assert!(read.file("EF.VisaRecords").is_none());
        }
        assert!(
            !live.warnings.iter().any(|w| w.contains("LDS2")),
            "{:?}",
            live.warnings
        );
    }

    #[test]
    fn says_why_lds2_was_not_read() {
        let (root, mut options) = issuer_and_terminal();
        options.access_key = AccessKey::Can("123456".to_string());
        // The rights are only good for the passport application.
        let mut refused = with_lds2(&root);
        refused.refuses_lds2 = true;
        let untrusting = with_lds2(&Issuer::new("UTCVCA00002"));
        let mut taken_away = with_lds2(&root);
        taken_away.vanishes_at = Some(0xB2);
        for (document, reason) in [
            (refused, "refused to open them (6982"),
            (untrusting, "as they need Terminal Authentication"),
            (taken_away, "was cut short"),
        ] {
            let (read, _) = read_with(document, &options);
            assert!(
                read.warnings.iter().any(|w| w.contains(reason)),
                "{:?}",
                read.warnings
            );
            assert!(read.file("EF.DG14").unwrap().present());
        }
    }
}
