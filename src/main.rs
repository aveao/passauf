use clap::Parser;
use simplelog::{error, info, warn, CombinedLogger, TermLogger};
use std::path::PathBuf;
use std::process::ExitCode;

use passauf::session::{
    self, AccessKey, ActiveAuthentication, Authentication, ChipAuthentication, ReadOptions,
    SessionError, TerminalAuthentication,
};
use passauf::smartcard_abstractions::ReaderInterface;
#[cfg(feature = "pace")]
use passauf::terminal_authentication::TerminalCredentials;
use passauf::types::MRZ;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct CliArgs {
    /// Write the document's files out (path optional, defaults to the current directory)
    ///
    /// Was --dump, which is kept working but no longer advertised: "dumping a passport"
    /// describes the same act rather less kindly than it deserves.
    #[arg(
        long = "export",
        alias = "dump",
        value_name = "PATH",
        default_missing_value = ".",
        value_parser = clap::value_parser!(PathBuf),
        num_args = 0..=1
    )]
    dump_path: Option<PathBuf>,

    /// Path of the reader to use.
    #[arg(short = 'p', long, value_name = "PATH")]
    reader: Option<String>,

    /// Reader backend interface to use.
    #[arg(short = 'i', long, value_name = "proxmark/pcsc", ignore_case = true, default_value_t = ReaderInterface::PCSC)]
    backend: ReaderInterface,

    /// Date of birth, YYMMDD (Requires DoE and Doc Number, mutually exclusive with CAN)
    #[arg(
        short = 'b',
        long = "dob",
        value_name = "YYMMDD",
        value_parser = parse_date_argument,
        required_unless_present_any = ["card_access_number", "mrz_lines"]
    )]
    date_of_birth: Option<String>,

    /// Date of document expiry, YYMMDD (Requires DoB and Doc Number, mutually exclusive with CAN)
    #[arg(
        short = 'e',
        long = "doe",
        value_name = "YYMMDD",
        value_parser = parse_date_argument,
        required_unless_present_any = ["card_access_number", "mrz_lines"]
    )]
    date_of_expiry: Option<String>,

    /// Document number (Requires DoB and DoE, mutually exclusive with CAN)
    #[arg(
        short = 'n',
        long = "num",
        required_unless_present_any = ["card_access_number", "mrz_lines"]
    )]
    document_number: Option<String>,

    /// The machine readable zone, which supplies DoB, DoE and Doc Number by itself.
    ///
    /// Pass one line per flag, or one flag holding every line, so pasting works.
    #[arg(
        short = 'm',
        long = "mrz",
        value_name = "LINE",
        action = clap::ArgAction::Append,
        conflicts_with_all = ["document_number", "date_of_birth", "date_of_expiry", "card_access_number"]
    )]
    mrz_lines: Vec<String>,

    /// Card Access Number (PACE-only, mutually exclusive with DoB, DoE and Doc Number)
    #[arg(
        short = 'c',
        long = "can",
        required_unless_present_any = ["date_of_birth", "date_of_expiry", "document_number", "mrz_lines"],
        conflicts_with_all = ["document_number", "date_of_birth", "date_of_expiry"]
    )]
    card_access_number: Option<String>,

    /// A certificate for Terminal Authentication, which fingerprints, irises and LDS2 need
    ///
    /// Give the flag once for each file. They have to lead from a key the chip trusts to the
    /// terminal's own certificate, and only the document's issuer can give those out. Files
    /// with fingerprints and irises are only read with --export.
    ///
    /// Careful: showing a chip valid certificates can change it for good. It may move its
    /// idea of today's date forward, after which it refuses certificates that have run out by
    /// then, and it may replace the key it trusts.
    #[cfg(feature = "pace")]
    #[arg(
        long = "terminal-cert",
        value_name = "PATH",
        action = clap::ArgAction::Append,
        requires = "terminal_key"
    )]
    terminal_certificates: Vec<PathBuf>,

    /// The private key of the terminal's certificate, unencrypted, as PEM or DER
    #[cfg(feature = "pace")]
    #[arg(
        long = "terminal-key",
        value_name = "PATH",
        requires = "terminal_certificates"
    )]
    terminal_key: Option<PathBuf>,

    /// Log level (trace/debug/info/warn/error)
    #[arg(long = "level", ignore_case = true, default_value_t = simplelog::LevelFilter::Info)]
    log_level: simplelog::LevelFilter,
}

/// Check that a date is written the way the MRZ writes it.
///
/// A date in another format derives the wrong key, and the document's refusal does not
/// say which field was at fault. Parts nobody knows are fillers or zeros in the MRZ, and
/// go into the key as such, so those are let through.
fn parse_date_argument(value: &str) -> Result<String, String> {
    let well_formed = value.len() == 6
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'<');
    if !well_formed {
        return Err("a date is six digits, YYMMDD, as in the MRZ".to_string());
    }
    // Anything with a filler in it is not a number, and has no range to be out of.
    let in_range = |part: &str, max: u8| part.parse::<u8>().map_or(true, |number| number <= max);
    if !in_range(&value[2..4], 12) || !in_range(&value[4..6], 31) {
        return Err("a date is YYMMDD, and this has no such month or day".to_string());
    }
    return Ok(value.to_string());
}

impl CliArgs {
    /// The certificates and the key for Terminal Authentication, if there are any.
    #[cfg(feature = "pace")]
    fn terminal(&self) -> Result<Option<TerminalCredentials>, String> {
        let Some(key) = &self.terminal_key else {
            return Ok(None);
        };
        let read = |path: &PathBuf| {
            std::fs::read(path)
                .map_err(|error| format!("Could not read {}: {}", path.display(), error))
        };
        let certificates: Vec<Vec<u8>> = self
            .terminal_certificates
            .iter()
            .map(read)
            .collect::<Result<_, _>>()?;
        return TerminalCredentials::new(&certificates, &read(key)?)
            .map(Some)
            .map_err(|reason| {
                format!(
                    "The terminal's certificates and key cannot be used, because {}.",
                    reason
                )
            });
    }

    /// Turn the flags into the one thing that unlocks the document.
    ///
    /// clap has already enforced that exactly one of a CAN, an MRZ, or all three of the
    /// fields an MRZ would have supplied is present, which is what makes the unwraps here
    /// safe. Only the MRZ can still fail, by not being one.
    fn access_key(&self) -> Option<AccessKey> {
        if let Some(card_access_number) = &self.card_access_number {
            return Some(AccessKey::Can(card_access_number.clone()));
        }

        if !self.mrz_lines.is_empty() {
            // Splitting on newlines lets one flag carry a pasted MRZ, and costs nothing
            // when each line arrived in its own flag.
            let lines: Vec<String> = self
                .mrz_lines
                .iter()
                .flat_map(|value| value.lines())
                .map(|line| line.to_string())
                .collect();
            let mrz = match MRZ::from_recognized_lines(&lines) {
                Ok(mrz) => mrz,
                Err(failure) => {
                    error!("<red>{}</>", failure);
                    return None;
                }
            };
            return Some(AccessKey::Mrz {
                document_number: mrz.document_number().clone(),
                date_of_birth: mrz.date_of_birth().clone(),
                date_of_expiry: mrz.date_of_expiry().clone(),
            });
        }

        return Some(AccessKey::Mrz {
            document_number: self.document_number.clone().unwrap(),
            date_of_birth: self.date_of_birth.clone().unwrap(),
            date_of_expiry: self.date_of_expiry.clone().unwrap(),
        });
    }
}

/// Summarize what the hash check established, once every file has been read.
fn print_integrity_summary(integrity: &session::Integrity) {
    if !integrity.security_object_read {
        return;
    }

    if integrity.checked.is_empty() {
        warn!("No data group hashes could be checked against EF.SOD.");
    } else if integrity.mismatched.is_empty() && !integrity.uncovered.is_empty() {
        warn!(
            "{} data group hashes match EF.SOD, but EF.SOD has no hash for {}, so {} could not \
             be checked.",
            integrity.checked.len(),
            integrity
                .uncovered
                .iter()
                .map(|number| format!("DG{}", number))
                .collect::<Vec<_>>()
                .join(", "),
            if integrity.uncovered.len() == 1 {
                "it"
            } else {
                "they"
            }
        );
    } else if integrity.mismatched.is_empty() {
        info!(
            "<green>All {} data group hashes match EF.SOD.</>",
            integrity.checked.len()
        );
        info!(
            "<d>Note: EF.SOD's signature is not verified, so this shows that the document's \
             files match each other, not that it is genuine.</>"
        );
    } else {
        error!(
            "<red>{} of {} data groups do NOT match EF.SOD</> (DG{}). The document has been \
             altered, was read incorrectly, or its issuer made a mistake.",
            integrity.mismatched.len(),
            integrity.checked.len(),
            integrity
                .mismatched
                .iter()
                .map(|number| number.to_string())
                .collect::<Vec<_>>()
                .join(", DG")
        );
    }

    if !integrity.unchecked.is_empty() {
        info!(
            "<d>Not checked, as they were not read: {}.</>",
            integrity
                .unchecked
                .iter()
                .map(|number| format!("DG{}", number))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

/// List the cryptography the document uses, gathered from across its files.
#[cfg(feature = "pace")]
fn print_cryptography(read: &session::DocumentRead) {
    let entries = passauf::inventory::cryptography(read);
    if entries.is_empty() {
        return;
    }
    info!("");
    info!("Cryptography, as the document describes itself:");
    for entry in entries.iter() {
        info!(
            "  <yellow>{}</>: {} <d>({})</>",
            passauf::helpers::for_terminal(&entry.mechanism),
            // Descriptions quote the names in the document's certificates.
            passauf::helpers::for_terminal(&entry.description),
            passauf::helpers::for_terminal(&entry.source)
        );
    }
    info!("<d>None of this is verified, and a forged document can say anything here.</>");
}

fn main() -> ExitCode {
    let args = CliArgs::parse();

    CombinedLogger::init(vec![TermLogger::new(
        args.log_level,
        simplelog::Config::default(),
        simplelog::TerminalMode::Mixed,
        simplelog::ColorChoice::Auto,
    )])
    .unwrap();

    // A CAN is only usable through PACE, so without it there is no point
    // touching a reader at all. Say so before the user goes looking for a card.
    if args.card_access_number.is_some() && !cfg!(feature = "pace") {
        error!("<red>--can needs PACE, but this build of passauf has no PACE support</> (the `pace` feature was disabled at compile time).");
        error!("Rebuild with the `pace` feature, which is enabled by default, or authenticate with --num, --dob and --doe instead.");
        return ExitCode::FAILURE;
    }

    let access_key = match args.access_key() {
        Some(access_key) => access_key,
        // access_key has already said what was wrong with it.
        None => return ExitCode::FAILURE,
    };
    #[cfg(feature = "pace")]
    let terminal = match args.terminal() {
        Ok(terminal) => terminal,
        Err(message) => {
            error!("<red>{}</>", passauf::helpers::for_terminal(&message));
            return ExitCode::FAILURE;
        }
    };
    #[cfg(feature = "pace")]
    for certificate in terminal.iter().flat_map(|terminal| terminal.certificates()) {
        info!(
            "<d>Certificate for {} ({}), {} to {}, signed by {}</>",
            passauf::helpers::for_terminal(&certificate.holder()),
            certificate.role,
            certificate.valid_from.as_deref().unwrap_or("?"),
            certificate.valid_until.as_deref().unwrap_or("?"),
            passauf::helpers::for_terminal(&certificate.authority()),
        );
    }
    let options = ReadOptions {
        file_prefix: session::file_prefix_for(&access_key),
        access_key,
        // Without --export the large files aren't worth the wait, since there is
        // nowhere for their contents to go.
        read_binary_files: args.dump_path.is_some(),
        dump_path: args.dump_path.clone(),
        print: true,
        require_pace: false,
        #[cfg(feature = "pace")]
        terminal,
    };

    // Connect to given reader
    //
    // Every way out from here on is a return rather than an exit, which would run no
    // destructors: a Proxmark is told its session is over when its interface is
    // dropped, and stays in it otherwise.
    let Some(mut interface) = args.backend.connect(&args.reader) else {
        error!("<red>Could not open the {} reader.</>", args.backend);
        return ExitCode::FAILURE;
    };

    // Select a nearby eMRTD
    let Some(mut smartcard) = interface.select() else {
        error!("<red>Could not select an eMRTD in range of the reader.</>");
        return ExitCode::FAILURE;
    };

    let result = match session::read_document(&mut smartcard, &options, &mut |_| {}) {
        Ok(result) => result,
        Err(error) => {
            error!("<red>{}</>", error);
            return match error {
                SessionError::NoFileList => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            };
        }
    };

    match &result.authentication {
        Some(Authentication::Pace { algorithm }) => {
            info!("<d>Authenticated with PACE ({})</>", algorithm)
        }
        Some(Authentication::Bac) => info!("<d>Authenticated with BAC</>"),
        // Only reachable for a read rebuilt from files, which the CLI does not do.
        None => {}
    }
    match &result.chip_authentication {
        ChipAuthentication::Passed { source, curve, .. } => info!(
            "<green>Chip Authentication passed</> against the {} key ({}).",
            source, curve
        ),
        ChipAuthentication::Failed { .. } => error!("<red>Chip Authentication failed.</>"),
        // These already said their piece as warnings while reading.
        ChipAuthentication::NoKeyAvailable
        | ChipAuthentication::Incomplete
        | ChipAuthentication::NotAttempted => {}
    }
    match &result.active_authentication {
        ActiveAuthentication::Passed { key, hash } => info!(
            "<green>Active Authentication passed</> with the DG15 key ({}, {}).",
            passauf::helpers::for_terminal(key),
            hash
        ),
        ActiveAuthentication::Failed => error!("<red>Active Authentication failed.</>"),
        // As above.
        ActiveAuthentication::Incomplete | ActiveAuthentication::NotAttempted => {}
    }

    if let TerminalAuthentication::Passed { terminal } = &result.terminal_authentication {
        info!(
            "<green>Terminal Authentication passed</>: the chip accepted {}.",
            passauf::helpers::for_terminal(terminal)
        );
    }

    print_integrity_summary(&result.integrity);
    #[cfg(feature = "pace")]
    print_cryptography(&result);

    return ExitCode::SUCCESS;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flags_are_consistent() {
        use clap::CommandFactory;
        CliArgs::command().debug_assert();
    }

    #[test]
    fn dates_are_held_to_the_format_of_the_mrz() {
        for good in ["740812", "8501<<", "850000", "<<<<<<"] {
            assert_eq!(parse_date_argument(good), Ok(good.to_string()));
        }
        for bad in [
            "", "19740812", "12.08.74", "74-8-1", "120874a", "743112", "740832", "٧٤٠",
        ] {
            assert!(parse_date_argument(bad).is_err(), "{:?} was accepted", bad);
        }
    }

    #[test]
    fn a_can_and_mrz_fields_do_not_go_together() {
        let fields = [
            "passauf", "--num", "X", "--dob", "740812", "--doe", "120415",
        ];
        assert!(CliArgs::try_parse_from(fields).is_ok());
        assert!(CliArgs::try_parse_from(["passauf", "--can", "123456"]).is_ok());
        assert!(CliArgs::try_parse_from(fields.iter().chain(["--can", "123456"].iter())).is_err());
    }
}
