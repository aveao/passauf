//! The LDS2 applications of ICAO 9303 p10 section 5: travel records, visa records and
//! additional biometrics.
//!
//! They sit beside the passport data in applications of their own. Every file in them
//! needs PACE and Terminal Authentication.

#[cfg(feature = "pace")]
use std::sync::OnceLock;

use simplelog::warn;

#[cfg(feature = "pace")]
use crate::dg_parsers;
use crate::session::FileRead;
use crate::types::{self, ParsedDataGroup};

/// One of the applications LDS2 adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lds2Application {
    TravelRecords,
    VisaRecords,
    AdditionalBiometrics,
}

impl Lds2Application {
    pub const ALL: [Lds2Application; 3] = [
        Lds2Application::TravelRecords,
        Lds2Application::VisaRecords,
        Lds2Application::AdditionalBiometrics,
    ];

    pub fn identifier(&self) -> [u8; 7] {
        let last = match self {
            Lds2Application::TravelRecords => 0x01,
            Lds2Application::VisaRecords => 0x02,
            Lds2Application::AdditionalBiometrics => 0x03,
        };
        return [0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, last];
    }

    /// What it holds, as it reads in a sentence.
    pub fn contents(&self) -> &'static str {
        return match self {
            Lds2Application::TravelRecords => "travel records",
            Lds2Application::VisaRecords => "visa records",
            Lds2Application::AdditionalBiometrics => "additional biometrics",
        };
    }
}

/// A file in one of the LDS2 applications.
#[cfg(feature = "pace")]
pub struct Lds2File {
    pub application: Lds2Application,
    /// Its name is passauf's own where the standard uses one in every application, since
    /// files are saved and shown by name.
    pub info: types::DataGroup,
    /// Whether it is made of records, rather than being one run of bytes.
    pub has_records: bool,
}

/// How many EF.Biometrics there can be.
#[cfg(feature = "pace")]
const BIOMETRICS_FILES: u16 = 64;

/// Every file LDS2 has a place for.
#[cfg(feature = "pace")]
pub fn files() -> &'static [Lds2File] {
    static FILES: OnceLock<Vec<Lds2File>> = OnceLock::new();
    return FILES.get_or_init(|| {
        use Lds2Application::*;
        let file = |application, name, file_id, description, parser| Lds2File {
            application,
            info: types::DataGroup {
                name,
                // Nothing lists these by tag.
                tag: 0xFF,
                dg_num: 0,
                file_id,
                description,
                pace_only: true,
                eac_only: true,
                in_lds1: false,
                is_binary: false,
                parser,
                dumper: dg_parsers::generic::dumper,
            },
            has_records: true,
        };
        let certificates = dg_parsers::lds2::certificates;
        let travel = dg_parsers::lds2::travel_records;
        let mut files = vec![
            file(
                TravelRecords,
                "EF.EntryRecords",
                0x0101,
                "Entry stamps",
                travel,
            ),
            file(
                TravelRecords,
                "EF.ExitRecords",
                0x0102,
                "Exit stamps",
                travel,
            ),
            file(
                TravelRecords,
                "EF.TravelCertificates",
                0x011A,
                "Certificates of who signed the stamps",
                certificates,
            ),
            file(
                VisaRecords,
                "EF.VisaRecords",
                0x0103,
                "Visas",
                dg_parsers::lds2::visa_records,
            ),
            file(
                VisaRecords,
                "EF.VisaCertificates",
                0x011A,
                "Certificates of who signed the visas",
                certificates,
            ),
            file(
                AdditionalBiometrics,
                "EF.BiometricCertificates",
                0x011A,
                "Certificates of who signed the additional biometrics",
                certificates,
            ),
        ];
        files.extend((1..=BIOMETRICS_FILES).map(|number| {
            let mut file = file(
                AdditionalBiometrics,
                // Leaked once each, and wanted for as long as passauf runs.
                format!("EF.Biometrics{}", number).leak(),
                0x0200 + number,
                "Additional biometrics",
                dg_parsers::lds2::biometrics,
            );
            file.has_records = false;
            file.info.is_binary = true;
            return file;
        }));
        return files;
    });
}

/// The LDS2 applications EF.DIR lists. None when there is no EF.DIR to go by.
pub fn listed(files: &[FileRead]) -> Option<Vec<Lds2Application>> {
    let directory = files.iter().find_map(|file| match &file.parsed {
        Some(ParsedDataGroup::EFDir(directory)) => Some(directory),
        _ => None,
    })?;
    return Some(applications_in(directory));
}

fn applications_in(directory: &types::EFDir) -> Vec<Lds2Application> {
    return Lds2Application::ALL
        .into_iter()
        .filter(|application| {
            directory
                .applications
                .iter()
                .any(|listed| listed.identifier == application.identifier())
        })
        .collect();
}

/// Check the signatures on everything LDS2 that was read, each against the certificates of
/// its own application.
#[cfg(feature = "pace")]
pub fn check_signatures(reads: &mut [FileRead], warnings: &mut Vec<String>) {
    use crate::dg_parsers::lds2::SignatureCheck;

    let application_of = |name: &str| {
        let file = files().iter().find(|file| file.info.name == name)?;
        return Some(file.application);
    };
    for application in Lds2Application::ALL {
        let certificates = reads
            .iter()
            .filter(|read| application_of(read.name) == Some(application))
            .find_map(|read| match &read.parsed {
                Some(ParsedDataGroup::SignerCertificates(certificates)) => {
                    Some(certificates.clone())
                }
                _ => None,
            });
        let Some(certificates) = certificates else {
            continue;
        };
        for read in reads.iter_mut() {
            if application_of(read.name) != Some(application) {
                continue;
            }
            let Some(ParsedDataGroup::SignedRecords(records)) = &mut read.parsed else {
                continue;
            };
            for record in records.iter_mut() {
                record.check_signature(&certificates);
            }
            let mismatches = records
                .iter()
                .filter(|record| record.check == SignatureCheck::Mismatch)
                .count();
            if mismatches > 0 {
                let warning = format!(
                    "{} of the {} signatures in {} do NOT match the certificate they name.",
                    mismatches,
                    records.len(),
                    read.name
                );
                warn!("{}", warning);
                warnings.push(warning);
            }
        }
    }
}

/// Say that a document has LDS2 applications which were not read.
pub fn warn_unread(applications: &[Lds2Application], reason: &str, warnings: &mut Vec<String>) {
    if applications.is_empty() {
        return;
    }
    let contents: Vec<&str> = applications.iter().map(Lds2Application::contents).collect();
    let warning = format!(
        "This document has {} (LDS2), which {}.",
        contents.join(" and "),
        reason
    );
    warn!("{}", warning);
    warnings.push(warning);
}

/// Why these are not read when there is nothing to show the chip.
pub const NEEDS_TERMINAL_AUTHENTICATION: &str =
    "can only be read with Terminal Authentication, by a reader whose certificates the chip \
     accepts";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_applications_a_directory_lists() {
        let entry = |identifier: &[u8]| types::Application {
            identifier: identifier.to_vec(),
            label: None,
        };
        let directory = types::EFDir {
            applications: vec![
                entry(&crate::icao9303::AID_MRTD_LDS1),
                entry(&Lds2Application::VisaRecords.identifier()),
                entry(&Lds2Application::TravelRecords.identifier()),
            ],
        };
        let found = applications_in(&directory);
        assert_eq!(
            found,
            [Lds2Application::TravelRecords, Lds2Application::VisaRecords]
        );
        let mut warnings = vec![];
        warn_unread(&found, NEEDS_TERMINAL_AUTHENTICATION, &mut warnings);
        assert!(warnings[0].contains("travel records and visa records"));
        warn_unread(&[], NEEDS_TERMINAL_AUTHENTICATION, &mut warnings);
        assert_eq!(warnings.len(), 1);
    }
}
