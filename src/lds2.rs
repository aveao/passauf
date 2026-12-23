//! The LDS2 applications of ICAO 9303 p10 section 5: travel records, visa records and
//! additional biometrics.
//!
//! They sit beside the passport data in applications of their own. Every file in them
//! needs PACE and Terminal Authentication.

use simplelog::warn;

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
