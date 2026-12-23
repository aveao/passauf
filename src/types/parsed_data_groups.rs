use crate::types::MRZ;

#[derive(Debug, Clone)]
pub struct EFCom {
    // ICAO 9303 part 10, edition 8, 4.6.1
    pub lds_version: Option<[u8; 4]>,
    pub unicode_version: Option<String>,
    pub data_group_tag_list: Vec<u8>,
}

/// An application on the document's chip, as EF.DIR lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct Application {
    pub identifier: Vec<u8>,
    /// The document's own name for it. ICAO 9303 does not ask for one.
    pub label: Option<String>,
}

#[derive(Debug)]
pub struct EFDir {
    // ICAO 9303 part 10, edition 8, 3.11.2
    pub applications: Vec<Application>,
}

/// What the chip can do. Each field is None when the file does not say.
#[derive(Debug, Default)]
pub struct EFAtrInfo {
    // ICAO 9303 part 10, edition 8, 3.11.1
    pub extended_length: Option<bool>,
    pub command_chaining: Option<bool>,
    /// The most bytes a command may have, headers and all.
    pub max_command: Option<u64>,
    pub max_response: Option<u64>,
    /// Everything else in there, by tag.
    pub others: Vec<(u32, Vec<u8>)>,
}

#[derive(Debug)]
pub struct EFDG1 {
    // ICAO 9303 part 10, edition 8, 4.7.1
    /// The zone as the chip holds it, kept whether or not it could be parsed.
    pub raw_mrz: String,
    /// The fields read out of it, when it is a layout and a shape passauf knows.
    pub mrz: Option<MRZ>,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum BiometricImageFormat {
    Jpeg,
    Jpeg2000,
    Png,
    /// 8-bit greyscale samples under a short text header.
    Pgm,
    /// The same in colour.
    Ppm,
    /// What fingerprints are usually compressed with.
    Wsq,
    JpegLs,
    /// Nothing passauf can put a name to.
    Reserved,
}

impl BiometricImageFormat {
    pub fn get_extension(&self) -> String {
        match &self {
            BiometricImageFormat::Jpeg => "jpeg",
            BiometricImageFormat::Jpeg2000 => "jp2",
            BiometricImageFormat::Png => "png",
            BiometricImageFormat::Pgm => "pgm",
            BiometricImageFormat::Ppm => "ppm",
            BiometricImageFormat::Wsq => "wsq",
            BiometricImageFormat::JpegLs => "jls",
            BiometricImageFormat::Reserved => "image_bin",
        }
        .to_string()
    }
}

#[derive(Debug)]
pub struct Biometric {
    // ICAO 9303 part 10, edition 8, 4.7.2.1
    // Biometric Header Template (BHT) + Biometric data (encoded according to Format Owner)
    pub header_version: Option<Vec<u8>>,
    pub biometric_type: Option<Vec<u8>>,
    pub biometric_sub_type: Option<u8>,
    pub creation_timestamp: Option<Vec<u8>>,
    pub validity_period_from_through: Option<Vec<u8>>,
    pub creator_of_biometric_data: Option<Vec<u8>>,
    pub format_owner: Vec<u8>,
    pub format_type: Vec<u8>,
    /// Which finger or eye this is, when the record or the header says.
    pub position: Option<String>,
    /// The image as the record holds it, except that uncompressed samples are given
    /// the header of a PGM or PPM file.
    pub data: Vec<u8>,
    pub image_format: BiometricImageFormat,
}

#[derive(Debug)]
pub struct EFDG2_3_4 {
    // ICAO 9303 part 10, edition 8, 4.7.2/3/4
    /// How many biometrics the file says it holds. A document made for fingerprints but
    /// issued without any has a DG3 that says 0 (section 4.7.3.2.2).
    pub stated_count: Option<u8>,
    pub biometrics: Vec<Biometric>,
}

#[derive(Debug)]
pub struct EFDG5 {
    // ICAO 9303 part 10, edition 8, 4.7.5
    /// Vector of JPEG files (as Vec<u8>)
    pub displayed_portraits: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub struct EFDG7 {
    // ICAO 9303 part 10, edition 8, 4.7.7
    /// Displayed Signatures or Usual Mark
    /// Vector of JPEG files (as Vec<u8>)
    pub displayed_signatures: Vec<Vec<u8>>,
}

/// One data group's expected hash, as EF.SOD records it.
#[derive(Debug, Clone)]
pub struct DataGroupHash {
    pub data_group_number: u64,
    pub hash: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EFSOD {
    // ICAO 9303 part 10, edition 8, 4.6.2
    pub hash_algorithm: crate::icao9303::DocumentHashAlgorithm,
    pub data_group_hashes: Vec<DataGroupHash>,
    /// The Document Signer's certificate and signature, as far as they say who
    /// signed with which key. Neither is verified.
    #[cfg(feature = "pace")]
    pub signer: crate::dg_parsers::certificates::SodSigner,
}

#[cfg(feature = "pace")]
#[derive(Debug)]
pub struct EFCardSecurity {
    // ICAO 9303 part 11, section 9.2
    /// Every SecurityInfo in the file. ICAO 9303 p11 Appendix I takes the
    /// PACE-CAM key from here rather than DG14.
    pub security_infos: Vec<crate::types::ef_cardaccess::SecurityInfo>,
}

#[cfg(feature = "pace")]
impl EFCardSecurity {
    /// The chip's ECDH Chip Authentication public keys.
    pub fn chip_authentication_public_keys(
        &self,
    ) -> Vec<crate::types::ef_cardaccess::ChipAuthenticationPublicKeyInfo> {
        return crate::types::ef_cardaccess::ecdh_chip_authentication_public_keys(
            &self.security_infos,
        );
    }
}

#[cfg(feature = "pace")]
#[derive(Debug)]
pub struct EFDG14 {
    // ICAO 9303 part 10, edition 8, 4.7.14
    /// Every SecurityInfo in the file: the chip's static Chip Authentication
    /// keys, which PACE-CAM verifies the chip's mapping key against, alongside
    /// a copy of EF.CardAccess's entries and whatever else the chip supports.
    pub security_infos: Vec<crate::types::ef_cardaccess::SecurityInfo>,
}

#[cfg(feature = "pace")]
impl EFDG14 {
    /// The chip's static ECDH Chip Authentication public keys.
    pub fn chip_authentication_public_keys(
        &self,
    ) -> Vec<crate::types::ef_cardaccess::ChipAuthenticationPublicKeyInfo> {
        return crate::types::ef_cardaccess::ecdh_chip_authentication_public_keys(
            &self.security_infos,
        );
    }
}

#[cfg(feature = "pace")]
#[derive(Debug)]
pub struct EFDG15 {
    // ICAO 9303 part 10, edition 8, 4.7.15
    /// The Active Authentication public key.
    pub public_key: crate::dg_parsers::public_keys::PublicKey,
}

#[derive(Debug)]
pub struct EFDG11 {
    // ICAO 9303 part 10, edition 8, 4.7.11
    pub full_name: Option<String>,
    pub other_names: Option<Vec<String>>,
    pub personal_number: Option<String>,
    /// YYYYMMDD
    pub full_date_of_birth: Option<String>,
    pub place_of_birth: Option<String>,
    pub permanent_address: Option<String>,
    pub telephone: Option<String>,
    pub profession: Option<String>,
    pub title: Option<String>,
    pub personal_summary: Option<String>,
    /// JPEG
    pub proof_of_citizenship: Option<Vec<u8>>,
    pub other_valid_td_numbers: Option<String>,
    pub custody_information: Option<String>,
}

#[derive(Debug)]
pub struct EFDG12 {
    // ICAO 9303 part 10, edition 8, 4.7.12
    pub issuing_authority: Option<String>,
    /// YYYYMMDD
    pub date_of_issue: Option<String>,
    pub other_persons: Option<Vec<String>>,
    pub endorsements_observations: Option<String>,
    pub tax_exit_requirements: Option<String>,
    /// JPEG
    pub image_of_front_of_emrtd: Option<Vec<u8>>,
    /// JPEG
    pub image_of_rear_of_emrtd: Option<Vec<u8>>,
    /// yyyymmddhhmmss
    pub personalization_timestamp: Option<String>,
    pub personalization_device_serial_number: Option<String>,
}

/// Someone to contact in an emergency.
#[derive(Debug, Clone, PartialEq)]
pub struct PersonToNotify {
    /// YYYYMMDD
    pub date_recorded: Option<String>,
    /// As the MRZ writes one: surname first, with fillers.
    pub name: Option<String>,
    pub telephone: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug)]
pub struct EFDG16 {
    // ICAO 9303 part 10, edition 8, 4.7.16
    pub persons: Vec<PersonToNotify>,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum ParsedDataGroup {
    /// Travel records, visa records or additional biometrics (LDS2).
    #[cfg(feature = "pace")]
    SignedRecords(Vec<crate::dg_parsers::lds2::SignedRecord>),
    /// The certificates of whoever signed those.
    #[cfg(feature = "pace")]
    SignerCertificates(Vec<crate::dg_parsers::lds2::SignerCertificate>),
    EFCom(EFCom),
    EFDir(EFDir),
    EFAtrInfo(EFAtrInfo),
    EFSOD(EFSOD),
    #[cfg(feature = "pace")]
    EFCardAccess(crate::types::ef_cardaccess::EFCardAccess),
    #[cfg(feature = "pace")]
    EFCardSecurity(EFCardSecurity),
    #[cfg(feature = "pace")]
    EFDG14(EFDG14),
    #[cfg(feature = "pace")]
    EFDG15(EFDG15),
    EFDG1(EFDG1),
    EFDG2_3_4(EFDG2_3_4),
    EFDG5(EFDG5),
    EFDG7(EFDG7),
    EFDG11(EFDG11),
    EFDG12(EFDG12),
    EFDG16(EFDG16),
}
