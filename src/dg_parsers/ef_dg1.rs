use crate::dg_parsers::helpers as dg_helpers;
use crate::helpers;
use crate::types;
#[cfg(feature = "cli")]
use simplelog::info;
use simplelog::{debug, warn};

impl types::TD1Mrz {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self) {
        dg_helpers::print_string_element("Document Size", &"TD1 (ID-size)".to_string());
        dg_helpers::print_string_element(
            "Document Type",
            &dg_helpers::parse_mrz_document_code(&self.document_code, &self.issuing_state),
        );
        dg_helpers::print_string_element(
            "Issuing State",
            &dg_helpers::format_country_code(&self.issuing_state),
        );
        if types::is_blank_zone(&self.raw_mrz) {
            dg_helpers::print_string_element("MRZ Checksums", &"Not present".to_string());
            return;
        }
        dg_helpers::print_string_element_as_name("Name of Holder", &self.name_of_holder);
        dg_helpers::print_string_element("Document Number", &self.document_number);
        dg_helpers::print_string_element(
            "Nationality",
            &dg_helpers::format_country_code(&self.nationality),
        );
        dg_helpers::print_string_element_as_mrz_date(
            "Date of Birth",
            &self.date_of_birth,
            dg_helpers::DateKind::Past,
        );
        dg_helpers::print_string_element("Legal Sex Marker", &dg_helpers::parse_mrz_sex(self.sex));
        dg_helpers::print_string_element_as_mrz_date(
            "Date of Expiry",
            &self.date_of_expiry,
            dg_helpers::DateKind::Expiry,
        );
        if self.optional_data_elements_line_1.len() != 0 {
            dg_helpers::print_string_element(
                "Optional elements (Line 1)",
                &self.optional_data_elements_line_1,
            );
        }
        if self.optional_data_elements_line_2.len() != 0 {
            dg_helpers::print_string_element(
                "Optional elements (Line 2)",
                &self.optional_data_elements_line_2,
            );
        }
        let checksum_result = self.validate_check_digits(true);
        let checksum_text = match checksum_result.iter().all(|&val| val == true) {
            true => "</><green>All valid!</>",
            false => "</><red>Mismatches found!</>",
        }
        .to_string();
        dg_helpers::print_string_element("MRZ Checksums", &checksum_text);
    }
}

impl types::TD3Mrz {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self) {
        dg_helpers::print_string_element("Document Size", &"TD3 (Passport-size)".to_string());
        dg_helpers::print_string_element(
            "Document Type",
            &dg_helpers::parse_mrz_document_code(&self.document_code, &self.issuing_state),
        );
        dg_helpers::print_string_element(
            "Issuing State",
            &dg_helpers::format_country_code(&self.issuing_state),
        );
        if types::is_blank_zone(&self.raw_mrz) {
            dg_helpers::print_string_element("MRZ Checksums", &"Not present".to_string());
            return;
        }
        dg_helpers::print_string_element_as_name("Name of Holder", &self.name_of_holder);
        dg_helpers::print_string_element("Document Number", &self.document_number);
        dg_helpers::print_string_element(
            "Nationality",
            &dg_helpers::format_country_code(&self.nationality),
        );
        dg_helpers::print_string_element_as_mrz_date(
            "Date of Birth",
            &self.date_of_birth,
            dg_helpers::DateKind::Past,
        );
        dg_helpers::print_string_element("Legal Sex Marker", &dg_helpers::parse_mrz_sex(self.sex));
        dg_helpers::print_string_element_as_mrz_date(
            "Date of Expiry",
            &self.date_of_expiry,
            dg_helpers::DateKind::Expiry,
        );
        dg_helpers::print_string_element(
            "Optional elements",
            &self.personal_number_or_optional_data_elements,
        );
        let checksum_result = self.validate_check_digits(true);
        let checksum_text = match checksum_result.iter().all(|&val| val == true) {
            true => "</><green>All valid!</>",
            false => "</><red>Mismatches found!</>",
        }
        .to_string();
        dg_helpers::print_string_element("MRZ Checksums", &checksum_text);
    }
}

impl types::MRZ {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self) {
        match self {
            Self::TD1(mrzobj) => mrzobj.fancy_print(),
            Self::TD3(mrzobj) => mrzobj.fancy_print(),
        }
    }
}

impl types::EFDG1 {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        for row in types::mrz_rows(&self.raw_mrz) {
            dg_helpers::print_string_element("MRZ", &row);
        }
        match &self.mrz {
            Some(mrz) => mrz.fancy_print(),
            None => {
                dg_helpers::print_string_element("MRZ Contents", &"Could not be parsed".to_string())
            }
        }
        info!("");
    }
}

pub fn parser(
    data: &Vec<u8>,
    data_group: &types::DataGroup,
    print_data: bool,
) -> Option<types::ParsedDataGroup> {
    // Parse the base TLV
    let base_tlv = helpers::parse_tlv(data)?;
    debug!("base_tlv: {:02x?}", &base_tlv);

    let base_tlv_tag = helpers::get_tlv_tag(&base_tlv);
    if base_tlv_tag != u32::from(data_group.tag) {
        warn!(
            "Found {}'s TLV tag as 0x{:X} (expected 0x{:X}), skipping parsing.",
            data_group.name, base_tlv_tag, data_group.tag
        );
        return None;
    };

    // Get the TLVs stored inside the base tag and sort them by tag number
    let base_tlv_value = helpers::get_tlv_constructed_value(&base_tlv);
    let tlvs = helpers::sort_tlvs_by_tag(&base_tlv_value);
    debug!("tlvs: {:02x?}", tlvs);

    // Deserialize the file from the given TLV data.
    let Some(mrz_text) = dg_helpers::tlv_get_string_value(&tlvs, &0x5F1F) else {
        warn!("DG1 has no MRZ field (0x5F1F).");
        return None;
    };
    let mrz = types::MRZ::deserialize(&mrz_text);
    if mrz.is_none() {
        // The length and not the text, which is somebody's personal details.
        warn!(
            "Could not parse the MRZ in DG1 ({} characters), showing it as it is.",
            mrz_text.chars().count()
        );
    }
    let result = types::EFDG1 {
        raw_mrz: mrz_text,
        mrz,
    };
    if print_data {
        #[cfg(feature = "cli")]
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFDG1(result));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DG1 holding the given zone, parsed. Every length here has to fit in one byte.
    fn parse(zone: &str) -> types::EFDG1 {
        let mut data = vec![0x61, zone.len() as u8 + 3, 0x5F, 0x1F, zone.len() as u8];
        data.extend_from_slice(zone.as_bytes());
        let data_group = types::DATA_GROUPS
            .iter()
            .find(|data_group| data_group.name == "EF.DG1")
            .unwrap();
        match parser(&data, data_group, false) {
            Some(types::ParsedDataGroup::EFDG1(dg1)) => dg1,
            other => panic!("expected a DG1, got {:?}", other),
        }
    }

    /// A zone that does not parse is still what the chip said.
    #[test]
    fn keeps_a_zone_it_cannot_parse() {
        // A document number that says it continues and does not, a TD2, and nonsense.
        for zone in [
            format!("{:<<90}", "I<UTO123456789"),
            format!("{:<<72}", "I<UTOMUSTERMANN<<ERIKA"),
            "NOT AN MRZ".to_string(),
        ] {
            let dg1 = parse(&zone);
            assert!(dg1.mrz.is_none());
            assert_eq!(dg1.raw_mrz, zone);
        }
    }

    #[test]
    fn parses_a_zone_with_only_a_code_and_a_state() {
        let zone = format!("{:<<90}", "UBD");
        let dg1 = parse(&zone);
        assert_eq!(dg1.raw_mrz, zone);
        assert!(dg1.mrz.unwrap().is_blank());
    }
}
