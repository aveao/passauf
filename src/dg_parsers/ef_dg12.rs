use crate::dg_parsers::generic::dumper as generic_dumper;
use crate::dg_parsers::helpers as dg_helpers;
use crate::helpers;
use crate::types;
#[cfg(feature = "cli")]
use simplelog::info;
use simplelog::{trace, warn};

impl types::EFDG12 {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        dg_helpers::print_option_string_element("Issuing Authority", &self.issuing_authority);
        dg_helpers::print_option_string_element_as_dg_date("Date of issue", &self.date_of_issue);
        dg_helpers::print_option_debug_element("Other persons", &self.other_persons);
        dg_helpers::print_option_string_element(
            "Endorsements/Observations",
            &self.endorsements_observations,
        );
        dg_helpers::print_option_string_element(
            "Tax/Exit Requirements",
            &self.tax_exit_requirements,
        );
        dg_helpers::print_option_binary_element(
            "Image of front of eMRTD",
            &self.image_of_front_of_emrtd,
        );
        dg_helpers::print_option_binary_element(
            "Image of rear of eMRTD",
            &self.image_of_rear_of_emrtd,
        );
        dg_helpers::print_option_string_element(
            "Personalization Timestamp",
            &self.personalization_timestamp,
        );
        dg_helpers::print_option_string_element(
            "Personalization Device Serial Number",
            &self.personalization_device_serial_number,
        );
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
    trace!("base_tlv: {:02x?}", &base_tlv);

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
    trace!("tlvs: {:02x?}", tlvs);

    // Deserialize the file from the given TLV data.
    let result = types::EFDG12 {
        issuing_authority: dg_helpers::tlv_get_string_value(&tlvs, &0x5F19),
        date_of_issue: dg_helpers::tlv_get_string_value(&tlvs, &0x5F26),
        endorsements_observations: dg_helpers::tlv_get_string_value(&tlvs, &0x5F1B),
        tax_exit_requirements: dg_helpers::tlv_get_string_value(&tlvs, &0x5F1C),
        personalization_timestamp: dg_helpers::tlv_get_string_value(&tlvs, &0x5F55),
        personalization_device_serial_number: dg_helpers::tlv_get_string_value(&tlvs, &0x5F56),
        image_of_front_of_emrtd: dg_helpers::tlv_get_bytes(&tlvs, &0x5F1D),
        image_of_rear_of_emrtd: dg_helpers::tlv_get_bytes(&tlvs, &0x5F1E),
        other_persons: dg_helpers::counted_names(&base_tlv_value, 0x5F1A, "EF.DG12"),
    };
    if print_data {
        #[cfg(feature = "cli")]
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFDG12(result));
}

/// The file itself, plus any image it carries.
///
/// DG12 can carry scans of the document itself, front and back.
pub fn dumper(
    file_data: &Vec<u8>,
    parsed_data: &Option<types::ParsedDataGroup>,
    base_filename: &str,
) -> Vec<types::DumpedFile> {
    let mut dumped = generic_dumper(file_data, parsed_data, base_filename);

    let parsed = match parsed_data {
        Some(types::ParsedDataGroup::EFDG12(parsed)) => parsed,
        // Nothing parsed, so there is nothing to pull an image out of.
        _ => return dumped,
    };

    for (name, image) in [
        ("front", &parsed.image_of_front_of_emrtd),
        ("rear", &parsed.image_of_rear_of_emrtd),
    ] {
        let image = match image {
            Some(image) => image,
            None => continue,
        };
        dumped.push(types::DumpedFile {
            name: format!(
                "{}-{}.{}",
                base_filename,
                name,
                crate::images::file_extension(image)
            ),
            data: image.clone(),
        });
    }
    return dumped;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ICAO 9303 p10 puts the front in 5F1D and the rear in 5F1E.
    #[test]
    fn reads_the_front_and_the_rear_from_their_own_tags() {
        let dg_info = types::DATA_GROUPS
            .iter()
            .find(|dg_info| dg_info.name == "EF.DG12")
            .unwrap();
        let data = [
            &[0x6C, 0x0A][..],
            &[0x5F, 0x1D, 0x02, 0xAA, 0xAA],
            &[0x5F, 0x1E, 0x02, 0xBB, 0xBB],
        ]
        .concat();
        match parser(&data, dg_info, false) {
            Some(types::ParsedDataGroup::EFDG12(dg12)) => {
                assert_eq!(dg12.image_of_front_of_emrtd, Some(vec![0xAA, 0xAA]));
                assert_eq!(dg12.image_of_rear_of_emrtd, Some(vec![0xBB, 0xBB]));
            }
            other => panic!("DG12 did not parse: {:02x?}", other),
        }
    }

    /// The people 9303 puts in a group of their own, after a count.
    #[test]
    fn reads_the_other_persons() {
        let dg_info = &types::DATA_GROUPS[types::DataGroupEnum::EFDg12 as usize];
        let mut group = vec![0x02, 0x01, 0x02];
        for name in ["SMITH<<CHARLES", "JONES"] {
            group.extend([0x5F, 0x1A, name.len() as u8]);
            group.extend(name.bytes());
        }
        let group = [&[0xA0, group.len() as u8], &group[..]].concat();
        let data = [&[0x6C, group.len() as u8], &group[..]].concat();
        match parser(&data, dg_info, false) {
            Some(types::ParsedDataGroup::EFDG12(dg12)) => assert_eq!(
                dg12.other_persons,
                Some(vec!["SMITH  CHARLES".to_string(), "JONES".to_string()])
            ),
            other => panic!("DG12 did not parse: {:02x?}", other),
        }
    }

    /// The images DG12 carries have to be taken out of it, or the app shows a byte
    /// count for a picture it cannot display.
    #[test]
    fn takes_out_the_document_scans() {
        let parsed = Some(types::ParsedDataGroup::EFDG12(types::EFDG12 {
            issuing_authority: None,
            date_of_issue: None,
            other_persons: None,
            endorsements_observations: None,
            tax_exit_requirements: None,
            image_of_front_of_emrtd: Some(b"front of the card".to_vec()),
            image_of_rear_of_emrtd: Some(b"rear of the card".to_vec()),
            personalization_timestamp: None,
            personalization_device_serial_number: None,
        }));

        let written = dumper(&b"the raw file".to_vec(), &parsed, "doc-EF_DG12");

        // The raw file, then one per image, in the order they are listed.
        let names: Vec<&str> = written.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "doc-EF_DG12.bin",
                "doc-EF_DG12-front.jpeg",
                "doc-EF_DG12-rear.jpeg",
            ]
        );
        assert_eq!(written[1].data, b"front of the card".to_vec());
        assert_eq!(written[2].data, b"rear of the card".to_vec());
    }

    /// A document that fills in neither image has only the raw file, rather
    /// than an empty one per missing field.
    #[test]
    fn takes_out_nothing_extra_when_there_are_no_images() {
        let parsed = Some(types::ParsedDataGroup::EFDG12(types::EFDG12 {
            issuing_authority: Some("Some Authority".to_string()),
            date_of_issue: None,
            other_persons: None,
            endorsements_observations: None,
            tax_exit_requirements: None,
            image_of_front_of_emrtd: None,
            image_of_rear_of_emrtd: None,
            personalization_timestamp: None,
            personalization_device_serial_number: None,
        }));

        let written = dumper(&b"the raw file".to_vec(), &parsed, "doc-EF_DG12");
        assert_eq!(written.len(), 1);
    }
}
