use crate::dg_parsers::biometrics;
use crate::dg_parsers::generic::dumper as generic_dumper;
#[cfg(feature = "cli")]
use crate::dg_parsers::helpers as dg_helpers;
use crate::helpers;
use crate::types;
use simplelog::{info, trace, warn};
use std::{
    io,
    path::{Path, PathBuf},
};

impl types::EFDG2_3_4 {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        if self.stated_count == Some(0) {
            info!("<d>The document says none are stored.</>");
        }
        for (i, biometric) in self.biometrics.iter().enumerate() {
            info!(
                "{:^pad_len$}",
                format!("<b><u>Biometric #{}</>", i),
                // + 6 for b, u and /
                pad_len = dg_helpers::SECTION_TITLE_PAD_TO_LEN + 9
            );

            dg_helpers::print_option_string_element("Position", &biometric.position);
            dg_helpers::print_option_binary_element("Header version", &biometric.header_version);
            dg_helpers::print_option_binary_element("Biometric type", &biometric.biometric_type);
            dg_helpers::print_option_debug_element(
                "Biometric subtype",
                &biometric.biometric_sub_type,
            );
            dg_helpers::print_option_binary_element(
                "Creation timestamp",
                &biometric.creation_timestamp,
            );
            dg_helpers::print_option_binary_element(
                "Validity period",
                &biometric.validity_period_from_through,
            );
            dg_helpers::print_option_binary_element(
                "Creator of biometric data",
                &biometric.creator_of_biometric_data,
            );
            dg_helpers::print_option_binary_element("Format owner", &Some(&biometric.format_owner));
            dg_helpers::print_option_binary_element("Format type", &Some(&biometric.format_type));
            dg_helpers::print_string_element(
                "Image format",
                &biometric.image_format.get_extension(),
            );
            dg_helpers::print_option_binary_element("Image Data", &Some(&biometric.data));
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
    trace!("base_tlv: {:02x?}", &base_tlv);

    let base_tlv_tag = helpers::get_tlv_tag(&base_tlv);
    if base_tlv_tag != u32::from(data_group.tag) {
        warn!(
            "Found {}'s TLV tag as 0x{:X} (expected 0x{:X}), skipping parsing.",
            data_group.name, base_tlv_tag, data_group.tag
        );
        return None;
    };

    let base_tlv_value = helpers::get_tlv_constructed_value(&base_tlv);
    let biometric_info_template_group_template_tlv =
        helpers::get_tlv_by_tag(&base_tlv_value, 0x7F61)?;
    let biometrics = biometrics::parse_biometric_info_template_group_template(
        biometric_info_template_group_template_tlv,
    );

    // Deserialize the file from the given TLV data.
    let result = types::EFDG2_3_4 {
        stated_count: helpers::get_tlv_by_tag(
            &helpers::get_tlv_constructed_value(biometric_info_template_group_template_tlv),
            0x02,
        )
        .and_then(|count| helpers::get_tlv_value_bytes(count).first().copied()),
        biometrics,
    };
    if print_data {
        #[cfg(feature = "cli")]
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFDG2_3_4(result));
}

pub fn dumper(
    file_data: &Vec<u8>,
    parsed_data: &Option<types::ParsedDataGroup>,
    base_path: &Path,
    base_filename: &String,
) -> Result<Vec<PathBuf>, io::Error> {
    let mut written = generic_dumper(file_data, parsed_data, base_path, &base_filename)?;

    if parsed_data.is_none() {
        warn!("Could not dump EF_DG2/3/4 pictures, parsed data is empty.");
        return Ok(written);
    }

    let ef_dg2_file: &types::EFDG2_3_4 = match parsed_data.as_ref().unwrap() {
        types::ParsedDataGroup::EFDG2_3_4(file) => file,
        _ => {
            panic!("Expected EFDG2 but got {:x?}", parsed_data);
        }
    };

    // Dump all biometrics
    for (i, biometric) in ef_dg2_file.biometrics.iter().enumerate() {
        let image_filename = format!("{}-pic{}", base_filename, i + 1);
        let mut file_path = base_path.join(image_filename);
        file_path.set_extension(biometric.image_format.get_extension());

        crate::dg_parsers::generic::write_file(&file_path, &biometric.data)?;

        info!(
            "<magenta>Saved image to {}</>",
            &file_path.to_string_lossy()
        );
        written.push(file_path);
    }
    return Ok(written);
}
