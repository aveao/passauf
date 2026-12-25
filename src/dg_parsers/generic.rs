#[cfg(feature = "cli")]
use crate::dg_parsers::helpers as dg_helpers;
use crate::types;
#[cfg(feature = "cli")]
use simplelog::info;

pub fn parser(
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] data: &Vec<u8>,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] data_group: &types::DataGroup,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] print_data: bool,
) -> Option<types::ParsedDataGroup> {
    #[cfg(feature = "cli")]
    if print_data {
        dg_helpers::print_section_intro(data_group);
        info!(
            "{:^pad_len$}",
            format!("<b>(No parser available for {})</>", data_group.name),
            // + 6 for bold
            pad_len = dg_helpers::SECTION_TITLE_PAD_TO_LEN + 6
        );
        dg_helpers::print_option_binary_element(
            &format!("Raw data ({}b)", data.len()),
            &Some(data),
        );
    }
    return None;
}

/// The file as the chip holds it, under a name ending in `.bin`.
///
/// Every dumper returns this first, and after it whatever it took out of the file. None
/// of them writes anything: that is up to whoever asked for the read.
pub fn dumper(
    file_data: &Vec<u8>,
    _parsed_data: &Option<types::ParsedDataGroup>,
    base_filename: &str,
) -> Vec<types::DumpedFile> {
    return vec![types::DumpedFile {
        name: format!("{}.bin", base_filename),
        data: file_data.clone(),
    }];
}
