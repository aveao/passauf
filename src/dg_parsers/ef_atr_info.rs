#[cfg(feature = "cli")]
use crate::dg_parsers::helpers as dg_helpers;
use crate::helpers;
use crate::types;
use simplelog::warn;

impl types::EFAtrInfo {
    /// What the file says, as label and value, for whichever frontend is showing it.
    pub fn describe(&self) -> Vec<(String, String)> {
        let supported = |supported: bool| match supported {
            true => "Supported".to_string(),
            false => "Not supported".to_string(),
        };
        let mut rows = vec![];
        if let Some(extended_length) = self.extended_length {
            rows.push(("Extended length".to_string(), supported(extended_length)));
        }
        if let Some(command_chaining) = self.command_chaining {
            rows.push(("Command chaining".to_string(), supported(command_chaining)));
        }
        for (label, limit) in [
            ("Longest command", self.max_command),
            ("Longest response", self.max_response),
        ] {
            if let Some(limit) = limit {
                rows.push((label.to_string(), format!("{} bytes", limit)));
            }
        }
        for (tag, value) in self.others.iter() {
            rows.push((format!("Object {:02X}", tag), crate::session::hex(value)));
        }
        return rows;
    }

    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        for (label, value) in self.describe() {
            dg_helpers::print_string_element(&label, &value);
        }
        simplelog::info!("");
    }
}

/// What the chip says it can do, as ICAO 9303 p10 table 29 lays it out.
///
/// A list of objects with nothing around them. The standard allows any others besides
/// the two it describes, and those are kept as they are.
pub fn parser(
    data: &Vec<u8>,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] data_group: &types::DataGroup,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] print_data: bool,
) -> Option<types::ParsedDataGroup> {
    let objects = helpers::parse_tlvs(data);
    if objects.is_empty() {
        warn!("EF.ATR/INFO has nothing in it that passauf can read.");
        return None;
    }

    let mut result = types::EFAtrInfo::default();
    for object in objects.iter() {
        let value = helpers::get_tlv_value_bytes(object);
        match helpers::get_tlv_tag(object) {
            // Card capabilities. The third byte is the one about lengths, and a card may
            // stop before it.
            0x47 if value.len() >= 3 => {
                result.command_chaining = Some(value[2] & 0x80 != 0);
                result.extended_length = Some(value[2] & 0x40 != 0);
            }
            // Extended length information: the two limits, in this order.
            0x7F66 => {
                let limits: Vec<Option<u64>> = helpers::get_tlv_constructed_value(object)
                    .iter()
                    .filter(|limit| helpers::get_tlv_tag(limit) == 0x02)
                    .map(helpers::parse_unsigned_integer)
                    .collect();
                result.max_command = limits.first().copied().flatten();
                result.max_response = limits.get(1).copied().flatten();
            }
            tag => result.others.push((tag, value)),
        }
    }
    #[cfg(feature = "cli")]
    if print_data {
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFAtrInfo(result));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &[u8]) -> Option<types::EFAtrInfo> {
        let dg_info = &types::DATA_GROUPS[types::DataGroupEnum::EFAtrInfo as usize];
        return match parser(&data.to_vec(), dg_info, true)? {
            types::ParsedDataGroup::EFAtrInfo(info) => Some(info),
            other => panic!("EF.ATR/INFO parsed as {:?}", other),
        };
    }

    #[test]
    fn reads_the_capabilities_and_limits() {
        let info = parse(&[
            0x43, 0x01, 0xB8, // card service data, which is not in the table
            0x47, 0x03, 0x94, 0x01, 0xE0, //
            0x7F, 0x66, 0x08, 0x02, 0x02, 0x04, 0x00, 0x02, 0x02, 0x08, 0x00,
        ])
        .unwrap();
        assert_eq!(info.extended_length, Some(true));
        assert_eq!(info.command_chaining, Some(true));
        assert_eq!(info.max_command, Some(1024));
        assert_eq!(info.max_response, Some(2048));
        assert_eq!(info.others, vec![(0x43, vec![0xB8])]);
        let rows = info.describe();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[3].1, "2048 bytes");
        assert_eq!(rows[4], ("Object 43".to_string(), "b8".to_string()));
    }

    #[test]
    fn odd_files_are_not_fatal() {
        for data in [&[][..], &[0x47], &[0x00; 8]] {
            assert!(parse(data).is_none());
        }
        // Capabilities that stop early, and limits that are not there.
        let info = parse(&[0x47, 0x01, 0x94, 0x7F, 0x66, 0x02, 0x02, 0x00]).unwrap();
        assert_eq!(info.extended_length, None);
        assert_eq!(info.max_command, None);
    }
}
