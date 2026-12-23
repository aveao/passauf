use crate::dg_parsers::helpers as dg_helpers;
use crate::helpers;
use crate::types;
use iso7816_tlv::ber;
use simplelog::{trace, warn};

impl types::EFDG16 {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        for (i, person) in self.persons.iter().enumerate() {
            simplelog::info!(
                "{:^pad_len$}",
                format!("<b><u>Person #{}</>", i + 1),
                // + 6 for b, u and /
                pad_len = dg_helpers::SECTION_TITLE_PAD_TO_LEN + 9
            );
            if let Some(name) = &person.name {
                dg_helpers::print_string_element_as_name("Name", name);
            }
            dg_helpers::print_option_string_element("Telephone", &person.telephone);
            dg_helpers::print_option_string_element("Address", &person.address);
            dg_helpers::print_option_string_element_as_dg_date(
                "Date recorded",
                &person.date_recorded,
            );
        }
        simplelog::info!("");
    }
}

/// One person's fields, or None when none of them are there.
fn read_person(tlvs: &Vec<ber::Tlv>) -> Option<types::PersonToNotify> {
    let fields = helpers::sort_tlvs_by_tag(tlvs);
    let text = |tag: u32| {
        dg_helpers::tlv_get_string_value(&fields, &tag).filter(|text| !text.trim().is_empty())
    };
    let person = types::PersonToNotify {
        // Part 10 recommends reading dates packed two digits to a byte as well.
        date_recorded: match dg_helpers::tlv_get_bytes(&fields, &0x5F50) {
            Some(packed) if packed.len() == 4 => {
                Some(packed.iter().map(|byte| format!("{:02X}", byte)).collect())
            }
            _ => text(0x5F50),
        },
        name: text(0x5F51),
        telephone: text(0x5F52),
        address: text(0x5F53),
    };
    let empty = person.date_recorded.is_none()
        && person.name.is_none()
        && person.telephone.is_none()
        && person.address.is_none();
    return if empty { None } else { Some(person) };
}

pub fn parser(
    data: &Vec<u8>,
    data_group: &types::DataGroup,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] print_data: bool,
) -> Option<types::ParsedDataGroup> {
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

    // A count, then a template per person, tagged A1, A2 and so on.
    let contents = helpers::get_tlv_constructed_value(&base_tlv);
    let mut persons: Vec<types::PersonToNotify> = contents
        .iter()
        .filter(|tlv| (0xA0..=0xAF).contains(&helpers::get_tlv_tag(tlv)))
        .filter_map(|template| read_person(&helpers::get_tlv_constructed_value(template)))
        .collect();
    // Table 80 can be read as putting the fields straight into the file. That leaves room
    // for one person, whom it costs nothing to look for.
    persons.extend(read_person(&contents));

    let claimed = dg_helpers::tlv_get_byte(&helpers::sort_tlvs_by_tag(&contents), &0x02);
    if claimed.is_some_and(|claimed| usize::from(claimed) != persons.len()) {
        warn!(
            "EF.DG16 says it carries {} person(s) but holds {}.",
            claimed.unwrap_or_default(),
            persons.len()
        );
    }

    let result = types::EFDG16 { persons };
    #[cfg(feature = "cli")]
    if print_data {
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFDG16(result));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
        return [tag, &[value.len() as u8], value].concat();
    }

    fn parse(contents: &[u8]) -> Vec<types::PersonToNotify> {
        let dg_info = &types::DATA_GROUPS[types::DataGroupEnum::EFDg16 as usize];
        match parser(&tlv(&[0x70], contents), dg_info, true) {
            Some(types::ParsedDataGroup::EFDG16(dg16)) => return dg16.persons,
            other => panic!("DG16 did not parse: {:02x?}", other),
        }
    }

    #[test]
    fn reads_every_person() {
        let first = [
            tlv(&[0x5F, 0x50], b"20020101"),
            tlv(&[0x5F, 0x51], b"SMITH<<CHARLES<R"),
            tlv(&[0x5F, 0x52], b"0112345678"),
            tlv(&[0x5F, 0x53], "Straße 1, Köln".as_bytes()),
        ]
        .concat();
        let second = [
            tlv(&[0x5F, 0x50], &[0x20, 0x02, 0x03, 0x15]),
            tlv(&[0x5F, 0x51], b"BROWN<<MARY<J"),
        ]
        .concat();
        let persons = parse(
            &[
                tlv(&[0x02], &[2]),
                tlv(&[0xA1], &first),
                tlv(&[0xA2], &second),
            ]
            .concat(),
        );
        assert_eq!(persons.len(), 2);
        assert_eq!(persons[0].name.as_deref(), Some("SMITH<<CHARLES<R"));
        assert_eq!(persons[0].telephone.as_deref(), Some("0112345678"));
        assert_eq!(persons[0].address.as_deref(), Some("Straße 1, Köln"));
        assert_eq!(persons[1].date_recorded.as_deref(), Some("20020315"));
        assert_eq!(persons[1].address, None);
    }

    #[test]
    fn odd_files_are_not_fatal() {
        assert!(parse(&[]).is_empty());
        assert!(parse(&tlv(&[0xA1], &[])).is_empty());
        assert!(parse(&tlv(&[0x02], &[])).is_empty());
        // Fields without a template around them.
        assert_eq!(parse(&tlv(&[0x5F, 0x51], b"BROWN<<MARY")).len(), 1);
    }
}
