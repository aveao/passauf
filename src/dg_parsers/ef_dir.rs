use crate::dg_parsers::helpers as dg_helpers;
use crate::helpers;
use crate::types;
use simplelog::warn;

/// The applications passauf can name, by application identifier.
const KNOWN_APPLICATIONS: &[(&[u8], &str)] = &[
    // ICAO 9303 p10 table 31
    (
        &[0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01],
        "eMRTD (passport data)",
    ),
    (
        &[0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, 0x01],
        "Travel Records",
    ),
    (&[0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, 0x02], "Visa Records"),
    (
        &[0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, 0x03],
        "Additional Biometrics",
    ),
    // BSI TR-03110 part 4
    (
        &[0xE8, 0x07, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x03, 0x02],
        "eID (online identification)",
    ),
    (
        &[0xA0, 0x00, 0x00, 0x01, 0x67, 0x45, 0x53, 0x49, 0x47, 0x4E],
        "eSign (electronic signatures)",
    ),
];

impl types::Application {
    /// What it is, as far as anyone says: our name for it, or the document's own.
    pub fn describe(&self) -> String {
        let known = KNOWN_APPLICATIONS
            .iter()
            .find(|(identifier, _)| *identifier == self.identifier)
            .map(|(_, name)| name.to_string());
        return known
            .or_else(|| self.label.clone())
            .unwrap_or_else(|| "Unknown application".to_string());
    }

    /// The same, made safe to print.
    #[cfg(feature = "cli")]
    fn title(&self) -> String {
        return helpers::for_terminal(&self.describe());
    }

    pub fn identifier_hex(&self) -> String {
        return crate::session::hex(&self.identifier).to_uppercase();
    }
}

impl types::EFDir {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        for application in self.applications.iter() {
            // Titles are printed as they are, and this one can be the document's own.
            dg_helpers::print_string_element(&application.title(), &application.identifier_hex());
        }
        simplelog::info!("");
    }
}

/// The applications on the document, one template each with nothing around them.
pub fn parser(
    data: &Vec<u8>,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] data_group: &types::DataGroup,
    #[cfg_attr(not(feature = "cli"), allow(unused_variables))] print_data: bool,
) -> Option<types::ParsedDataGroup> {
    let applications: Vec<types::Application> = helpers::parse_tlvs(data)
        .iter()
        .filter(|template| helpers::get_tlv_tag(template) == 0x61)
        .filter_map(|template| {
            let contents = helpers::get_tlv_constructed_value(template);
            let fields = helpers::sort_tlvs_by_tag(&contents);
            return Some(types::Application {
                identifier: dg_helpers::tlv_get_bytes(&fields, &0x4F)?,
                label: dg_helpers::tlv_get_string_value(&fields, &0x50),
            });
        })
        .collect();
    if applications.is_empty() {
        warn!("EF.DIR lists no applications that passauf can read.");
        return None;
    }

    let result = types::EFDir { applications };
    #[cfg(feature = "cli")]
    if print_data {
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFDir(result));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &[u8]) -> Option<Vec<(String, String)>> {
        let dg_info = &types::DATA_GROUPS[types::DataGroupEnum::EFDir as usize];
        return match parser(&data.to_vec(), dg_info, true)? {
            types::ParsedDataGroup::EFDir(dir) => Some(
                dir.applications
                    .iter()
                    .map(|application| (application.describe(), application.identifier_hex()))
                    .collect(),
            ),
            other => panic!("EF.DIR parsed as {:?}", other),
        };
    }

    #[test]
    fn names_the_applications() {
        let data = [
            &[
                0x61, 0x09, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01,
            ][..],
            // One nobody here knows, which says what it is.
            &[
                0x61, 0x09, 0x4F, 0x02, 0xF0, 0x01, 0x50, 0x03, b'B', b'u', b's',
            ],
            &[0x61, 0x04, 0x4F, 0x02, 0xF0, 0x02],
            // Something else altogether, then padding.
            &[0x53, 0x01, 0x00, 0x00, 0x00],
        ]
        .concat();
        let expected = [
            ("eMRTD (passport data)", "A0000002471001"),
            ("Bus", "F001"),
            ("Unknown application", "F002"),
        ];
        assert_eq!(
            parse(&data).unwrap(),
            expected.map(|(name, id)| (name.to_string(), id.to_string()))
        );
    }

    /// A forged label could otherwise draw a line that looks like one of our own.
    #[cfg(feature = "cli")]
    #[test]
    fn a_label_cannot_forge_output() {
        let application = types::Application {
            identifier: vec![0xF0, 0x01],
            label: Some("\u{1b}[2J\nx <green>Passed</>".to_string()),
        };
        let title = application.title();
        assert!(!title.contains(['\u{1b}', '\n']), "{:?}", title);
        assert_eq!(title, helpers::for_terminal(&application.describe()));
        assert!(!title.contains("x <green>"), "{:?}", title);
    }

    #[test]
    fn a_file_without_applications_is_not_parsed() {
        for data in [&[][..], &[0x61], &[0x61, 0x00], &[0x00; 8]] {
            assert_eq!(parse(data), None);
        }
    }
}
