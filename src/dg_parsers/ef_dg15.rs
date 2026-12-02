///! EF.DG15, the Active Authentication public key (ICAO 9303 p10 section 4.7.15)
///
/// DG15 is a SubjectPublicKeyInfo under tag 0x6F: the key the chip signs an
/// inspection system's challenge with when Active Authentication runs. passauf
/// does not run it, but the key's algorithm and size say how strong a clone
/// check the document offers.
use iso7816_tlv::ber;
#[cfg(feature = "cli")]
use simplelog::info;
use simplelog::{debug, warn};

#[cfg(feature = "cli")]
use crate::dg_parsers::helpers as dg_helpers;
use crate::dg_parsers::public_keys;
use crate::helpers;
use crate::types;

impl types::EFDG15 {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        info!(
            "  <yellow>Active Authentication key</>: {}",
            public_keys::describe_public_key(&self.public_key)
        );
        info!("");
    }
}

pub fn parser(
    data: &Vec<u8>,
    data_group: &types::DataGroup,
    print_data: bool,
) -> Option<types::ParsedDataGroup> {
    let base_tlv = ber::Tlv::parse(data).0.ok()?;
    debug!("base_tlv: {:02x?}", &base_tlv);

    let base_tlv_tag = helpers::get_tlv_tag(&base_tlv);
    if base_tlv_tag != u32::from(data_group.tag) {
        warn!(
            "Found {}'s TLV tag as 0x{:02x} (expected 0x{:02x}), skipping parsing.",
            data_group.name, base_tlv_tag, data_group.tag
        );
        return None;
    }

    let spki = match base_tlv.value() {
        ber::Value::Constructed(children) => children.first().cloned(),
        ber::Value::Primitive(_) => None,
    };
    let public_key = match spki
        .as_ref()
        .and_then(public_keys::parse_subject_public_key_info)
    {
        Some(public_key) => public_key,
        None => {
            warn!(
                "{} holds no readable public key, skipping parsing.",
                data_group.name
            );
            return None;
        }
    };

    let result = types::EFDG15 { public_key };
    debug!("EF.DG15: {:02x?}", result);

    if print_data {
        #[cfg(feature = "cli")]
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFDG15(result));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dg_parsers::public_keys::PublicKeyKind;
    use crate::helpers::encode_ber;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    fn data_group() -> &'static types::DataGroup {
        return &types::DATA_GROUPS[types::DataGroupEnum::EFDg15 as usize];
    }

    /// A 1024-bit RSA key, the size many older passports use for Active
    /// Authentication.
    #[test]
    fn reads_an_rsa_key_through_the_table() {
        let mut modulus = vec![0x00, 0xC0];
        modulus.extend(vec![0x01; 127]);
        let rsa_public_key = encode_ber(
            &[0x30],
            &vec![
                encode_ber(&[0x02], &modulus),
                encode_ber(&[0x02], &hex("010001")),
            ]
            .concat(),
        );
        let spki = encode_ber(
            &[0x30],
            &vec![
                hex("300D 0609 2A864886F70D010101 0500"),
                encode_ber(&[0x03], &vec![vec![0x00], rsa_public_key].concat()),
            ]
            .concat(),
        );
        let dg15 = encode_ber(&[0x6F], &spki);

        let dg_info = data_group();
        match (dg_info.parser)(&dg15, dg_info, false) {
            Some(types::ParsedDataGroup::EFDG15(parsed)) => {
                assert_eq!(
                    parsed.public_key.kind,
                    PublicKeyKind::Rsa { modulus_bits: 1024 }
                );
            }
            other => panic!("Expected EFDG15 but got {:?}", other),
        }
    }

    #[test]
    fn rejects_what_is_not_a_key() {
        assert!(parser(&hex("6F02 0400"), data_group(), false).is_none());
        assert!(parser(&hex("6E02 3000"), data_group(), false).is_none());
    }
}
