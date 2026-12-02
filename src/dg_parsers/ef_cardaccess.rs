use iso7816_tlv::ber;
use simplelog::{debug, warn};

#[cfg(feature = "cli")]
use crate::dg_parsers::helpers as dg_helpers;
use crate::dg_parsers::security_infos::{self, TAG_SET};
use crate::helpers;
use crate::types;
use crate::types::ef_cardaccess::EFCardAccess;

impl types::EFCardAccess {
    #[cfg(feature = "cli")]
    pub fn fancy_print(&self, data_group: &types::DataGroup) {
        dg_helpers::print_section_intro(data_group);
        // This is the file PACE is chosen from, so say which variants passauf
        // cannot run rather than letting the user find out when it fails.
        security_infos::print_security_infos(&self.security_infos, true);
        simplelog::info!("");
    }
}

pub fn parser(
    data: &Vec<u8>,
    data_group: &types::DataGroup,
    print_data: bool,
) -> Option<types::ParsedDataGroup> {
    // EF.CardAccess is a bare SET, with no enclosing application tag of its own.
    let base_tlv = ber::Tlv::parse(data).0.ok()?;
    debug!("base_tlv: {:02x?}", &base_tlv);

    let base_tlv_tag = helpers::get_tlv_tag(&base_tlv);
    if base_tlv_tag != TAG_SET {
        warn!(
            "Found {}'s TLV tag as 0x{:02x} (expected 0x{:02x}), skipping parsing.",
            data_group.name, base_tlv_tag, TAG_SET
        );
        return None;
    }

    let security_infos = security_infos::parse_security_infos_set(std::slice::from_ref(&base_tlv))?;

    let result = EFCardAccess { security_infos };
    debug!("EF.CardAccess: {:02x?}", result);

    if print_data {
        #[cfg(feature = "cli")]
        result.fancy_print(data_group);
    }
    return Some(types::ParsedDataGroup::EFCardAccess(result));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dg_parsers::security_infos::unsupported_reason;
    use crate::pace::oids::{KeyAgreement, Mapping};
    use crate::secure_messaging::SmAlgorithm;
    use crate::types::ef_cardaccess::SecurityInfoContent;

    fn parse(data: Vec<u8>) -> EFCardAccess {
        let data_group = &types::DATA_GROUPS[types::DataGroupEnum::EFCardAccess as usize];
        match parser(&data, data_group, false).unwrap() {
            types::ParsedDataGroup::EFCardAccess(parsed) => parsed,
            other => panic!("Expected EFCardAccess but got {:?}", other),
        }
    }

    /// ICAO 9303 p11 Appendix G.1 quotes this PACEInfo in full:
    /// PACE with ECDH, generic mapping, AES-128, on BrainpoolP256r1.
    #[test]
    fn parses_worked_example_pace_info() {
        let parsed = parse(vec![
            0x31, 0x14, // SET
            0x30, 0x12, // SEQUENCE
            0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02, // OID
            0x02, 0x01, 0x02, // version 2
            0x02, 0x01, 0x0D, // parameter 13, BrainpoolP256r1
        ]);

        assert!(parsed.supports_pace());
        let pace_infos = parsed.pace_infos();
        assert_eq!(pace_infos.len(), 1);
        assert_eq!(pace_infos[0].version, 2);
        assert_eq!(pace_infos[0].parameter_id, Some(13));
        assert_eq!(pace_infos[0].algorithm.key_agreement, KeyAgreement::Ecdh);
        assert_eq!(pace_infos[0].algorithm.mapping, Mapping::Generic);
        assert_eq!(pace_infos[0].algorithm.cipher, SmAlgorithm::Aes128);
    }

    /// Appendix G.2's PACEInfo, which selects a MODP group instead.
    #[test]
    fn parses_dh_pace_info() {
        let parsed = parse(vec![
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x01, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x00,
        ]);
        let pace_infos = parsed.pace_infos();
        assert_eq!(pace_infos[0].algorithm.key_agreement, KeyAgreement::Dh);
        // Parameter 0 must survive, rather than being lost as a falsy value.
        assert_eq!(pace_infos[0].parameter_id, Some(0));
    }

    /// The parameter ID is optional, and its absence is meaningful.
    #[test]
    fn parses_pace_info_without_parameter_id() {
        let parsed = parse(vec![
            0x31, 0x11, 0x30, 0x0F, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02,
        ]);
        let pace_infos = parsed.pace_infos();
        assert_eq!(pace_infos[0].version, 2);
        assert_eq!(pace_infos[0].parameter_id, None);
    }

    /// A real document lists several PACEInfos plus entries for other
    /// protocols. The non-PACE ones must be kept, not silently dropped.
    #[test]
    fn keeps_non_pace_security_infos() {
        let parsed = parse(vec![
            0x31, 0x28, // SET
            // PACEInfo
            0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02,
            0x02, 0x01, 0x02, 0x02, 0x01, 0x0D,
            // ChipAuthenticationInfo, not a PACE OID
            0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x02,
            0x02, 0x01, 0x01, 0x02, 0x01, 0x0D,
        ]);
        assert_eq!(parsed.security_infos.len(), 2);
        assert_eq!(parsed.pace_infos().len(), 1);
        assert!(matches!(
            parsed.security_infos[1].content,
            SecurityInfoContent::ChipAuthentication(_)
        ));
    }

    /// A document with no PACEInfo at all is a BAC-only document.
    #[test]
    fn reports_no_pace_when_absent() {
        let parsed = parse(vec![
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03,
            0x02, 0x02, 0x02, 0x01, 0x01, 0x02, 0x01, 0x0D,
        ]);
        assert!(!parsed.supports_pace());
        assert_eq!(parsed.pace_infos().len(), 0);
    }

    #[test]
    fn rejects_a_file_that_is_not_a_set() {
        let data_group = &types::DATA_GROUPS[types::DataGroupEnum::EFCardAccess as usize];
        // A SEQUENCE where a SET belongs.
        assert!(parser(&vec![0x30, 0x02, 0x02, 0x00], data_group, false).is_none());
    }

    #[test]
    fn reads_multi_byte_and_padded_integers() {
        // A parameter ID of 128 needs DER's leading zero so the high bit isn't
        // read as a sign bit.
        let parsed = parse(vec![
            0x31, 0x15, // SET, 21 bytes
            0x30, 0x13, // SEQUENCE, 19 bytes
            0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02, // OID
            0x02, 0x01, 0x02, // version 2
            0x02, 0x02, 0x00, 0x80, // parameter 128, zero-padded
        ]);
        assert_eq!(parsed.pace_infos()[0].parameter_id, Some(128));
    }

    /// A negative INTEGER is not a valid parameter ID, so it must be rejected
    /// rather than wrapping around into a plausible-looking one.
    #[test]
    fn rejects_negative_integers() {
        let parsed = parse(vec![
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02, // version 2
            0x02, 0x01, 0x80, // -128
        ]);
        // The version still reads, but the bad parameter ID is dropped.
        assert_eq!(parsed.pace_infos()[0].version, 2);
        assert_eq!(parsed.pace_infos()[0].parameter_id, None);
    }

    /// The display must flag a variant we can't run, so the user sees why
    /// before authentication is attempted.
    #[test]
    fn flags_unsupported_domain_parameters() {
        // A supported mapping on BrainpoolP512r1, which has no Rust crate.
        let unavailable_curve = parse(vec![
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x11,
        ]);
        let reason = unsupported_reason(unavailable_curve.pace_infos()[0]).unwrap();
        assert!(reason.contains("BrainpoolP512r1"), "{}", reason);

        // A parameter ID the standard reserves for future use.
        let reserved = parse(vec![
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x05,
        ]);
        let reason = unsupported_reason(reserved.pace_infos()[0]).unwrap();
        assert!(reason.contains("reserved for future use"), "{}", reason);

        // And ones we can actually run, including Chip Authentication Mapping.
        for mapping_arc in [0x02u8, 0x04, 0x06] {
            let supported = parse(vec![
                0x31,
                0x14,
                0x30,
                0x12,
                0x06,
                0x0A,
                0x04,
                0x00,
                0x7F,
                0x00,
                0x07,
                0x02,
                0x02,
                0x04,
                mapping_arc,
                0x02,
                0x02,
                0x01,
                0x02,
                0x02,
                0x01,
                0x0D,
            ]);
            assert!(unsupported_reason(supported.pace_infos()[0]).is_none());
        }
    }
}

#[cfg(test)]
mod dispatch_tests {
    use crate::types;

    /// main() reaches the parser through the data group table, not by calling
    /// it directly, so the table wiring needs its own test.
    ///
    /// These are the exact EF.CardAccess bytes from a Reiseausweis für
    /// Ausländer: PACE-ECDH-GM-AES128 and PACE-ECDH-CAM-AES128, both on
    /// BrainpoolP256r1.
    #[test]
    fn table_dispatches_to_the_real_parser() {
        let dg_info = &types::DATA_GROUPS[types::DataGroupEnum::EFCardAccess as usize];
        let data = vec![
            0x31, 0x28, 0x30, 0x12, 0x06, 0x0a, 0x04, 0x00, 0x7f, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0d, 0x30, 0x12, 0x06, 0x0a, 0x04, 0x00,
            0x7f, 0x00, 0x07, 0x02, 0x02, 0x04, 0x06, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0d,
        ];

        let parsed = (dg_info.parser)(&data, dg_info, false)
            .expect("the table must reach a parser that understands EF.CardAccess");
        match parsed {
            types::ParsedDataGroup::EFCardAccess(card_access) => {
                assert!(card_access.supports_pace());
                assert_eq!(card_access.pace_infos().len(), 2);
            }
            other => panic!("Expected EFCardAccess but got {:?}", other),
        }
    }
}
