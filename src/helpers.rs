use iso7816_tlv::ber;
use simplelog::warn;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Parse a BER length field from the start of `data`.
///
/// Returns (bytes the field takes, the length it encodes), or None when the field is
/// cut short, uses the indefinite form, or is longer than four bytes.
pub fn asn1_parse_len(data: &[u8]) -> Option<(u8, u32)> {
    let first = *data.first()?;
    return match first {
        0..=0x7F => Some((1, first.into())),
        0x81..=0x84 => {
            let count = usize::from(first - 0x80);
            let bytes = data.get(1..1 + count)?;
            let length = bytes
                .iter()
                .fold(0u32, |length, byte| (length << 8) | u32::from(*byte));
            Some((1 + count as u8, length))
        }
        // 0x80 is the indefinite form, and anything past 0x84 cannot fit a u32.
        _ => None,
    };
}

/// Read an INTEGER's value as an unsigned integer.
///
/// Returns None for negative or oversized values, neither of which any field
/// we read here is allowed to be.
pub fn parse_unsigned_integer(tlv: &ber::Tlv) -> Option<u64> {
    let value_bytes = get_tlv_value_bytes(tlv);
    if value_bytes.is_empty() {
        return None;
    }
    // DER pads with a leading zero to keep a high bit from meaning negative.
    let significant = match value_bytes[0] {
        0x00 => &value_bytes[1..],
        // A set high bit without that padding means the value is negative.
        0x80..=0xFF => return None,
        _ => &value_bytes[..],
    };
    if significant.len() > 8 {
        return None;
    }
    let mut result: u64 = 0;
    for byte in significant {
        result = (result << 8) | u64::from(*byte);
    }
    return Some(result);
}

/// Encode a BER-TLV from raw tag bytes and a value.
///
/// iso7816_tlv refuses to build a constructed tag around an opaque value, but
/// PACE's wrappers (0x7C and 0x7F49) are exactly that: constructed tags whose
/// contents we have already serialized. The definite length forms here are the
/// ones ISO/IEC 7816-4 allows.
#[cfg(feature = "pace")]
pub fn encode_ber(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut encoded = tag.to_vec();
    match value.len() {
        // Short form, the length in a single byte.
        0..=127 => encoded.push(value.len() as u8),
        // Long form, one following length byte.
        128..=255 => encoded.extend_from_slice(&[0x81, value.len() as u8]),
        // Long form, two following length bytes.
        _ => encoded.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]),
    }
    encoded.extend_from_slice(value);
    return encoded;
}

/// The bytes of a TLV's value.
///
/// For a constructed TLV that is its children, encoded one after another, which is
/// what the value field held on the wire.
pub fn get_tlv_value_bytes(input_tlv: &ber::Tlv) -> Vec<u8> {
    return match input_tlv.value() {
        ber::Value::Primitive(data) => data.clone(),
        ber::Value::Constructed(tlvs) => tlvs.iter().flat_map(|tlv| tlv.to_vec()).collect(),
    };
}

/// The children of a constructed TLV, or none for a primitive one.
///
/// Which of the two a tag is comes from the bytes, so from whoever wrote them, and a
/// primitive where a structure belongs is a malformed file rather than a bug here.
pub fn get_tlv_constructed_value(input_tlv: &ber::Tlv) -> Vec<ber::Tlv> {
    return match input_tlv.value() {
        ber::Value::Constructed(tlvs) => tlvs.clone(),
        ber::Value::Primitive(_) => {
            warn!(
                "Expected a constructed TLV, got a primitive one: {:02x?}",
                input_tlv.tag()
            );
            vec![]
        }
    };
}

/// A TLV's tag, as the number its bytes spell out big-endian.
///
/// BER allows tags of any length. The ones passauf looks for are at most three bytes,
/// and anything longer cannot be one of them, so it comes back as a value no lookup
/// uses rather than one that could collide.
pub fn get_tlv_tag(input_tlv: &ber::Tlv) -> u32 {
    let tag_bytes = input_tlv.tag().to_bytes();
    if tag_bytes.len() > 3 {
        return u32::MAX;
    }
    return tag_bytes
        .iter()
        .fold(0u32, |tag, byte| (tag << 8) | u32::from(*byte));
}

pub fn sort_tlvs_by_tag(tlvs: &Vec<ber::Tlv>) -> HashMap<u32, &ber::Tlv> {
    let mut rapdu_tlvs: HashMap<u32, &ber::Tlv> = HashMap::new();
    for tlv in tlvs.iter() {
        let tag_number = get_tlv_tag(&tlv);
        rapdu_tlvs.insert(tag_number, tlv);
    }
    return rapdu_tlvs;
}

pub fn get_tlvs_by_tag(tlvs: &Vec<ber::Tlv>, desired_tag_number: u32) -> Vec<&ber::Tlv> {
    let mut rapdu_tlvs: Vec<&ber::Tlv> = vec![];
    for tlv in tlvs.iter() {
        let tag_number = get_tlv_tag(&tlv);
        if desired_tag_number == tag_number {
            rapdu_tlvs.push(tlv);
        }
    }
    return rapdu_tlvs;
}

pub fn get_tlv_by_tag(tlvs: &Vec<ber::Tlv>, desired_tag_number: u32) -> Option<&ber::Tlv> {
    for tlv in tlvs.iter() {
        let tag_number = get_tlv_tag(&tlv);
        if desired_tag_number == tag_number {
            return Some(tlv);
        }
    }
    return None;
}

/// Get the current unix time.
///
/// Assumes we're after 1970 and before 292271023045 :^)
pub fn unix_time() -> u64 {
    // the .unwrap() here assumes we're not in <1970
    return SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_of_any_length_do_not_panic() {
        let three = ber::Tlv::parse(&[0x5F, 0x81, 0x01, 0x00]).0.unwrap();
        assert_eq!(get_tlv_tag(&three), 0x5F8101);
        let two = ber::Tlv::parse(&[0x5F, 0x1F, 0x00]).0.unwrap();
        assert_eq!(get_tlv_tag(&two), 0x5F1F);
        let one = ber::Tlv::parse(&[0x04, 0x00]).0.unwrap();
        assert_eq!(get_tlv_tag(&one), 0x04);
    }

    #[test]
    fn a_primitive_has_no_children_and_a_constructed_value_has_bytes() {
        let primitive = ber::Tlv::parse(&[0x04, 0x01, 0xAA]).0.unwrap();
        assert!(get_tlv_constructed_value(&primitive).is_empty());
        let constructed = ber::Tlv::parse(&[0xA0, 0x06, 0x80, 0x01, 0x01, 0x81, 0x01, 0x02])
            .0
            .unwrap();
        assert_eq!(
            get_tlv_value_bytes(&constructed),
            vec![0x80, 0x01, 0x01, 0x81, 0x01, 0x02]
        );
    }
}
