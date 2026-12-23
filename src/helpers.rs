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

/// The deepest nesting [`parse_tlv`] accepts.
///
/// The deepest structure passauf reads, a certificate inside EF.SOD's SignedData, is
/// a dozen or so levels down. iso7816_tlv recurses once per level, so a few thousand
/// levels of nothing but headers, which fit in a file of a few kilobytes, overflow the
/// stack, and that aborts the process with no chance to catch it.
const MAX_TLV_DEPTH: usize = 64;

/// Whether the first TLV in `data` nests no deeper than [`MAX_TLV_DEPTH`].
///
/// Walks the headers without recursing. Anything it cannot walk is answered false:
/// the parser would not have made sense of it either.
fn tlv_depth_within_limit(data: &[u8]) -> bool {
    let mut open_ends: Vec<usize> = vec![];
    let mut position = 0;
    loop {
        while open_ends.last().is_some_and(|end| position >= *end) {
            open_ends.pop();
        }
        // Done once the first TLV, and everything inside it, has been walked.
        if position > 0 && open_ends.is_empty() {
            return true;
        }
        let Some(&first) = data.get(position) else {
            return false;
        };
        position += 1;
        if first & 0x1F == 0x1F {
            loop {
                let Some(&byte) = data.get(position) else {
                    return false;
                };
                position += 1;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        let Some((field_length, length)) = data.get(position..).and_then(asn1_parse_len) else {
            return false;
        };
        position += usize::from(field_length);
        // Checked: on a 32-bit device a length near u32::MAX would otherwise wrap
        // to an end inside the data.
        let Some(end) = usize::try_from(length)
            .ok()
            .and_then(|length| position.checked_add(length))
        else {
            return false;
        };
        if end > data.len() {
            return false;
        }
        if first & 0x20 != 0 {
            open_ends.push(end);
            if open_ends.len() > MAX_TLV_DEPTH {
                return false;
            }
        } else {
            position = end;
        }
        // A primitive at the top level is a whole TLV on its own.
        if open_ends.is_empty() {
            return true;
        }
    }
}

/// Parse the first BER-TLV in `data`, refusing nesting deep enough to overflow the
/// stack. Everything a chip or an archive hands over goes through here.
pub fn parse_tlv(data: &[u8]) -> Option<ber::Tlv> {
    if !tlv_depth_within_limit(data) {
        warn!("Refusing to parse a TLV that is malformed or nested too deeply.");
        return None;
    }
    return ber::Tlv::parse(data).0.ok();
}

/// Parse the first of some BER-TLVs, and give back what comes after it. None at padding or
/// anything malformed.
pub fn parse_first_tlv(data: &[u8]) -> Option<(ber::Tlv, &[u8])> {
    // 00 and FF are what the unused end of a file is filled with.
    if matches!(data.first(), None | Some(0x00 | 0xFF)) || !tlv_depth_within_limit(data) {
        return None;
    }
    let (tlv, after) = ber::Tlv::parse(data);
    return tlv.ok().map(|tlv| (tlv, after));
}

/// Parse BER-TLVs that follow one another, up to padding or anything malformed.
pub fn parse_tlvs(data: &[u8]) -> Vec<ber::Tlv> {
    let mut tlvs = vec![];
    let mut rest = data;
    while let Some((tlv, after)) = parse_first_tlv(rest) {
        tlvs.push(tlv);
        rest = after;
    }
    return tlvs;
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

/// Make text from a document safe to hand to the terminal log macros.
///
/// Those macros run the whole formatted line through paris, which reads `<red>`,
/// `</>`, `<tick>` and the like as markup wherever they sit, including inside a
/// value that came off a chip. A name in a certificate or a data group could
/// otherwise restyle its own line, say in the green the tool uses for a check
/// that passed. And the terminal itself acts on control characters, so an escape
/// sequence or a line break in such a value could redraw or forge output.
///
/// paris only takes `<`, some characters that are neither `<` nor `>`, then `>`
/// for a tag, and has no way to escape one. A zero-width space ahead of every `>`
/// leaves the text looking the same and no longer a tag. Control characters are
/// shown as U+FFFD, since nothing a document legitimately says needs them here.
pub fn for_terminal(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            control if control.is_control() => result.push('\u{FFFD}'),
            '>' => result.push_str("\u{200B}>"),
            other => result.push(other),
        }
    }
    return result;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What paris would act on is defused, and what the terminal would act on is gone.
    #[test]
    fn document_text_cannot_style_or_redraw_the_terminal() {
        let hostile = "CN=</><green>genuine<tick>\x1b[2J\nnext line";
        let safe = for_terminal(hostile);
        assert!(!safe.chars().any(|character| character.is_control()));
        assert!(!safe.contains("</>") && !safe.contains("<green>") && !safe.contains("<tick>"));
        // The same text run through paris comes back with nothing interpreted.
        assert_eq!(
            simplelog::__private::paris::formatter::colorize_string(safe.clone()),
            safe
        );
        // Ordinary document text, an MRZ name included, is left exactly as it was.
        assert_eq!(for_terminal("ERIKSSON<<ANNA<MARIA"), "ERIKSSON<<ANNA<MARIA");
        assert_eq!(for_terminal("C=UT, CN=Åsa Örn"), "C=UT, CN=Åsa Örn");
    }

    #[test]
    fn deep_nesting_is_refused_before_it_reaches_the_parser() {
        fn nest(depth: usize) -> Vec<u8> {
            let mut data = vec![0x04, 0x00];
            for _ in 0..depth {
                data = [vec![0x30], encode_length(data.len()), data].concat();
            }
            return data;
        }
        fn encode_length(length: usize) -> Vec<u8> {
            return match length {
                0..=0x7F => vec![length as u8],
                0x80..=0xFF => vec![0x81, length as u8],
                _ => vec![0x82, (length >> 8) as u8, length as u8],
            };
        }
        assert!(parse_tlv(&nest(10)).is_some());
        assert!(parse_tlv(&nest(MAX_TLV_DEPTH)).is_some());
        assert!(parse_tlv(&nest(MAX_TLV_DEPTH + 1)).is_none());
        // Deep enough to overflow a small thread's stack inside iso7816_tlv.
        let deep = nest(5000);
        let result = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || parse_tlv(&deep).is_none())
            .unwrap()
            .join()
            .unwrap();
        assert!(result);
        // Trailing bytes after the first TLV are the parser's business, as before.
        assert!(parse_tlv(&[0x04, 0x01, 0xAA, 0xFF]).is_some());
        // Two siblings inside one constructed TLV.
        assert!(parse_tlv(&[0x30, 0x04, 0x04, 0x00, 0x04, 0x00]).is_some());
    }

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
