//! The biometric templates in DG2, DG3 and DG4, and the records inside them.
//!
//! ICAO 9303 p10 wraps every biometric the same way and leaves the record inside to one
//! of two families of standards: ISO/IEC 19794, first edition, which is fixed binary
//! headers, and its successor ISO/IEC 39794, which is DER. Issuers may use either until
//! 2030, and only the newer one after that (section 4.5.6).
//!
//! The field numbers of ISO/IEC 39794 are those of the ASN.1 modules ISO/IEC publishes
//! for its parts at <https://standards.iso.org/iso-iec/39794/>, and of ICAO's profile
//! of part 5 for travel documents.

use crate::dg_parsers::helpers::{tlv_get_byte, tlv_get_bytes};
use crate::helpers;
use crate::types::{self, BiometricImageFormat};
use iso7816_tlv::ber;
use simplelog::{debug, trace, warn};

pub(crate) fn parse_biometric_info_template_group_template(
    biometric_info_template_group_template_tlv: &ber::Tlv,
) -> Vec<types::Biometric> {
    let mut biometrics: Vec<types::Biometric> = vec![];

    // 7F61 -> 02 (number of biometrics), 7F60 (template) -> A1 (header template), 5F2E (19794) / 7F2E (39794)
    // if 7F2E -> A1 -> 64 (finger)/65 (face)/66 (iris)

    let biometric_info_template_group_template_tlv_value =
        helpers::get_tlv_constructed_value(&biometric_info_template_group_template_tlv);
    let biometric_info_template_tlvs =
        helpers::get_tlvs_by_tag(&biometric_info_template_group_template_tlv_value, 0x7F60);
    trace!(
        "biometric_info_template_tlvs: {:02x?}",
        biometric_info_template_tlvs
    );
    for biometric_info_template in biometric_info_template_tlvs {
        let tlv_value = helpers::get_tlv_constructed_value(&biometric_info_template);
        let biometric_info_tlvs = helpers::sort_tlvs_by_tag(&tlv_value);
        // Here should be 0xA1 (header template), plus data: 0x5F2E (ISO/IEC 19794-5) or 0x7F2E (ISO/IEC 39794)
        let images = if let Some(record) = biometric_info_tlvs.get(&0x5F2E) {
            parse_iso_19794(&helpers::get_tlv_value_bytes(record))
        } else if let Some(record) = biometric_info_tlvs.get(&0x7F2E) {
            parse_iso_39794(record)
        } else {
            warn!("Biometric info template does not contain data.");
            continue;
        };

        // The header is mandatory, but the image is worth having without it.
        let biometric_header_template = match biometric_info_tlvs.get(&0xA1) {
            Some(header) => helpers::get_tlv_constructed_value(header),
            None => {
                warn!("Biometric info template has no header template.");
                vec![]
            }
        };
        let biometric_header_tlvs = helpers::sort_tlvs_by_tag(&biometric_header_template);

        for image in images {
            biometrics.push(types::Biometric {
                header_version: tlv_get_bytes(&biometric_header_tlvs, &0x80),
                biometric_type: tlv_get_bytes(&biometric_header_tlvs, &0x81),
                biometric_sub_type: tlv_get_byte(&biometric_header_tlvs, &0x82),
                creation_timestamp: tlv_get_bytes(&biometric_header_tlvs, &0x83),
                validity_period_from_through: tlv_get_bytes(&biometric_header_tlvs, &0x85),
                creator_of_biometric_data: tlv_get_bytes(&biometric_header_tlvs, &0x86),
                format_owner: tlv_get_bytes(&biometric_header_tlvs, &0x87).unwrap_or_default(),
                format_type: tlv_get_bytes(&biometric_header_tlvs, &0x88).unwrap_or_default(),
                // What the record says and what the bytes are can disagree, and the
                // bytes are what any decoder acts on.
                image_format: resolve_image_format(image.declared, &image.data),
                data: image.data,
            });
        }
    }
    return biometrics;
}

/// An image as a biometric record holds it.
#[derive(Debug, PartialEq)]
struct RecordImage {
    data: Vec<u8>,
    /// What the record says the image is, when it says something passauf knows.
    declared: Option<BiometricImageFormat>,
}

/// The images in a record of the older kind, ISO/IEC 19794.
fn parse_iso_19794(record: &[u8]) -> Vec<RecordImage> {
    return parse_iso_19794_5(record)
        .map(|(data, declared)| RecordImage { data, declared })
        .into_iter()
        .collect();
}

/// The children of a constructed TLV, borrowed, since an image is among them.
fn children(tlv: &ber::Tlv) -> &[ber::Tlv] {
    return match tlv.value() {
        ber::Value::Constructed(children) => children,
        ber::Value::Primitive(_) => &[],
    };
}

fn child(tlv: &ber::Tlv, tag: u32) -> Option<&ber::Tlv> {
    return children(tlv)
        .iter()
        .find(|child| helpers::get_tlv_tag(child) == tag);
}

/// The value of one of ISO/IEC 39794-1's extensible enumerations.
///
/// Those are a CHOICE: the code itself, or a block for codes added later, which has to
/// give the nearest original code as a fallback. ICAO's profile always uses the block.
fn enumerated(tlv: &ber::Tlv) -> Option<u64> {
    let code = child(tlv, 0x80).or_else(|| child(child(tlv, 0xA1)?, 0x80))?;
    return helpers::parse_unsigned_integer(code);
}

/// The images in a record of the newer kind, ISO/IEC 39794, from its 7F2E.
///
/// ICAO 9303 p10 section 4.5.6: an A1 holding one block, whose tag says which part of
/// the standard it follows. Later versions may add fields to it, which a reader has to
/// ignore, so anything unexpected in there is.
fn parse_iso_39794(record: &ber::Tlv) -> Vec<RecordImage> {
    let blocks = child(record, 0xA1).map_or(&[][..], children);
    let mut images = vec![];
    for block in blocks {
        let parse = match helpers::get_tlv_tag(block) {
            0x65 => face_image,
            tag => {
                warn!("Skipping an ISO/IEC 39794 block of unknown kind {:X}.", tag);
                continue;
            }
        };
        let representations = child(block, 0xA1).map_or(&[][..], children);
        for representation in representations {
            match parse(representation) {
                Some(image) => images.push(image),
                None => warn!("Skipping an ISO/IEC 39794 representation without an image."),
            }
        }
    }
    if images.is_empty() {
        warn!("An ISO/IEC 39794 biometric held no image passauf can read.");
    }
    return images;
}

/// The image in an ISO/IEC 39794-5 RepresentationBlock.
///
/// A 3D shape is the one other thing it can hold, and ICAO's profile rules that out.
fn face_image(representation: &ber::Tlv) -> Option<RecordImage> {
    // imageRepresentation, its base, imageRepresentation2DBlock
    let block = child(child(child(representation, 0xA1)?, 0xA0)?, 0xA0)?;
    let declared = child(block, 0xA1)
        .and_then(|information| child(information, 0xA0))
        .and_then(enumerated)
        .and_then(|code| match code {
            2 => Some(BiometricImageFormat::Jpeg),
            3 | 4 => Some(BiometricImageFormat::Jpeg2000),
            5 => Some(BiometricImageFormat::Png),
            6 => Some(BiometricImageFormat::Pgm),
            7 => Some(BiometricImageFormat::Ppm),
            _ => None,
        });
    return Some(RecordImage {
        data: helpers::get_tlv_value_bytes(child(block, 0x80)?),
        declared,
    });
}

/// Field sizes in an ISO/IEC 19794-5:2005 face record, in bytes.
///
/// The record is a Facial Record Header, then one representation per image.
/// Each representation is a Facial Information block, then a Feature Point
/// block per feature point, then an Image Information block, then the image.
const FACIAL_RECORD_HEADER_LEN: usize = 14;
const FACIAL_INFORMATION_LEN: usize = 20;
const FEATURE_POINT_LEN: usize = 8;
const IMAGE_INFORMATION_LEN: usize = 12;
/// Where the image data type sits inside the Image Information block: after
/// the face image type, and *before* the width. Reading one byte further
/// along gives the high byte of the width instead, which for any image 512 or
/// more pixels wide is not a format anyone has heard of.
const IMAGE_DATA_TYPE_OFFSET: usize = 1;

/// Pull the first image and its declared format out of a face record.
///
/// Only the 2005 variant of ISO/IEC 19794-5, which is what ICAO 9303 requires
/// for the first biometric. Returns None for anything malformed: a data group
/// read off a card that left the field mid-transfer is truncated, and this
/// would otherwise index past the end of it.
fn parse_iso_19794_5(data: &[u8]) -> Option<(Vec<u8>, Option<types::BiometricImageFormat>)> {
    if data.len() < FACIAL_RECORD_HEADER_LEN {
        warn!(
            "Biometric is {} bytes, too short to hold a face record header.",
            data.len()
        );
        return None;
    }
    if data[4..8] != [0x30, 0x31, 0x30, 0x00] {
        warn!(
            "Biometric has unsupported version, skipping: {:02x?}",
            &data[4..8]
        );
        return None;
    }

    let number_of_representations = u16::from_be_bytes(data[12..14].try_into().ok()?);
    if number_of_representations != 1 {
        warn!(
            "Expected one representation of biometric, but found {}. We can only dump the \
             first one.",
            number_of_representations
        );
    }

    let representation = FACIAL_RECORD_HEADER_LEN;
    if data.len() < representation + FACIAL_INFORMATION_LEN {
        warn!("Biometric ends before its facial information block.");
        return None;
    }
    let representation_len =
        u32::from_be_bytes(data[representation..representation + 4].try_into().ok()?) as usize;
    let feature_points = u16::from_be_bytes(
        data[representation + 4..representation + 6]
            .try_into()
            .ok()?,
    ) as usize;

    let image_information =
        representation + FACIAL_INFORMATION_LEN + (feature_points * FEATURE_POINT_LEN);
    let image_start = image_information + IMAGE_INFORMATION_LEN;
    // Checked: on a 32-bit device a length near u32::MAX would otherwise wrap.
    let Some(image_end) = representation.checked_add(representation_len) else {
        warn!("Biometric declares a length larger than this device can address.");
        return None;
    };
    if image_start > image_end || image_end > data.len() {
        warn!(
            "Biometric says its image runs to byte {}, but it is only {} bytes long.",
            image_end,
            data.len()
        );
        return None;
    }

    let declared = data
        .get(image_information + IMAGE_DATA_TYPE_OFFSET)
        .and_then(|byte| match byte {
            0x00 => Some(BiometricImageFormat::Jpeg),
            0x01 => Some(BiometricImageFormat::Jpeg2000),
            0x02 => Some(BiometricImageFormat::Reserved),
            _ => None,
        });

    return Some((data[image_start..image_end].to_vec(), declared));
}

/// Settle on an image's format from what the record declares and what the
/// bytes actually are.
///
/// The bytes win. A face record states its format in one byte in the middle of
/// a header, and getting that byte wrong names the dumped file something no
/// viewer will open, whereas the leading bytes of a JPEG or JPEG 2000 are
/// unambiguous and are what a decoder acts on regardless.
fn resolve_image_format(
    declared: Option<types::BiometricImageFormat>,
    data: &[u8],
) -> types::BiometricImageFormat {
    let sniffed = if crate::images::looks_like_jpeg2000(data) {
        Some(types::BiometricImageFormat::Jpeg2000)
    } else if crate::images::looks_like_jpeg(data) {
        Some(types::BiometricImageFormat::Jpeg)
    } else if data.starts_with(b"\x89PNG\r\n\x1A\n") {
        Some(types::BiometricImageFormat::Png)
    } else {
        None
    };

    return match (sniffed, declared) {
        (Some(sniffed), Some(declared)) if sniffed != declared => {
            debug!(
                "Biometric declares itself {:?} but its bytes are {:?}. Going with the bytes.",
                declared, sniffed
            );
            sniffed
        }
        (Some(sniffed), _) => sniffed,
        // Not something we recognize, so the record's word is all there is.
        (None, Some(declared)) => declared,
        (None, None) => types::BiometricImageFormat::Reserved,
    };
}

#[cfg(all(test, feature = "pace"))]
mod tests {
    use super::*;
    use crate::helpers::encode_ber;

    /// A 7F60 with an empty ISO/IEC 39794 record, and one with a 19794 record but no header.
    /// Neither may panic; the second still has an image worth keeping.
    #[test]
    fn biometrics_passauf_cannot_fully_read_are_not_fatal() {
        fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
            return [tag, &[value.len() as u8], value].concat();
        }
        let group = tlv(
            &[0x7F, 0x61],
            &[
                tlv(&[0x02], &[0x02]),
                tlv(&[0x7F, 0x60], &tlv(&[0x7F, 0x2E], &tlv(&[0xA1], &[]))),
                tlv(&[0x7F, 0x60], &tlv(&[0x5F, 0x2E], b"not a 19794 record")),
            ]
            .concat(),
        );
        let parsed = ber::Tlv::parse(&group).0.unwrap();
        // The second record does not parse as 19794 either, so nothing comes out,
        // but nothing panics on the way.
        assert!(parse_biometric_info_template_group_template(&parsed).is_empty());
    }

    /// Build the ISO/IEC 19794-5:2005 face record around some image bytes.
    ///
    /// `width` matters: the byte after the image data type is the high half of
    /// it, and reading that one instead is exactly the mistake this guards.
    fn face_record(image: &[u8], declared_type: u8, width: u16, feature_points: u16) -> Vec<u8> {
        let mut representation: Vec<u8> = vec![];
        // Facial Information: length and feature point count, then fields we
        // do not read.
        representation.extend_from_slice(&[0u8; 4]); // length, filled in below
        representation.extend_from_slice(&feature_points.to_be_bytes());
        representation.extend_from_slice(&[0u8; 14]);
        // One Feature Point block each.
        representation.extend(std::iter::repeat(0u8).take(usize::from(feature_points) * 8));
        // Image Information: face image type, image data type, width, height,
        // then colour space, source, device and quality.
        representation.push(0x01);
        representation.push(declared_type);
        representation.extend_from_slice(&width.to_be_bytes());
        representation.extend_from_slice(&800u16.to_be_bytes());
        representation.extend_from_slice(&[0u8; 6]);
        representation.extend_from_slice(image);

        let length = (representation.len() as u32).to_be_bytes();
        representation[0..4].copy_from_slice(&length);

        let mut record: Vec<u8> = b"FAC\0010\0".to_vec();
        record.extend_from_slice(&((14 + representation.len()) as u32).to_be_bytes());
        record.extend_from_slice(&1u16.to_be_bytes());
        record.extend_from_slice(&representation);
        return record;
    }

    const JP2: &[u8] = include_bytes!("../../tests/fixtures/gradient.jp2");

    /// A face image 512 or more pixels wide put the high byte of the width
    /// where the image data type belongs, so a perfectly ordinary JPEG 2000
    /// portrait came out as "reserved" and was dumped as .image_bin.
    #[test]
    fn a_wide_image_does_not_confuse_the_format() {
        // 622 pixels wide, as one real document is: the high byte is 0x02,
        // which read as a format means "reserved".
        let record = face_record(JP2, 0x01, 622, 0);
        let (data, declared) = parse_iso_19794_5(&record).unwrap();

        assert_eq!(declared, Some(types::BiometricImageFormat::Jpeg2000));
        assert_eq!(data, JP2);
        assert_eq!(
            resolve_image_format(declared, &data),
            types::BiometricImageFormat::Jpeg2000
        );
    }

    /// Feature points shift everything after them along, so the offset has to
    /// move with them.
    #[test]
    fn finds_the_format_past_the_feature_points() {
        let record = face_record(JP2, 0x01, 622, 5);
        let (data, declared) = parse_iso_19794_5(&record).unwrap();
        assert_eq!(declared, Some(types::BiometricImageFormat::Jpeg2000));
        assert_eq!(data, JP2);
    }

    /// When the record and the bytes disagree, the bytes decide: they are what
    /// a decoder will act on, and the name the file gets has to match.
    #[test]
    fn the_bytes_outrank_the_declaration() {
        // Declared JPEG, actually JPEG 2000.
        assert_eq!(
            resolve_image_format(Some(types::BiometricImageFormat::Jpeg), JP2),
            types::BiometricImageFormat::Jpeg2000
        );
        // Declared reserved, actually a JPEG.
        assert_eq!(
            resolve_image_format(
                Some(types::BiometricImageFormat::Reserved),
                &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]
            ),
            types::BiometricImageFormat::Jpeg
        );
        // Nothing recognizable, so the record's word is all there is.
        assert_eq!(
            resolve_image_format(Some(types::BiometricImageFormat::Jpeg), b"something else"),
            types::BiometricImageFormat::Jpeg
        );
        assert_eq!(
            resolve_image_format(None, b"something else"),
            types::BiometricImageFormat::Reserved
        );
    }

    /// A card pulled out of the field mid-read leaves a truncated data group,
    /// which used to index off the end of the buffer.
    #[test]
    fn a_truncated_record_is_refused_rather_than_panicking() {
        let record = face_record(JP2, 0x01, 622, 0);
        for length in [0, 1, 8, 13, 14, 20, 34, 45, record.len() / 2] {
            assert_eq!(parse_iso_19794_5(&record[..length]), None, "at {}", length);
        }
        // A record claiming more than it carries.
        let mut lying = face_record(JP2, 0x01, 622, 0);
        lying[14..18].copy_from_slice(&0xFFFF_u32.to_be_bytes());
        assert_eq!(parse_iso_19794_5(&lying), None);
        // Feature points that run past the end.
        let overrun = face_record(JP2, 0x01, 622, 0xFFFF);
        assert_eq!(parse_iso_19794_5(&overrun[..60]), None);
    }

    fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
        return encode_ber(tag, value);
    }

    /// A 7F61 around one record, with a header.
    fn group(record: Vec<u8>) -> ber::Tlv {
        let header = tlv(&[0xA1], &[0x87, 0x02, 0x01, 0x01, 0x88, 0x02, 0x00, 0x2A]);
        let template = tlv(&[0x7F, 0x60], &[header, record].concat());
        let group = tlv(&[0x7F, 0x61], &[vec![0x02, 0x01, 0x01], template].concat());
        return helpers::parse_tlv(&group).unwrap();
    }

    /// A 7F2E around one ISO/IEC 39794 block holding these representations.
    fn iso_39794(tag: u8, representations: &[Vec<u8>]) -> Vec<u8> {
        let blocks: Vec<u8> = representations
            .iter()
            .flat_map(|fields| tlv(&[0x30], fields))
            .collect();
        let version = tlv(&[0xA0], &[0x80, 0x01, 0x03, 0x81, 0x02, 0x07, 0xE3]);
        let block = tlv(&[tag], &[version, tlv(&[0xA1], &blocks)].concat());
        return tlv(&[0x7F, 0x2E], &tlv(&[0xA1], &block));
    }

    /// An ISO/IEC 39794-5 representation: its number, then the image and its format.
    fn face(image: &[u8], format: Vec<u8>) -> Vec<u8> {
        let information = tlv(&[0xA1], &tlv(&[0xA0], &format));
        let block = tlv(&[0xA0], &[tlv(&[0x80], image), information].concat());
        return [
            vec![0x80, 0x01, 0x00],
            tlv(&[0xA1], &tlv(&[0xA0], &block)),
            // captureDateTimeBlock, and a field from some later version.
            tlv(&[0xA2], &[0x80, 0x02, 0x07, 0xEA]),
            tlv(&[0xBF, 0x21], &[0x80, 0x01, 0x01]),
        ]
        .concat();
    }

    /// The format a passport may use from 2026 and has to from 2030.
    #[test]
    fn reads_a_face_in_iso_39794() {
        let long = [&[0xFF, 0xD8, 0xFF, 0xE0][..], &[0x55; 20_000]].concat();
        for (image, format, expected) in [
            (JP2, vec![0x80, 0x01, 0x03], BiometricImageFormat::Jpeg2000),
            (&long, vec![0x80, 0x01, 0x02], BiometricImageFormat::Jpeg),
            // A code from an extension block, by its fallback.
            (
                b"?",
                vec![0xA1, 0x03, 0x80, 0x01, 0x04],
                BiometricImageFormat::Jpeg2000,
            ),
            // One that names nothing known leaves only the bytes to go by.
            (JP2, vec![0xA1, 0x00], BiometricImageFormat::Jpeg2000),
        ] {
            let record = iso_39794(0x65, &[face(image, format)]);
            let biometrics = parse_biometric_info_template_group_template(&group(record));
            assert_eq!(biometrics.len(), 1);
            assert_eq!(biometrics[0].data, image);
            assert_eq!(biometrics[0].image_format, expected);
            assert_eq!(biometrics[0].format_type, vec![0x00, 0x2A]);
        }
    }

    /// A 3D shape, and a representation with nothing in it.
    #[test]
    fn a_face_block_without_a_2d_image_is_skipped() {
        let shape = tlv(&[0xA1], &tlv(&[0xA0], &tlv(&[0xA1], &[0x80, 0x01, 0x00])));
        let record = iso_39794(0x65, &[shape, vec![], face(JP2, vec![0x80, 0x01, 0x03])]);
        let biometrics = parse_biometric_info_template_group_template(&group(record));
        assert_eq!(biometrics.len(), 1);
        assert_eq!(biometrics[0].data, JP2);
    }
}
