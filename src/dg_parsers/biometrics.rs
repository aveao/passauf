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

        let biometric_type = tlv_get_bytes(&biometric_header_tlvs, &0x81);
        let biometric_sub_type = tlv_get_byte(&biometric_header_tlvs, &0x82);
        for image in images {
            biometrics.push(types::Biometric {
                position: image.position.or_else(|| {
                    position_from_sub_type(biometric_type.as_deref(), biometric_sub_type?)
                }),
                header_version: tlv_get_bytes(&biometric_header_tlvs, &0x80),
                biometric_type: biometric_type.clone(),
                biometric_sub_type,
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
    /// Which finger or eye it is of, when the record says.
    position: Option<String>,
}

/// The images in a record of the older kind, ISO/IEC 19794.
///
/// Each part of the standard opens its records with a name of its own.
fn parse_iso_19794(record: &[u8]) -> Vec<RecordImage> {
    return match record.get(..4) {
        Some(b"FIR\0") => parse_iso_19794_4(record),
        Some(b"IIR\0") => parse_iso_19794_6(record),
        // A face, or something that parser will refuse.
        _ => parse_iso_19794_5(record)
            .map(|(data, declared)| RecordImage {
                data,
                declared,
                position: None,
            })
            .into_iter()
            .collect(),
    };
}

/// Takes fields off the front of a record, or None where it ends too early.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        return Some(taken);
    }

    /// A big-endian number of up to four bytes.
    fn number(&mut self, bytes: usize) -> Option<usize> {
        let value = self
            .take(bytes)?
            .iter()
            .fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
        return usize::try_from(value).ok();
    }
}

/// The version every ISO/IEC 19794 record ICAO 9303 allows gives after its name.
const ISO_19794_VERSION: &[u8] = b"010\0";

/// The fingerprints in an ISO/IEC 19794-4:2005 record.
///
/// A header for the whole record, then a shorter one ahead of each image. ICAO 9303 p10
/// allows one image per record, but the format holds more, and reading them costs nothing.
/// Whatever came before a record breaks off is kept.
fn parse_iso_19794_4(record: &[u8]) -> Vec<RecordImage> {
    let mut images = vec![];
    if read_iso_19794_4(record, &mut images).is_none() {
        warn!("A fingerprint record is malformed or cut short.");
    }
    return images;
}

fn read_iso_19794_4(record: &[u8], images: &mut Vec<RecordImage>) -> Option<()> {
    let mut fields = Fields(record.get(4..)?);
    if fields.take(4)? != ISO_19794_VERSION {
        return None;
    }
    // Record length, capture device, acquisition level.
    fields.take(6 + 2 + 2)?;
    let count = fields.number(1)?;
    // Scale units, then the scan's and the image's resolutions.
    fields.take(1 + 4 * 2)?;
    let depth = fields.number(1)?;
    let compression = fields.number(1)?;
    fields.take(2)?;

    for _ in 0..count {
        // Counts itself and the rest of this header.
        let length = fields.number(4)?;
        let position = fields.number(1)? as u64;
        // View count and number, quality, impression type.
        fields.take(4)?;
        let width = fields.number(2)?;
        let height = fields.number(2)?;
        fields.take(1)?;
        let data = fields.take(length.checked_sub(14)?)?;
        if data.is_empty() {
            continue;
        }
        let (data, declared) = match compression {
            0 => with_netpbm_header(data, width, height, depth, 1),
            2 => (data.to_vec(), Some(BiometricImageFormat::Wsq)),
            3 => (data.to_vec(), Some(BiometricImageFormat::Jpeg)),
            4 => (data.to_vec(), Some(BiometricImageFormat::Jpeg2000)),
            5 => (data.to_vec(), Some(BiometricImageFormat::Png)),
            // 1 is samples packed across byte boundaries.
            _ => (data.to_vec(), None),
        };
        images.push(RecordImage {
            data,
            declared,
            position: finger_position(position),
        });
    }
    return Some(());
}

/// The irises in an ISO/IEC 19794-6:2005 record.
///
/// A header, then a group per eye, then the images of that eye.
fn parse_iso_19794_6(record: &[u8]) -> Vec<RecordImage> {
    let mut images = vec![];
    if read_iso_19794_6(record, &mut images).is_none() {
        warn!("An iris record is malformed or cut short.");
    }
    return images;
}

fn read_iso_19794_6(record: &[u8], images: &mut Vec<RecordImage>) -> Option<()> {
    let mut fields = Fields(record.get(4..)?);
    if fields.take(4)? != ISO_19794_VERSION {
        return None;
    }
    // Record length, capture device.
    fields.take(4 + 2)?;
    let eyes = fields.number(1)?;
    // Header length, image properties, iris diameter.
    fields.take(3 * 2)?;
    let format = fields.number(2)?;
    let width = fields.number(2)?;
    let height = fields.number(2)?;
    let depth = fields.number(1)?;
    // Image transformation, device ID.
    fields.take(1 + 16)?;

    for _ in 0..eyes {
        let eye = fields.number(1)? as u64;
        let count = fields.number(2)?;
        for _ in 0..count {
            // Image number, quality, rotation angle and its uncertainty.
            fields.take(2 + 1 + 2 + 2)?;
            let length = fields.number(4)?;
            let data = fields.take(length)?;
            if data.is_empty() {
                continue;
            }
            let (data, declared) = match format {
                0x02 => with_netpbm_header(data, width, height, depth, 1),
                // The depth of a colour image counts all three channels.
                0x04 => with_netpbm_header(data, width, height, depth / 3, 3),
                0x06 | 0x08 => (data.to_vec(), Some(BiometricImageFormat::Jpeg)),
                0x0A | 0x0C => (data.to_vec(), Some(BiometricImageFormat::JpegLs)),
                0x0E | 0x10 => (data.to_vec(), Some(BiometricImageFormat::Jpeg2000)),
                _ => (data.to_vec(), None),
            };
            images.push(RecordImage {
                data,
                declared,
                position: eye_position(eye),
            });
        }
    }
    return Some(());
}

/// Give bare samples the header that makes them a PGM or PPM file.
///
/// Uncompressed samples are no use to anyone without the size, which only the record
/// has. Anything but one byte per sample, or a size that does not fit the data, is left
/// as it is rather than guessed at.
fn with_netpbm_header(
    samples: &[u8],
    width: usize,
    height: usize,
    depth: usize,
    channels: usize,
) -> (Vec<u8>, Option<BiometricImageFormat>) {
    // Two 16-bit numbers and a 3 cannot overflow the 64 bits this is done in.
    let expected = width as u64 * height as u64 * channels as u64;
    if depth != 8 || expected != samples.len() as u64 {
        return (samples.to_vec(), None);
    }
    let (magic, format) = match channels {
        1 => ("P5", BiometricImageFormat::Pgm),
        _ => ("P6", BiometricImageFormat::Ppm),
    };
    let header = format!("{}\n{} {}\n255\n", magic, width, height);
    return ([header.as_bytes(), samples].concat(), Some(format));
}

/// The finger a position code stands for, which both families of standards number alike.
fn finger_position(code: u64) -> Option<String> {
    let name = match code {
        // Unknown, by its own account.
        0 => return None,
        1 => "Right thumb",
        2 => "Right index finger",
        3 => "Right middle finger",
        4 => "Right ring finger",
        5 => "Right little finger",
        6 => "Left thumb",
        7 => "Left index finger",
        8 => "Left middle finger",
        9 => "Left ring finger",
        10 => "Left little finger",
        13 => "Right four fingers",
        14 => "Left four fingers",
        15 => "Both thumbs",
        other => return Some(format!("Finger or palm position {}", other)),
    };
    return Some(name.to_string());
}

/// The eye a code stands for, again the same in both.
fn eye_position(code: u64) -> Option<String> {
    return match code {
        1 => Some("Right eye".to_string()),
        2 => Some("Left eye".to_string()),
        _ => None,
    };
}

/// The position the template's own header gives, as ICAO 9303 p10 table 49 encodes it.
///
/// Only asked when the record does not say, and only of fingers and eyes: the scheme has
/// no face in it.
fn position_from_sub_type(biometric_type: Option<&[u8]>, sub_type: u8) -> Option<String> {
    let side = sub_type & 0b11;
    return match biometric_type {
        // Fingerprint
        Some([0x08]) => {
            let finger = u64::from((sub_type >> 2) & 0b111);
            match (side, finger) {
                (1, 1..=5) => finger_position(finger),
                (2, 1..=5) => finger_position(finger + 5),
                _ => None,
            }
        }
        // Iris
        Some([0x10]) => eye_position(side.into()),
        _ => None,
    };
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
            0x64 => finger_image,
            0x65 => face_image,
            0x66 => iris_image,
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
        position: None,
    });
}

/// The image in an ISO/IEC 39794-4 RepresentationBlock.
fn finger_image(representation: &ber::Tlv) -> Option<RecordImage> {
    let declared = child(representation, 0xA2)
        .and_then(enumerated)
        .and_then(|code| match code {
            0 => Some(BiometricImageFormat::Pgm),
            1 => Some(BiometricImageFormat::Wsq),
            2 | 3 => Some(BiometricImageFormat::Jpeg2000),
            4 => Some(BiometricImageFormat::Png),
            _ => None,
        });
    return Some(RecordImage {
        data: helpers::get_tlv_value_bytes(child(representation, 0x83)?),
        declared,
        position: child(representation, 0xA0)
            .and_then(enumerated)
            .and_then(finger_position),
    });
}

/// The image in an ISO/IEC 39794-6 RepresentationBlock.
fn iris_image(representation: &ber::Tlv) -> Option<RecordImage> {
    let declared = child(representation, 0xA3)
        .and_then(enumerated)
        .and_then(|code| match code {
            0 => Some(BiometricImageFormat::Pgm),
            1 => Some(BiometricImageFormat::Ppm),
            2 => Some(BiometricImageFormat::Png),
            3 | 4 => Some(BiometricImageFormat::Jpeg2000),
            _ => None,
        });
    return Some(RecordImage {
        data: helpers::get_tlv_value_bytes(child(representation, 0x88)?),
        declared,
        position: child(representation, 0x80)
            .and_then(helpers::parse_unsigned_integer)
            .and_then(eye_position),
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
    } else if data.starts_with(&[0xFF, 0xA0]) {
        // The marker WSQ opens with, which is laid out much like a JPEG otherwise.
        Some(types::BiometricImageFormat::Wsq)
    } else if declared == Some(types::BiometricImageFormat::JpegLs) {
        // Opens with the same marker as a JPEG, so the bytes would not tell them apart.
        declared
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

    /// An ISO/IEC 19794-4:2005 record.
    fn finger_record(compression: u8, fingers: &[(u8, &[u8])], width: u16, height: u16) -> Vec<u8> {
        let mut body = vec![];
        for (position, image) in fingers {
            body.extend(((image.len() + 14) as u32).to_be_bytes());
            body.extend([*position, 1, 1, 90, 0]);
            body.extend(width.to_be_bytes());
            body.extend(height.to_be_bytes());
            body.push(0);
            body.extend(*image);
        }
        let mut record = b"FIR\0010\0".to_vec();
        record.extend(&(32 + body.len() as u64).to_be_bytes()[2..]);
        record.extend([0, 0, 0, 31, fingers.len() as u8, 1]);
        record.extend([0x01, 0xF4].repeat(4));
        record.extend([8, compression, 0, 0]);
        assert_eq!(record.len(), 32);
        return [record, body].concat();
    }

    /// An ISO/IEC 19794-6:2005 record.
    fn iris_record(format: u16, depth: u8, eyes: &[(u8, &[u8])], size: (u16, u16)) -> Vec<u8> {
        let mut record = b"IIR\0010\0".to_vec();
        record.extend([0; 4]);
        record.extend([0, 0, eyes.len() as u8, 0, 45, 0, 0, 0, 0]);
        record.extend(format.to_be_bytes());
        record.extend(size.0.to_be_bytes());
        record.extend(size.1.to_be_bytes());
        record.extend([depth, 0]);
        record.extend([0; 16]);
        assert_eq!(record.len(), 45);
        for (eye, image) in eyes {
            record.extend([*eye, 0, 1, 0, 1, 80, 0, 0, 0, 0]);
            record.extend((image.len() as u32).to_be_bytes());
            record.extend(*image);
        }
        return record;
    }

    const WSQ: &[u8] = &[0xFF, 0xA0, 0xFF, 0xA4, 0x00, 0x3A];

    fn summary(record: Vec<u8>) -> Vec<(Option<String>, BiometricImageFormat, Vec<u8>)> {
        return parse_biometric_info_template_group_template(&group(record))
            .into_iter()
            .map(|biometric| (biometric.position, biometric.image_format, biometric.data))
            .collect();
    }

    #[test]
    fn reads_fingerprints_in_iso_19794() {
        let record = finger_record(2, &[(2, WSQ), (7, WSQ)], 300, 400);
        assert_eq!(
            summary(tlv(&[0x5F, 0x2E], &record)),
            vec![
                (
                    Some("Right index finger".to_string()),
                    BiometricImageFormat::Wsq,
                    WSQ.to_vec()
                ),
                (
                    Some("Left index finger".to_string()),
                    BiometricImageFormat::Wsq,
                    WSQ.to_vec()
                ),
            ]
        );
    }

    /// Bare samples become a file something can open, but only when the sizes agree.
    #[test]
    fn uncompressed_samples_get_a_header() {
        let record = finger_record(0, &[(0, &[1, 2, 3, 4, 5, 6])], 3, 2);
        assert_eq!(
            summary(tlv(&[0x5F, 0x2E], &record)),
            vec![(
                None,
                BiometricImageFormat::Pgm,
                b"P5\n3 2\n255\n\x01\x02\x03\x04\x05\x06".to_vec()
            )]
        );
        let record = finger_record(0, &[(0, &[1, 2, 3, 4, 5])], 3, 2);
        assert_eq!(
            summary(tlv(&[0x5F, 0x2E], &record)),
            vec![(None, BiometricImageFormat::Reserved, vec![1, 2, 3, 4, 5])]
        );
        let record = iris_record(0x04, 24, &[(2, &[1, 2, 3, 4, 5, 6])], (2, 1));
        assert_eq!(
            summary(tlv(&[0x5F, 0x2E], &record)),
            vec![(
                Some("Left eye".to_string()),
                BiometricImageFormat::Ppm,
                b"P6\n2 1\n255\n\x01\x02\x03\x04\x05\x06".to_vec()
            )]
        );
    }

    #[test]
    fn reads_irises_in_iso_19794() {
        let jpeg_ls = [0xFF, 0xD8, 0xFF, 0xF7, 0x00];
        let record = iris_record(0x0A, 8, &[(1, &jpeg_ls), (2, &jpeg_ls)], (640, 480));
        let images = summary(tlv(&[0x5F, 0x2E], &record));
        assert_eq!(images.len(), 2);
        assert_eq!(images[0].0.as_deref(), Some("Right eye"));
        assert_eq!(images[1].0.as_deref(), Some("Left eye"));
        assert_eq!(images[1].1, BiometricImageFormat::JpegLs);
        assert_eq!(images[1].2, jpeg_ls);
    }

    /// Cut anywhere, a record gives up the images before the cut and nothing else.
    #[test]
    fn truncated_finger_and_iris_records_are_not_fatal() {
        for record in [
            finger_record(2, &[(2, WSQ), (7, WSQ)], 300, 400),
            iris_record(0x0E, 8, &[(1, WSQ), (2, WSQ)], (640, 480)),
        ] {
            for length in 0..record.len() {
                let images = parse_iso_19794(&record[..length]);
                assert!(images.len() < 2);
                assert!(images.iter().all(|image| image.data == WSQ));
            }
            assert_eq!(parse_iso_19794(&record).len(), 2);
        }
        // An image that claims to be shorter than its own header, or endless.
        for length in [[0, 0, 0, 13], [0xFF; 4]] {
            let mut record = finger_record(2, &[(2, WSQ)], 300, 400);
            record[32..36].copy_from_slice(&length);
            assert!(parse_iso_19794(&record).is_empty());
        }
    }

    #[test]
    fn reads_fingerprints_and_irises_in_iso_39794() {
        let finger = |position: u8| {
            [
                tlv(&[0xA0], &[0x80, 0x01, position]),
                tlv(&[0xA1], &[0x80, 0x01, 0x00]),
                tlv(&[0xA2], &[0x80, 0x01, 0x01]),
                tlv(&[0x83], WSQ),
            ]
            .concat()
        };
        let images = summary(iso_39794(0x64, &[finger(6), finger(0)]));
        assert_eq!(images.len(), 2);
        assert_eq!(images[0].0.as_deref(), Some("Left thumb"));
        assert_eq!(images[1].0, None);
        assert!(images
            .iter()
            .all(|image| image.1 == BiometricImageFormat::Wsq && image.2 == WSQ));

        let iris = [
            vec![0x80, 0x01, 0x01],
            tlv(&[0xA1], &[0x80, 0x01, 0x02]),
            vec![0x82, 0x01, 0x08],
            tlv(&[0xA3], &[0x80, 0x01, 0x03]),
            tlv(&[0x88], JP2),
        ]
        .concat();
        assert_eq!(
            summary(iso_39794(0x66, &[iris])),
            vec![(
                Some("Right eye".to_string()),
                BiometricImageFormat::Jpeg2000,
                JP2.to_vec()
            )]
        );
    }

    /// The examples of ICAO 9303 p10 table 52: 0A is a left pointer finger, 09 a right.
    #[test]
    fn falls_back_on_the_position_in_the_header() {
        let position = |kind: u8, sub_type| position_from_sub_type(Some(&[kind]), sub_type);
        assert_eq!(position(0x08, 0x0A).as_deref(), Some("Left index finger"));
        assert_eq!(position(0x08, 0x09).as_deref(), Some("Right index finger"));
        assert_eq!(position(0x08, 0x16).as_deref(), Some("Left little finger"));
        assert_eq!(position(0x08, 0x01), None);
        assert_eq!(position(0x10, 0x01).as_deref(), Some("Right eye"));
        assert_eq!(position(0x02, 0x01), None);
        assert_eq!(position_from_sub_type(None, 0x0A), None);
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
