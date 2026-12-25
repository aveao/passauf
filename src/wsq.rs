//! Decoding WSQ, the format fingerprints are usually compressed with.
//!
//! WSQ (Wavelet Scalar Quantization) is specified by the FBI in IAFIS-IC-0110, version
//! 3.1. An image is split into 64 subbands by a wavelet transform, the four finest of which
//! are thrown away. The rest are quantized and Huffman coded. This undoes that, and where
//! the specification leaves room it does what NIST's own decoder (NBIS) does.
//!
//! Like everything in [`crate::images`], this is only for showing a picture.

use crate::images::{is_too_large, Rgba8};

const START_OF_IMAGE: u8 = 0xA0;
const END_OF_IMAGE: u8 = 0xA1;
const START_OF_FRAME: u8 = 0xA2;
const START_OF_BLOCK: u8 = 0xA3;
const TRANSFORM_TABLE: u8 = 0xA4;
const QUANTIZATION_TABLE: u8 = 0xA5;
const HUFFMAN_TABLE: u8 = 0xA6;
const COMMENT: u8 = 0xA8;

/// How many subbands a file can have.
const SUBBANDS: usize = 60;

/// The smallest side an image can have. Below it some subbands would be empty, and a
/// fingerprint is hundreds of pixels across.
const MIN_SIDE: usize = 32;

/// Whether this looks like WSQ, by its leading bytes.
pub fn looks_like_wsq(data: &[u8]) -> bool {
    return data.starts_with(&[0xFF, START_OF_IMAGE, 0xFF]);
}

/// Decode a WSQ image, or None for anything that is not a whole one.
pub fn decode(data: &[u8]) -> Option<Rgba8> {
    let mut file = Reader(data);
    if file.marker()? != START_OF_IMAGE {
        return None;
    }

    let mut tables = Tables::default();
    let frame = loop {
        match file.marker()? {
            START_OF_FRAME => break Frame::parse(file.segment()?)?,
            marker => tables.read(marker, file.segment()?)?,
        }
    };
    let Frame { width, height, .. } = frame;
    if width < MIN_SIDE || height < MIN_SIDE || is_too_large(width as u64, height as u64) {
        return None;
    }

    let mut layout = Layout::default();
    let whole = Area {
        x: 0,
        y: 0,
        width,
        height,
    };
    layout.split(whole, &ROOT, false, false);

    let mut coefficients: Vec<i32> = vec![];
    loop {
        match file.marker()? {
            END_OF_IMAGE => break,
            START_OF_BLOCK => {
                let table = usize::from(*file.segment()?.first()?);
                let codes = tables.huffman.get(table)?.as_ref()?;
                read_block(&mut file, codes, &mut coefficients, width * height)?;
            }
            marker => tables.read(marker, file.segment()?)?,
        }
    }

    let mut samples = unquantize(&coefficients, tables.quantization.as_ref()?, &layout, width)?;
    let filters = tables.filters.as_ref()?;
    let mut line = vec![];
    // Built from the outside in, so put back together from the inside out.
    for join in layout.joins.iter().rev() {
        let Area {
            x,
            y,
            width: columns,
            height: rows,
        } = join.area;
        for column in x..x + columns {
            let start = y * width + column;
            filters.join(
                &mut samples,
                start,
                width,
                rows,
                join.high_rows_first,
                &mut line,
            );
        }
        for row in y..y + rows {
            let start = row * width + x;
            filters.join(
                &mut samples,
                start,
                1,
                columns,
                join.high_columns_first,
                &mut line,
            );
        }
    }

    let mut data = Vec::with_capacity(samples.len() * 4);
    for sample in samples {
        // Rounds, and the conversion clamps.
        let grey = (sample * frame.scale + frame.shift + 0.5) as u8;
        data.extend_from_slice(&[grey, grey, grey, 0xFF]);
    }
    return Some(Rgba8 {
        width: width as u32,
        height: height as u32,
        data,
    });
}

/// Takes fields off the front of the file, or None where it ends too early.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        return Some(taken);
    }

    fn byte(&mut self) -> Option<u8> {
        return self.take(1).map(|bytes| bytes[0]);
    }

    fn number(&mut self, bytes: usize) -> Option<u32> {
        let bytes = self.take(bytes)?;
        return Some(
            bytes
                .iter()
                .fold(0, |value, byte| value << 8 | u32::from(*byte)),
        );
    }

    /// A number of this many bytes, after how many places to move its decimal point.
    fn scaled(&mut self, bytes: usize) -> Option<f32> {
        let places = self.byte()?;
        let digits = f64::from(self.number(bytes)?);
        return Some((digits / 10f64.powi(places.into())) as f32);
    }

    /// The second byte of a marker. The first is always FF.
    fn marker(&mut self) -> Option<u8> {
        return match self.take(2)? {
            [0xFF, marker] => Some(*marker),
            _ => None,
        };
    }

    /// What follows a marker. Its length counts itself.
    fn segment(&mut self) -> Option<&'a [u8]> {
        let length = self.number(2)? as usize;
        return self.take(length.checked_sub(2)?);
    }
}

struct Frame {
    width: usize,
    height: usize,
    shift: f32,
    scale: f32,
}

impl Frame {
    fn parse(segment: &[u8]) -> Option<Frame> {
        let mut fields = Reader(segment);
        // What black and white are.
        fields.take(2)?;
        let height = fields.number(2)? as usize;
        let width = fields.number(2)? as usize;
        return Some(Frame {
            width,
            height,
            shift: fields.scaled(2)?,
            scale: fields.scaled(2)?,
        });
    }
}

#[derive(Default)]
struct Tables {
    filters: Option<Filters>,
    quantization: Option<Quantization>,
    huffman: [Option<HuffmanCodes>; 8],
}

impl Tables {
    fn read(&mut self, marker: u8, segment: &[u8]) -> Option<()> {
        match marker {
            TRANSFORM_TABLE => self.filters = Some(Filters::parse(segment)?),
            QUANTIZATION_TABLE => self.quantization = Some(Quantization::parse(segment)?),
            HUFFMAN_TABLE => {
                let mut fields = Reader(segment);
                while !fields.0.is_empty() {
                    let index = usize::from(fields.byte()?);
                    *self.huffman.get_mut(index)? = Some(HuffmanCodes::parse(&mut fields)?);
                }
            }
            COMMENT => {}
            _ => return None,
        }
        return Some(());
    }
}

/// The two filters that put a signal together from its low and its high half.
struct Filters {
    low: Vec<f32>,
    high: Vec<f32>,
}

impl Filters {
    /// The file has the filters that took the image apart. Turning every other sign around
    /// makes each into the opposite one for putting it together.
    fn parse(segment: &[u8]) -> Option<Filters> {
        let mut fields = Reader(segment);
        let (high, low) = (fields.byte()?, fields.byte()?);
        let mut filter = |length: u8| {
            // The specification also has filters of even length, which mirror a signal
            // differently at its ends. Encoders use the ones of 9 and 7.
            if length % 2 == 0 || length > 31 {
                return None;
            }
            // Symmetric, so only one half is there, from the middle out.
            let middle = usize::from(length / 2);
            let mut filter = vec![0.0; length.into()];
            for distance in 0..=middle {
                let negative = (fields.byte()? != 0) != (distance % 2 == 1);
                let value = fields.scaled(4)?;
                let value = if negative { -value } else { value };
                filter[middle - distance] = value;
                filter[middle + distance] = value;
            }
            return Some(filter);
        };
        let high = filter(high)?;
        return Some(Filters {
            high,
            low: filter(low)?,
        });
    }

    /// Put `length` samples back together in place, `stride` apart from `start` on.
    ///
    /// They hold the low half and then the high half, or the other way around.
    fn join(
        &self,
        samples: &mut [f32],
        start: usize,
        stride: usize,
        length: usize,
        high_first: bool,
        line: &mut Vec<f32>,
    ) {
        // The low half has the even positions of the signal, so one more when it is odd.
        let (low_start, high_start) = match high_first {
            false => (0, length.div_ceil(2)),
            true => (length / 2, 0),
        };
        line.clear();
        line.extend((0..length).map(|position| {
            let half = [low_start, high_start][position % 2];
            return samples[start + (half + position / 2) * stride];
        }));

        let length = length as isize;
        for position in 0..length {
            let mut sum = 0.0;
            for (parity, filter) in [&self.low, &self.high].into_iter().enumerate() {
                let first = position - (filter.len() / 2) as isize;
                let skipped = (first + parity as isize).rem_euclid(2) as usize;
                for (tap, value) in filter.iter().enumerate().skip(skipped).step_by(2) {
                    // The signal goes on mirrored past both ends.
                    let mut from = first + tap as isize;
                    while from < 0 || from >= length {
                        from = if from < 0 {
                            -from
                        } else {
                            2 * (length - 1) - from
                        };
                    }
                    sum += line[from as usize] * value;
                }
            }
            samples[start + position as usize * stride] = sum;
        }
    }
}

struct Quantization {
    /// Where in its bin a value is taken to be.
    center: f32,
    /// The width of each subband's bins and of its bin around zero.
    bins: Vec<(f32, f32)>,
}

impl Quantization {
    fn parse(segment: &[u8]) -> Option<Quantization> {
        let mut fields = Reader(segment);
        let center = fields.scaled(2)?;
        let bins = (0..SUBBANDS)
            .map(|_| Some((fields.scaled(2)?, fields.scaled(2)?)))
            .collect::<Option<Vec<_>>>()?;
        return Some(Quantization { center, bins });
    }
}

/// A canonical Huffman code, by the length of its codes.
struct HuffmanCodes {
    /// How many codes there are of each length, from one bit up.
    counts: [u8; 16],
    values: Vec<u8>,
}

impl HuffmanCodes {
    fn parse(fields: &mut Reader) -> Option<HuffmanCodes> {
        let counts: [u8; 16] = fields.take(16)?.try_into().ok()?;
        let total = counts.iter().map(|count| usize::from(*count)).sum();
        return Some(HuffmanCodes {
            counts,
            values: fields.take(total)?.to_vec(),
        });
    }

    /// The next value, or None at the end of the block or for a code that is not one.
    fn next(&self, bits: &mut Bits) -> Option<u8> {
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for count in self.counts {
            code = code << 1 | bits.take(1)? as usize;
            let count = usize::from(count);
            if code < first + count {
                return self.values.get(index + code.checked_sub(first)?).copied();
            }
            index += count;
            first = (first + count) << 1;
        }
        return None;
    }
}

/// Coded data, one bit at a time.
struct Bits<'a> {
    data: &'a [u8],
    current: u8,
    left: u8,
}

impl Bits<'_> {
    fn take(&mut self, count: u8) -> Option<u32> {
        let mut value = 0;
        for _ in 0..count {
            if self.left == 0 {
                let (next, rest) = self.data.split_first()?;
                self.data = match (next, rest) {
                    // An FF in the data is followed by a zero, which is not part of it.
                    (0xFF, [0, rest @ ..]) => rest,
                    // Anything else after one is the marker that ends the block.
                    (0xFF, _) => return None,
                    _ => rest,
                };
                self.current = *next;
                self.left = 8;
            }
            self.left -= 1;
            value = value << 1 | u32::from(self.current >> self.left & 1);
        }
        return Some(value);
    }
}

/// Read the coefficients of one block, up to the marker after it.
fn read_block(
    file: &mut Reader,
    codes: &HuffmanCodes,
    coefficients: &mut Vec<i32>,
    limit: usize,
) -> Option<()> {
    let mut end = 0;
    while !matches!(file.0.get(end..end + 2)?, [0xFF, 1..=0xFF]) {
        end += 1;
    }
    let mut bits = Bits {
        data: file.take(end)?,
        current: 0,
        left: 0,
    };

    // The last byte is filled up with ones, which are never a whole code.
    while let Some(value) = codes.next(&mut bits) {
        let mut number = |count| bits.take(count).map(|number| number as i32);
        let zeros = match value {
            1..=100 => value.into(),
            105 => number(8)?,
            106 => number(16)?,
            _ => 0,
        } as usize;
        if coefficients.len() + zeros.max(1) > limit {
            return None;
        }
        coefficients.extend(std::iter::repeat_n(0, zeros));
        coefficients.push(match value {
            101 => number(8)?,
            102 => -number(8)?,
            103 => number(16)?,
            104 => -number(16)?,
            107..=254 => i32::from(value) - 180,
            1..=100 | 105 | 106 => continue,
            0 | 255 => return None,
        });
    }
    // Whatever stopped it has to have been the end.
    return (bits.data.is_empty() && bits.left < 8).then_some(());
}

/// Put the coefficients where they belong in the transformed image, at their real size.
fn unquantize(
    coefficients: &[i32],
    quantization: &Quantization,
    layout: &Layout,
    width: usize,
) -> Option<Vec<f32>> {
    let height = layout.joins.first()?.area.height;
    let mut samples = vec![0.0; width * height];
    let mut coefficients = coefficients.iter();
    for (area, (bin, zero_bin)) in layout.subbands.iter().zip(&quantization.bins) {
        // A subband without bins was left out.
        if *bin == 0.0 {
            continue;
        }
        for row in area.y..area.y + area.height {
            for sample in &mut samples[row * width + area.x..][..area.width] {
                let coefficient = *coefficients.next()? as f32;
                *sample = if coefficient > 0.0 {
                    bin * (coefficient - quantization.center) + zero_bin / 2.0
                } else if coefficient < 0.0 {
                    bin * (coefficient + quantization.center) - zero_bin / 2.0
                } else {
                    0.0
                };
            }
        }
    }
    // Some left over would mean they were not in the places they were put.
    return coefficients.next().is_none().then_some(samples);
}

#[derive(Clone, Copy)]
struct Area {
    x: usize,
    y: usize,
    width: usize,
    height: usize,
}

/// How a part of the transformed image is made up.
enum Part {
    /// One subband.
    Subband,
    /// The four finest subbands, which no file has.
    LeftOut,
    /// Top left, top right, bottom left and bottom right.
    Split([&'static Part; 4]),
}

const LEAF: &Part = &Part::Subband;
const FOUR: &Part = &Part::Split([LEAF; 4]);
const SIXTEEN: &Part = &Part::Split([FOUR; 4]);
const COARSEST: &Part = &Part::Split([&Part::Split([FOUR, LEAF, LEAF, LEAF]), FOUR, FOUR, FOUR]);
const ROOT: Part = Part::Split([
    &Part::Split([COARSEST, SIXTEEN, SIXTEEN, LEAF]),
    FOUR,
    FOUR,
    &Part::LeftOut,
]);

struct Join {
    area: Area,
    high_columns_first: bool,
    high_rows_first: bool,
}

#[derive(Default)]
struct Layout {
    /// In the order of the file.
    subbands: Vec<Area>,
    /// Every area that was split, before the areas inside it.
    joins: Vec<Join>,
}

impl Layout {
    /// Go through an area. Splitting the high half of a signal turns it around, so in there
    /// the new high half comes first.
    fn split(&mut self, area: Area, part: &Part, high_columns_first: bool, high_rows_first: bool) {
        let parts = match part {
            Part::Subband => return self.subbands.push(area),
            Part::LeftOut => return,
            Part::Split(parts) => parts,
        };
        self.joins.push(Join {
            area,
            high_columns_first,
            high_rows_first,
        });
        // The low half is the larger one of an odd length.
        let first_of = |length: usize, high_first: bool| match high_first {
            false => length.div_ceil(2),
            true => length / 2,
        };
        let left = first_of(area.width, high_columns_first);
        let top = first_of(area.height, high_rows_first);
        for (index, part) in parts.iter().enumerate() {
            let (right, bottom) = (index % 2 == 1, index >= 2);
            let (x, width) = match right {
                false => (area.x, left),
                true => (area.x + left, area.width - left),
            };
            let (y, height) = match bottom {
                false => (area.y, top),
                true => (area.y + top, area.height - top),
            };
            let area = Area {
                x,
                y,
                width,
                height,
            };
            self.split(area, part, right, bottom);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 149 by 181 pixels, so that halving it comes out uneven in many ways. See
    /// tests/fixtures/README.md.
    const RINGS: &[u8] = include_bytes!("../tests/fixtures/rings.wsq");
    /// The same drawing in 33 by 35, close to the least there can be.
    const SMALL: &[u8] = include_bytes!("../tests/fixtures/rings-small.wsq");

    /// What make_wsq.py drew before it compressed it.
    fn drawn(x: usize, y: usize) -> f64 {
        let (x, y) = (x as f64, y as f64);
        let rings = ((x - 50.0).hypot(y - 70.0) * 0.7).cos();
        return (110.0 + 60.0 * rings + x / 2.0 - y / 4.0).floor();
    }

    #[test]
    fn decodes_a_picture() {
        for (file, width, height) in [(RINGS, 149, 181), (SMALL, 33, 35)] {
            assert!(looks_like_wsq(file));
            let image = decode(file).unwrap();
            assert_eq!((image.width, image.height), (width as u32, height as u32));
            assert_eq!(image.data.len(), width * height * 4);
            let mut worst: f64 = 0.0;
            let mut total = 0.0;
            for (index, pixel) in image.data.chunks_exact(4).enumerate() {
                assert!(pixel[0] == pixel[1] && pixel[1] == pixel[2] && pixel[3] == 0xFF);
                let error = (f64::from(pixel[0]) - drawn(index % width, index / width)).abs();
                worst = worst.max(error);
                total += error;
            }
            let mean = total / (width * height) as f64;
            // It is lossy, but along the edges too it stays this close.
            assert!(mean < 1.0 && worst < 8.0, "mean {} worst {}", mean, worst);
        }
    }

    #[test]
    fn refuses_a_file_that_is_cut_short() {
        for length in 0..SMALL.len() {
            assert_eq!(decode(&SMALL[..length]), None, "at {}", length);
        }
    }

    /// Whatever a chip sends, this has to come back with something.
    #[test]
    fn survives_damage() {
        for index in 0..SMALL.len() {
            for value in [0x00, 0x01, 0x7F, 0xFF] {
                let mut damaged = SMALL.to_vec();
                damaged[index] = value;
                decode(&damaged);
            }
        }
    }

    #[test]
    fn refuses_a_size_nothing_has() {
        let frame = RINGS.windows(2).position(|at| at == [0xFF, 0xA2]).unwrap();
        for (height, width) in [(0xFFFFu16, 0xFFFFu16), (0, 149), (181, 31)] {
            let mut file = RINGS.to_vec();
            file[frame + 6..frame + 8].copy_from_slice(&height.to_be_bytes());
            file[frame + 8..frame + 10].copy_from_slice(&width.to_be_bytes());
            assert_eq!(decode(&file), None);
        }
    }
}
