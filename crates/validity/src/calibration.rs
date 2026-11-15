//! Calibration (python-validity `Sensor.calibrate`): blank scans averaged and combined into
//! the calibration data, plus a "clean slate" image stored in flash partition 6.
//!
//! **Deliberate difference:** python-validity starts from `calib-data.bin` when that file
//! exists and *adds* the new scans onto it; after a factory reset that skews the calibration
//! for good. [`run`] always starts from zero; the result is only combined across the scans of
//! one run.

use sha2::{Digest, Sha256};

use crate::capture::program::{self, Mode, ProgramError};
use crate::capture::setup::Setup;
use crate::command::{self, CommandError, ImageChannel};
use crate::flash::ops::{self, FlashError};

/// Flash partition holding the clean slate.
pub const PARTITION: u8 = 6;
/// Clean-slate magic.
const MAGIC: u16 = 0x5002;
/// Header: magic, length, SHA-256, 32 zero bytes.
const HEADER_LEN: usize = 0x44;
#[allow(clippy::cast_possible_truncation)] // 0x44
const HEADER_LEN_U32: u32 = HEADER_LEN as u32;

/// The result of a calibration run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Calibration {
    /// Calibration data the capture programs need (host side).
    pub data: Vec<u8>,
    /// Clean-slate record for flash partition 6.
    pub clean_slate: Vec<u8>,
}

/// What [`persist`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Persisted {
    /// The partition already held this clean slate.
    Unchanged,
    /// Written to an empty partition.
    Written,
    /// The partition held another one: erased, then written.
    Replaced,
}

/// Why calibration failed.
#[derive(Debug)]
pub enum CalibrationError<E> {
    /// The channel failed.
    Channel(E),
    /// Reading the scan from the image endpoint failed (the capture command was accepted).
    Image(E),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
    /// The capture command could not be built.
    Program(ProgramError),
    /// The image is shorter than the frames the averaging needs.
    ShortImage {
        /// Bytes received.
        got: usize,
        /// Bytes needed.
        need: usize,
    },
    /// The averaging needs at least 2 frames.
    TooFewFrames,
}

impl<E> From<FlashError<E>> for CalibrationError<E> {
    fn from(e: FlashError<E>) -> Self {
        match e {
            FlashError::Channel(e) => Self::Channel(e),
            FlashError::Command(name, e) => Self::Command(name, e),
        }
    }
}

/// `Sensor.average`: drops the first frame(s) and averages the rest into one frame.
///
/// Unlike python-validity (which silently averages whatever it got), a short image is an error.
///
/// # Errors
/// [`CalibrationError::ShortImage`] or [`CalibrationError::TooFewFrames`].
pub fn average<E>(raw: &[u8], setup: &Setup) -> Result<Vec<u8>, CalibrationError<E>> {
    let bpl = usize::from(setup.type_info.bytes_per_line);
    let frame_size = setup.lines_per_frame * bpl;
    let interleave =
        setup.lines_per_frame / usize::from(setup.type_info.lines_per_calibration_data);
    let frames = setup.tuning.calibration_frames;
    let (skip, used) = match (interleave > 1, frames) {
        (_, 0 | 1) | (false, 2) => return Err(CalibrationError::TooFewFrames),
        (true, _) => (1, 1),
        (false, n) => (2, n - 2),
    };
    let need = frame_size * (skip + used);
    let data = raw
        .get(frame_size * skip..need)
        .ok_or(CalibrationError::ShortImage {
            got: raw.len(),
            need,
        })?;
    if interleave > 1 {
        let mut out = Vec::with_capacity(data.len() / interleave);
        for group in data.chunks(interleave * bpl) {
            let lines: Vec<&[u8]> = group.chunks(bpl).collect();
            out.extend((0..bpl).map(|col| {
                let sum: usize = lines
                    .iter()
                    .filter_map(|l| l.get(col))
                    .map(|&b| usize::from(b))
                    .sum();
                u8::try_from(sum / lines.len()).unwrap_or(u8::MAX) // an average of bytes always fits
            }));
        }
        Ok(out)
    } else {
        Ok((0..frame_size)
            .map(|i| {
                let sum: usize = (0..used)
                    .map(|f| usize::from(data[f * frame_size + i]))
                    .sum();
                u8::try_from(sum / used).unwrap_or(u8::MAX)
            })
            .collect())
    }
}

/// `clip`: saturates to a signed byte.
fn clip(x: i32) -> u8 {
    i8::try_from(x.clamp(-128, 127))
        .expect("clamped")
        .to_le_bytes()[0]
}

/// `scale`: centres on 0x80 and scales by 10/0x22 (truncating toward zero, as python's `int`).
fn scale(x: u8) -> u8 {
    clip((i32::from(x) - 0x80) * 10 / 0x22)
}

/// `add`: signed byte addition, saturating.
fn add(l: u8, r: u8) -> u8 {
    clip(i32::from(i8::from_le_bytes([l])) + i32::from(i8::from_le_bytes([r])))
}

/// `process_calibration_results`: scales a frame (keeping each line's 8-byte header) and adds
/// it onto `previous` (empty on the first scan).
#[must_use]
pub fn process(cooked: &[u8], previous: &[u8], bytes_per_line: usize) -> Vec<u8> {
    let scaled: Vec<u8> = cooked
        .chunks(bytes_per_line)
        .flat_map(|line| {
            line.iter()
                .take(8)
                .copied()
                .chain(line.iter().skip(8).map(|&b| scale(b)))
        })
        .collect();
    if previous.is_empty() {
        return scaled;
    }
    previous
        .chunks(bytes_per_line)
        .zip(scaled.chunks(bytes_per_line))
        .flat_map(|(old, new)| {
            let head = old.iter().take(8).copied();
            head.chain(
                old.iter()
                    .skip(8)
                    .zip(new.iter().skip(8))
                    .map(|(&l, &r)| add(l, r)),
            )
        })
        .collect()
}

/// Builds the clean-slate record: `<H magic> <H len> sha256(body) 0×32 body`, where body is
/// `<H len> image <H 0>`.
///
/// # Panics
/// If the image is longer than `u16::MAX` bytes.
#[must_use]
pub fn clean_slate(image: &[u8]) -> Vec<u8> {
    let len = |n: usize| {
        u16::try_from(n)
            .expect("clean slate fits in u16")
            .to_le_bytes()
    };
    let body = [&len(image.len())[..], image, &[0, 0]].concat();
    [
        &MAGIC.to_le_bytes()[..],
        &len(body.len()),
        &Sha256::digest(&body),
        &[0; 0x20],
        &body,
    ]
    .concat()
}

fn scan<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    data: &[u8],
) -> Result<Vec<u8>, CalibrationError<C::Error>> {
    let cmd = program::build(setup, Mode::Calibrate, data).map_err(CalibrationError::Program)?;
    let reply = ch.cmd(&cmd).map_err(CalibrationError::Channel)?;
    command::payload(&reply).map_err(|e| CalibrationError::Command("capture (02)", e))?;
    let raw = ch.read_image().map_err(CalibrationError::Image)?;
    average(&raw, setup)
}

/// Runs the calibration scans and the clean-slate scan. Nothing is written to flash; see
/// [`persist`]. The sensor must not be touched meanwhile.
///
/// # Errors
/// [`CalibrationError`].
pub fn run<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
) -> Result<Calibration, CalibrationError<C::Error>> {
    let bpl = usize::from(setup.type_info.bytes_per_line);
    let mut data = Vec::new();
    for _ in 0..setup.tuning.calibration_iterations {
        let frame = scan(ch, setup, &data)?;
        data = process(&frame, &data, bpl);
    }
    let image = scan(ch, setup, &data)?;
    Ok(Calibration {
        data,
        clean_slate: clean_slate(&image),
    })
}

/// `persist_clean_slate`: writes the record to partition 6 unless it is already there,
/// erasing a different one first.
///
/// # Errors
/// [`CalibrationError`] on a flash failure.
pub fn persist<C: ImageChannel>(
    ch: &mut C,
    record: &[u8],
) -> Result<Persisted, CalibrationError<C::Error>> {
    let start = ops::read(ch, PARTITION, 0, HEADER_LEN_U32)?;
    let blank = start.iter().all(|&b| b == 0xff);
    if !blank && record.get(..HEADER_LEN) == Some(start.as_slice()) {
        return Ok(Persisted::Unchanged);
    }
    if !blank {
        ops::erase(ch, PARTITION)?;
    }
    ops::write_all(ch, PARTITION, 0, record)?;
    Ok(if blank {
        Persisted::Written
    } else {
        Persisted::Replaced
    })
}

/// `check_clean_slate`: the SHA-256 of the stored clean slate when partition 6 holds a valid
/// one (magic, zero padding and hash all check out), else `None`.
///
/// # Errors
/// [`CalibrationError`] on a flash failure.
pub fn stored_clean_slate<C: ImageChannel>(
    ch: &mut C,
) -> Result<Option<[u8; 32]>, CalibrationError<C::Error>> {
    let start = ops::read(ch, PARTITION, 0, HEADER_LEN_U32)?;
    let Some(header) = start.get(..HEADER_LEN) else {
        return Ok(None);
    };
    let magic = u16::from_le_bytes([header[0], header[1]]);
    let len = u16::from_le_bytes([header[2], header[3]]);
    if magic != MAGIC || header[0x24..].iter().any(|&b| b != 0) {
        return Ok(None);
    }
    let body = ops::read_all(ch, PARTITION, HEADER_LEN_U32, len.into())?;
    let hash: [u8; 32] = Sha256::digest(&body).into();
    Ok((hash[..] == header[4..0x24]).then_some(hash))
}

/// The host calibration file: the clean slate's SHA-256 (the 32 bytes after its 4-byte
/// header), then the calibration data.
#[must_use]
pub fn host_file(cal: &Calibration) -> Vec<u8> {
    [
        cal.clean_slate.get(4..0x24).unwrap_or_default(),
        cal.data.as_slice(),
    ]
    .concat()
}

/// The calibration data in a host file, if it belongs to the clean slate now in flash
/// (`stored`, from [`stored_clean_slate`]); `None` means the file is stale: recalibrate.
#[must_use]
pub fn host_data<'a>(file: &'a [u8], stored: &[u8; 32]) -> Option<&'a [u8]> {
    let (hash, data) = file.split_first_chunk::<32>()?;
    (hash == stored && !data.is_empty()).then_some(data)
}

#[cfg(test)]
mod tests;
