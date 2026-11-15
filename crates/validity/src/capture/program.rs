//! `build_cmd_02`: the capture command, the base program patched for one capture mode with
//! the factory values and the current calibration data ("line updates").

use super::chunks::{self, Chunk};
use super::setup::Setup;
use super::timeslot::{self, TimeslotError, op};

/// Which capture to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Calibration scan (no finger).
    Calibrate,
    /// Identify a finger.
    Identify,
    /// Enroll a finger.
    Enroll,
}

/// Why no command could be built.
#[derive(Debug, PartialEq, Eq)]
pub enum ProgramError {
    /// ROM product other than `0x30` ("Not implemented" in python-validity).
    UnsupportedProduct(u8),
    /// The base program has no 2D timeslot table (`0x34`).
    NoTimeslotTable,
    /// The timeslot table could not be decoded or patched.
    Timeslot(TimeslotError),
    /// The factory values are missing, empty or all equal (python-validity crashes on that).
    BadFactoryValues,
    /// Type-2 sensors need factory calibration data (subtag 7).
    NoFactoryData,
    /// A length does not fit its field.
    TooLarge,
}

impl From<TimeslotError> for ProgramError {
    fn from(e: TimeslotError) -> Self {
        Self::Timeslot(e)
    }
}

/// Sensor types using "line update type 1"; all others use type 2.
const LINE_UPDATE_TYPE_1: [u16; 13] = [
    0xb5, 0x885, 0xb3, 0x143b, 0x1055, 0xe1, 0x8b1, 0xea, 0xe4, 0xed, 0x1825, 0x1ff5, 0x199,
];
const TIMESLOT_2D: u16 = 0x34;
const KEY_REGISTER: u32 = 0x8000_203c;
/// Lines carrying calibration data in type 1 (hardcoded 112 in python-validity).
const CALIBRATION_COLUMNS: usize = 112;

/// One "line update" entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    mask: u32,
    flags: u32,
    data: Vec<u8>,
    v0: u8,
    v1: u8,
    v2: u16,
}

impl Line {
    fn new(mask: u32, flags: u32, data: Vec<u8>) -> Self {
        Self {
            mask,
            flags,
            data,
            v0: 0,
            v1: 0,
            v2: 0,
        }
    }

    /// Bits 20..24 of the flags: entries above 1 go to the transform chunk (`0x43`).
    fn transformed(&self) -> bool {
        (self.flags & 0x00f0_0000) >> 20 > 1
    }
}

/// Mode-specific chunks, copied from python-validity (`line_update_type_1`/`_2`).
fn mode_chunks(mode: Mode, type_1: bool) -> Vec<Chunk> {
    let hex = |s: &str| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex literal"))
            .collect()
    };
    let (detect, recon) = match (mode, type_1) {
        (Mode::Calibrate, _) => return vec![],
        (Mode::Identify, true) => (
            (
                0x4e,
                "fbb20f0000000f00300000008700020067000a00018000000a0200000b1900008813b80b01091000",
            ),
            "0200180002000000700070004d010000a0008c003c32321e3c0a0202",
        ),
        (Mode::Enroll, true) => (
            (
                0x26,
                "fbb20f0000000f00300000008700020067000a00018000000a0200000b19000050c360ea01091000",
            ),
            "0200180023000000700070004d010000a0008c003c32321e3c0a0202",
        ),
        (Mode::Identify, false) => (
            (
                0x4e,
                "fbb20f0000000f00300000006001020040010a00018000000a0200000b1900008813b80b01091000",
            ),
            "0200180002000000900090004d01000090017c013c323232640a0201",
        ),
        (Mode::Enroll, false) => (
            (
                0x26,
                "fbb20f0000000f00300000006001020040010a00018000000a0200000b19000050c360ea01091000",
            ),
            "0200180023000000900090004d01000090017c013c323232640a0201",
        ),
    };
    vec![
        Chunk {
            kind: detect.0,
            data: hex(detect.1),
        },
        Chunk {
            kind: 0x2e,
            data: hex(recon),
        },
    ]
}

/// `bitpack`: packs values as `(bits, min, data)`, each value minus `min` in `bits` bits,
/// the first value in the lowest bits.
///
/// # Errors
/// [`ProgramError::BadFactoryValues`] for no values or all-equal values (0 bits).
fn bitpack(values: &[u8]) -> Result<(u8, u8, Vec<u8>), ProgramError> {
    let (&min, &max) = values
        .iter()
        .min()
        .zip(values.iter().max())
        .ok_or(ProgramError::BadFactoryValues)?;
    let bits = u8::try_from(8 - (max - min).leading_zeros()).expect("at most 8 bits");
    if bits == 0 {
        return Err(ProgramError::BadFactoryValues);
    }
    let mut out = vec![0_u8; (usize::from(bits) * values.len()).div_ceil(8)];
    for (n, &v) in values.iter().enumerate() {
        for bit in 0..usize::from(bits) {
            if (v - min) >> bit & 1 == 1 {
                let pos = n * usize::from(bits) + bit;
                out[pos / 8] |= 1 << (pos % 8);
            }
        }
    }
    Ok((bits, min, out))
}

/// `get_key_line`: the key calibration line from the calibration data (5 → 4), or zeros.
fn key_line(setup: &Setup, calib: &[u8]) -> Vec<u8> {
    let width = usize::from(setup.type_info.line_width);
    if calib.is_empty() {
        return vec![0; width];
    }
    let per_line = calib.len() / usize::from(setup.type_info.lines_per_calibration_data);
    let start = 8 + per_line * setup.tuning.key_calibration_line;
    calib
        .get(start..start + width)
        .unwrap_or_default()
        .iter()
        .map(|&b| if b == 5 { 4 } else { b })
        .collect()
}

/// Patches the 2D timeslot table chunk(s); returns the last patched table.
fn patch_timeslot(
    chunks: &mut [Chunk],
    setup: &Setup,
    mode: Mode,
    calib: &[u8],
    type_1: bool,
) -> Result<Vec<u8>, ProgramError> {
    let mut last = None;
    for c in chunks.iter_mut().filter(|c| c.kind == TIMESLOT_2D) {
        let mut tst = timeslot::patch_repeats(&c.data, true, setup.type_info.repeat_multiplier)?;
        if mode != Mode::Calibrate {
            let value = *setup
                .factory_values
                .get(setup.tuning.key_calibration_line)
                .ok_or(ProgramError::BadFactoryValues)?;
            tst = timeslot::patch_key_register(&tst, value)?;
        }
        c.data = if type_1 {
            let width = usize::from(setup.type_info.line_width);
            [
                key_line(setup, calib),
                tst.get(width..).unwrap_or_default().to_vec(),
            ]
            .concat()
        } else {
            tst.clone()
        };
        last = Some(tst);
    }
    last.ok_or(ProgramError::NoTimeslotTable)
}

fn pc_flags(pc: usize, high: u32) -> Result<u32, ProgramError> {
    Ok(u32::try_from(pc + 1).map_err(|_| ProgramError::TooLarge)? | high)
}

fn lines_type_1(setup: &Setup, tst: &[u8], calib: &[u8]) -> Result<Vec<Line>, ProgramError> {
    let rx = timeslot::find_nth(tst, 2, |i| i.op == op::ENABLE_RX)?;
    let mut first = Line::new(
        0xff,
        pc_flags(rx, 2 << 20 | 0x0700_0000)?,
        setup.type_info.calibration_blob.to_vec(),
    );
    first.v0 = 0xf;
    let reg = timeslot::find_nth_regwrite(tst, KEY_REGISTER, 1)?;
    let (bits, min, packed) = bitpack(&setup.factory_values)?;
    let mut second = Line::new(0xff, pc_flags(reg, 3 << 20 | 0x0700_0000)?, packed);
    (second.v0, second.v1) = ((bits - 1) | 8, min);
    let mut lines = vec![first, second];
    if !calib.is_empty() {
        let per_line = calib.len() / usize::from(setup.type_info.lines_per_calibration_data);
        for i in (0..CALIBRATION_COLUMNS).step_by(4) {
            let data = (0..CALIBRATION_COLUMNS)
                .flat_map(|j| {
                    calib
                        .get(8 + j * per_line + i..)
                        .unwrap_or_default()
                        .iter()
                        .take(4)
                        .copied()
                })
                .collect();
            lines.push(Line::new(
                0xffff_ffff,
                u32::try_from(i).map_err(|_| ProgramError::TooLarge)? | 0x85 << 24,
                data,
            ));
        }
    }
    Ok(lines)
}

fn lines_type_2(setup: &Setup, tst: &[u8]) -> Result<Vec<Line>, ProgramError> {
    let rx = timeslot::find_nth(tst, 2, |i| i.op == op::ENABLE_RX)?;
    let fc = timeslot::find_nth_regwrite(tst, 0x8000_20fc, 1)?;
    let key = timeslot::find_nth_regwrite(tst, KEY_REGISTER, 1)?;
    let data = setup
        .factory_data
        .clone()
        .ok_or(ProgramError::NoFactoryData)?;
    Ok(vec![
        Line::new(
            0xff,
            pc_flags(rx, 0x0300_0000)?,
            setup.type_info.calibration_blob.to_vec(),
        ),
        Line::new(0xff, pc_flags(fc, 0x0300_0000)?, data),
        Line::new(
            0xff,
            pc_flags(key, 0x0300_0000)?,
            setup.factory_values.clone(),
        ),
    ])
}

/// The `0x30` line update chunk and, for type 1, the `0x43` transform chunk.
fn line_chunks(mut lines: Vec<Line>, type_1: bool) -> Result<Vec<Chunk>, ProgramError> {
    for l in &mut lines {
        l.data.resize(l.data.len().next_multiple_of(4), 0); // the sensor wants dwords
    }
    let mut update = u32::try_from(lines.len())
        .map_err(|_| ProgramError::TooLarge)?
        .to_le_bytes()
        .to_vec();
    for l in &lines {
        update.extend_from_slice(&l.mask.to_le_bytes());
        update.extend_from_slice(&l.flags.to_le_bytes());
    }
    for l in lines.iter().filter(|l| !type_1 || !l.transformed()) {
        update.extend_from_slice(&l.data);
    }
    let mut out = vec![Chunk {
        kind: 0x30,
        data: update,
    }];
    if type_1 {
        let mut transform = Vec::new();
        for l in lines.iter().filter(|l| l.transformed()) {
            transform.extend_from_slice(&[l.v0, l.v1]);
            transform.extend_from_slice(&l.v2.to_le_bytes());
            transform.extend_from_slice(&l.data);
        }
        out.push(Chunk {
            kind: 0x43,
            data: transform,
        });
    }
    Ok(out)
}

/// `build_cmd_02`: `<BHH` = 2, bytes per line, requested lines; then the patched program.
/// `calib` is the calibration data so far (empty before the first calibration scan).
///
/// # Errors
/// [`ProgramError`].
pub fn build(setup: &Setup, mode: Mode, calib: &[u8]) -> Result<Vec<u8>, ProgramError> {
    if setup.rom.product != 0x30 {
        return Err(ProgramError::UnsupportedProduct(setup.rom.product));
    }
    let type_1 = LINE_UPDATE_TYPE_1.contains(&setup.device.kind);
    let mut chunks = setup.base_prog.clone();
    let tst = patch_timeslot(&mut chunks, setup, mode, calib, type_1)?;
    chunks.push(Chunk {
        kind: 0x17,
        data: vec![],
    });
    chunks.extend(mode_chunks(mode, type_1));
    let lines = if type_1 {
        chunks.push(Chunk {
            kind: 0x44,
            data: 1_u32.to_le_bytes().to_vec(),
        });
        lines_type_1(setup, &tst, calib)?
    } else {
        lines_type_2(setup, &tst)?
    };
    chunks.extend(line_chunks(lines, type_1)?);
    let req_lines = match mode {
        Mode::Calibrate => setup.tuning.calibration_frames * setup.lines_per_frame + 1,
        _ => 0,
    };
    let mut cmd = vec![2];
    cmd.extend_from_slice(&setup.type_info.bytes_per_line.to_le_bytes());
    cmd.extend_from_slice(
        &u16::try_from(req_lines)
            .map_err(|_| ProgramError::TooLarge)?
            .to_le_bytes(),
    );
    cmd.extend(chunks::merge(&chunks));
    Ok(cmd)
}

#[cfg(test)]
mod tests;
