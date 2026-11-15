//! What `Sensor.open` works out before any capture: sensor model, base capture program,
//! frame geometry and factory calibration values. Only read-only commands (`75`, `01`, `6f`).

use super::chunks::{self, Chunk};
use super::factory;
use crate::command::{Channel, CommandError};
use crate::probe::RomInfo;
use crate::sensor;
use crate::tables::{self, DeviceInfo, SensorTypeInfo};

/// Chunk holding the 2D line count (`u32`).
const LINES_2D: u16 = 0x2f;
/// python-validity's capture program selectors ("TODO: find where 0x18, 0x19 coming from").
const PROG_SELECTORS: (u16, u16) = (0x18, 0x19);

/// Per-type constants python-validity hardcodes in `Sensor.open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// Line of the factory values patched into identify/enroll programs.
    pub key_calibration_line: usize,
    /// Frames captured per calibration scan.
    pub calibration_frames: usize,
    /// Calibration scans before the clean-slate image.
    pub calibration_iterations: usize,
}

/// Everything needed to build capture programs for this sensor.
#[derive(Debug)]
pub struct Setup {
    /// Sensor model.
    pub device: &'static DeviceInfo,
    /// Capture geometry for its type.
    pub type_info: &'static SensorTypeInfo,
    /// Hardcoded per-type constants.
    pub tuning: Tuning,
    /// ROM version (selects the base program).
    pub rom: RomInfo,
    /// Base capture program.
    pub base_prog: Vec<Chunk>,
    /// Lines per frame: 2D lines × repeat multiplier.
    pub lines_per_frame: usize,
    /// Factory calibration values (subtag 3, minus its 4-byte header).
    pub factory_values: Vec<u8>,
    /// Factory calibration data (subtag 7, minus its header), when present.
    pub factory_data: Option<Vec<u8>>,
}

/// Why the setup could not be worked out.
#[derive(Debug)]
pub enum SetupError<E> {
    /// The channel failed.
    Channel(E),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
    /// `identify_sensor` gave a model the tables don't know.
    UnknownDevice {
        /// `identify_sensor` major.
        major: u16,
        /// `identify_sensor` minor.
        minor: u16,
    },
    /// A sensor type python-validity does not support (only `0x199` and `0xdb`).
    UnsupportedType(u16),
    /// No base capture program for this ROM and type.
    NoCaptureProg,
    /// The base program has no valid 2D line count.
    BadCaptureProg,
    /// Factory bits lack the calibration values.
    NoFactoryValues,
}

/// `Sensor.open`'s per-type constants.
#[must_use]
pub fn tuning(sensor_type: u16) -> Option<Tuning> {
    let t = |key_calibration_line, calibration_frames, calibration_iterations| Tuning {
        key_calibration_line,
        calibration_frames,
        calibration_iterations,
    };
    match sensor_type {
        0x199 => Some(t(0x38, 3, 3)),
        0xdb => Some(t(0x48, 6, 0)),
        _ => None,
    }
}

/// Sends `75`, `01` and `6f 0e00` and builds the [`Setup`].
///
/// # Errors
/// [`SetupError`].
pub fn read<C: Channel>(ch: &mut C) -> Result<Setup, SetupError<C::Error>> {
    let mut ask = |name, command: &[u8]| {
        ch.cmd(command)
            .map_err(SetupError::Channel)
            .map(|reply| (name, reply))
    };
    let fail = |name| move |e| SetupError::Command(name, e);
    let (name, reply) = ask("identify_sensor (75)", &sensor::IDENTIFY)?;
    let (major, minor) = sensor::parse_identify(&reply).map_err(fail(name))?;
    let (name, reply) = ask("rom info (01)", &[0x01])?;
    let rom = RomInfo::parse(&reply).map_err(fail(name))?;
    let (name, reply) = ask(
        "factory bits (6f)",
        &factory::command(factory::CALIBRATION_TAG),
    )?;
    let mut bits = factory::parse(&reply).map_err(fail(name))?;
    let device =
        tables::device_info(major, minor).ok_or(SetupError::UnknownDevice { major, minor })?;
    let strip = |v: Vec<u8>| v.get(4..).map(<[u8]>::to_vec);
    let factory_values = bits
        .remove(&factory::SUBTAG_VALUES)
        .and_then(strip)
        .ok_or(SetupError::NoFactoryValues)?;
    let factory_data = bits.remove(&factory::SUBTAG_DATA).and_then(strip);
    build(device, rom, factory_values, factory_data)
}

/// The pure part of [`read`].
///
/// # Errors
/// [`SetupError`] for an unsupported type or a missing/broken base program.
pub fn build<E>(
    device: &'static DeviceInfo,
    rom: RomInfo,
    factory_values: Vec<u8>,
    factory_data: Option<Vec<u8>>,
) -> Result<Setup, SetupError<E>> {
    let kind = device.kind;
    let tuning = tuning(kind).ok_or(SetupError::UnsupportedType(kind))?;
    let type_info = tables::sensor_type(kind).ok_or(SetupError::UnsupportedType(kind))?;
    let (a0, a1) = PROG_SELECTORS;
    let prog = tables::capture_prog(&rom, kind, a0, a1).ok_or(SetupError::NoCaptureProg)?;
    let base_prog = chunks::split(prog).map_err(|_| SetupError::BadCaptureProg)?;
    let lines_2d = base_prog
        .iter()
        .find(|c| c.kind == LINES_2D)
        .and_then(|c| <[u8; 4]>::try_from(c.data.as_slice()).ok())
        .map(u32::from_le_bytes)
        .ok_or(SetupError::BadCaptureProg)?;
    let lines_per_frame = usize::try_from(lines_2d).map_err(|_| SetupError::BadCaptureProg)?
        * usize::from(type_info.repeat_multiplier);
    Ok(Setup {
        device,
        type_info,
        tuning,
        rom,
        base_prog,
        lines_per_frame,
        factory_values,
        factory_data,
    })
}

#[cfg(test)]
mod tests;
