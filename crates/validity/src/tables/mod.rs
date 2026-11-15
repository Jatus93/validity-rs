//! Lookup tables from python-validity (`hw_tables.py`, `generated_tables.py`), generated into
//! `generated.rs` by `tools/gen_tables.py`, plus the reference's lookup rules.

mod generated;

use crate::probe::RomInfo;

/// Wildcard in [`CaptureProg`] fields.
const ANY: u16 = 0xffff;

/// A sensor model (`hw_tables.DeviceInfo`).
#[derive(Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// `identify_sensor` major.
    pub major: u16,
    /// Sensor type, the key into [`SensorTypeInfo`].
    pub kind: u16,
    /// Version matched against the `identify_sensor` minor.
    pub version: u8,
    /// Mask applied to `version` before matching.
    pub version_mask: u8,
    /// Model name.
    pub name: &'static str,
}

/// Per-type capture geometry (`table_types.SensorTypeInfo`).
#[derive(Debug, PartialEq, Eq)]
pub struct SensorTypeInfo {
    /// Sensor type.
    pub sensor_type: u16,
    /// Bytes per captured line.
    pub bytes_per_line: u16,
    /// Repeat multiplier for timeslot tables.
    pub repeat_multiplier: u8,
    /// Lines per calibration data set.
    pub lines_per_calibration_data: u16,
    /// Line width.
    pub line_width: u16,
    /// Calibration blob.
    pub calibration_blob: &'static [u8],
}

/// A base capture program (`table_types.SensorCaptureProg`); `0xffff` fields match anything.
#[derive(Debug, PartialEq, Eq)]
pub struct CaptureProg {
    /// ROM major.
    pub major: u16,
    /// ROM minor.
    pub minor: u16,
    /// ROM build.
    pub build: u16,
    /// ROM `u1`.
    pub u1: u16,
    /// Sensor type.
    pub dev_type: u16,
    /// Unknown selector (python-validity passes `0x18`).
    pub a0: u16,
    /// Unknown selector (python-validity passes `0x19`).
    pub a1: u16,
    /// The program, its blobs concatenated.
    pub blob: &'static [u8],
}

/// `dev_info_lookup`: an exact version match wins; otherwise the **last** entry where either
/// side's version is 0.
#[must_use]
pub fn device_info(major: u16, version: u16) -> Option<&'static DeviceInfo> {
    let mut fuzzy = None;
    for info in generated::DEVICE_INFO.iter().filter(|i| i.major == major) {
        let masked = u16::from(info.version & info.version_mask);
        if version == 0 || masked == 0 {
            fuzzy = Some(info);
        } else if version == masked {
            return Some(info);
        }
    }
    fuzzy
}

/// `SensorTypeInfo.get_by_type`: the first entry for `sensor_type`.
#[must_use]
pub fn sensor_type(sensor_type: u16) -> Option<&'static SensorTypeInfo> {
    generated::SENSOR_TYPES
        .iter()
        .find(|t| t.sensor_type == sensor_type)
}

/// `SensorCaptureProg.get`: among entries whose major, type, `a0` and `a1` match (or are
/// wildcards), the first with the highest ROM-version score; a score of 0 never matches.
#[must_use]
pub fn capture_prog(rom: &RomInfo, sensor_type: u16, a0: u16, a1: u16) -> Option<&'static [u8]> {
    let fits = |want: u16, have: u16| want == ANY || want == have;
    let mut best = (0, None);
    for prog in &generated::CAPTURE_PROGS {
        if !(fits(prog.major, rom.major.into())
            && fits(prog.dev_type, sensor_type)
            && fits(prog.a0, a0)
            && fits(prog.a1, a1))
        {
            continue;
        }
        let score = score(prog, rom);
        if score > best.0 {
            best = (score, Some(prog.blob));
        }
    }
    best.1
}

/// python-validity's `metric`: 2 bits per field, 2 = exact, 1 = wildcard, 0 = other.
fn score(prog: &CaptureProg, rom: &RomInfo) -> u32 {
    let fuzzy = |want: u16, have: u32| match want {
        _ if u32::from(want) == have => 2,
        ANY => 1,
        _ => 0,
    };
    [
        fuzzy(prog.major, rom.major.into()),
        fuzzy(prog.minor, rom.minor.into()),
        fuzzy(prog.build, rom.build),
        fuzzy(prog.u1, rom.u1.into()),
    ]
    .into_iter()
    .fold(0, |acc, f| (acc << 2) | f)
}

#[cfg(test)]
mod tests;
