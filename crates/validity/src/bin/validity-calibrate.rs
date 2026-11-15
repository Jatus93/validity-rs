//! M4: calibrates the sensor from zero.
//!
//! `validity-calibrate` is read-only: sensor setup and whether flash partition 6 holds a valid
//! clean slate. `validity-calibrate --write [FILE]` runs the blank scans (don't touch the
//! sensor), stores the clean slate in partition 6 and the calibration data in FILE
//! (default `/var/lib/validity-rs/calib-data.bin`): the clean slate's SHA-256, then the data,
//! so a later reader can tell when the file no longer matches the flash.

mod common;

use std::path::PathBuf;
use std::process::ExitCode;

use validity::calibration::{self, Calibration};
use validity::capture::setup;

const DEFAULT_FILE: &str = validity::host::CALIB_FILE;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-calibrate: {e}");
            ExitCode::FAILURE
        }
    }
}

fn args() -> Result<Option<PathBuf>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok(None),
        [w] if w == "--write" => Ok(Some(DEFAULT_FILE.into())),
        [w, file] if w == "--write" => Ok(Some(file.into())),
        _ => Err("usage: validity-calibrate [--write [FILE]]".into()),
    }
}

fn save(path: &PathBuf, cal: &Calibration) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, calibration::host_file(cal))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn run() -> Result<(), String> {
    let write = args()?;
    let mut session = common::open_paired_with(write.is_some())?;
    let s = setup::read(&mut session).map_err(|e| format!("setup: {e:?}"))?;
    println!(
        "sensor: {} (type {:#06x}), {:?}",
        s.device.name, s.device.kind, s.tuning
    );
    let stored =
        calibration::stored_clean_slate(&mut session).map_err(|e| format!("partition 6: {e:?}"))?;
    println!(
        "partition 6: {}",
        if stored.is_some() {
            "valid clean slate"
        } else {
            "no valid clean slate"
        }
    );
    let host = match (&stored, std::fs::read(validity::host::CALIB_FILE)) {
        (_, Err(_)) => "missing",
        (Some(hash), Ok(file)) if calibration::host_data(&file, hash).is_some() => "matches flash",
        _ => "stale",
    };
    println!("host calibration file: {host}");
    let Some(path) = write else {
        println!("read-only; re-run with --write to calibrate (keep fingers off the sensor)");
        return Ok(());
    };
    println!(
        "calibrating: {} scans + clean slate; don't touch the sensor",
        s.tuning.calibration_iterations
    );
    let cal = calibration::run(&mut session, &s).map_err(|e| format!("calibration: {e:?}"))?;
    println!(
        "calibration data: {} bytes; clean slate: {} bytes",
        cal.data.len(),
        cal.clean_slate.len()
    );
    let persisted = calibration::persist(&mut session, &cal.clean_slate)
        .map_err(|e| format!("persist: {e:?}"))?;
    println!("partition 6: {persisted:?}");
    save(&path, &cal)?;
    println!("saved {}", path.display());
    Ok(())
}
