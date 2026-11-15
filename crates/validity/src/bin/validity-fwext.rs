//! M3a: uploads the firmware extension to a paired sensor that has none.
//!
//! `validity-fwext FILE` is a dry run (read-only: firmware info and partition size).
//! `validity-fwext --write FILE` writes partition 2 and the signature, then reboots the sensor.

mod common;

use std::process::ExitCode;
use std::time::UNIX_EPOCH;

use validity::fwext::{self, Image, Plan};
use validity::probe::FwInfo;
use validity::sensor;

/// The file python-validity expects for `06cb:009a` (from Lenovo `nz3gf07w.exe`).
const EXPECTED_NAME: &str = "6_07f_lenovo_mis_qm.xpfwext";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-fwext: {e}");
            ExitCode::FAILURE
        }
    }
}

fn args() -> Result<(bool, String), String> {
    let usage = || format!("usage: validity-fwext [--write] PATH/{EXPECTED_NAME}");
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let write = args.first().is_some_and(|a| a == "--write");
    if write {
        args.remove(0);
    }
    match args.as_slice() {
        [path] if path.ends_with(EXPECTED_NAME) => Ok((write, path.clone())),
        [path] => Err(format!(
            "{path}: expected a file named {EXPECTED_NAME}\n{}",
            usage()
        )),
        _ => Err(usage()),
    }
}

fn describe(info: &FwInfo) -> String {
    let built = UNIX_EPOCH + std::time::Duration::from_secs(info.build_time.into());
    format!(
        "{}.{} built {built:?}, {} modules",
        info.major,
        info.minor,
        info.modules.len()
    )
}

fn run() -> Result<(), String> {
    let (write, path) = args()?;
    let file = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let image = Image::parse(&file).map_err(|e| format!("{path}: {e:?}"))?;
    println!(
        "image: {} bytes + {}-byte signature",
        image.body.len(),
        image.signature.len()
    );
    let mut session = common::open_paired()?;
    let plan = if write {
        fwext::upload(&mut session, &image)
    } else {
        fwext::check(&mut session, &image)
    }
    .map_err(|e| format!("fwext: {e:?}"))?;
    match plan {
        Plan::Uploaded(info) => {
            println!("firmware: {} — rebooting the sensor", describe(&info));
            // The sensor resets right away, so the reply may never arrive; that is fine.
            let _ = session.cmd(&sensor::REBOOT);
            println!("done; wait a few seconds, then run validity-probe");
        }
        Plan::AlreadyLoaded(info) => println!("firmware already loaded: {}", describe(&info)),
        Plan::Upload { partition_size } => println!(
            "no firmware; image fits partition 2 ({partition_size:#x} bytes). Re-run with --write to upload."
        ),
    }
    Ok(())
}
