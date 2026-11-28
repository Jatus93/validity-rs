//! M5: enrolls one finger for the invoking user. **Writes** the template to the on-chip
//! database (and creates the `StgWindsor` storage and the user record when missing).
//!
//! `validity-enroll FINGER` with an fprintd name such as `right-index-finger`.
//!
//! Development only: validityd verifies only prints it enrolled itself (its allowlist), so a
//! print stored here never unlocks `sudo` or the session; use `fprintd-enroll` for that.

mod common;

use std::process::ExitCode;
use std::time::Duration;

use validity::db::{self, STORAGE_NAME};
use validity::scan::enroll::enroll;
use validity::sid::Sid;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-enroll: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let usage = || {
        format!(
            "usage: validity-enroll FINGER   (one of {})",
            common::FINGERS.join(", ")
        )
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [finger] = args.as_slice() else {
        return Err(usage());
    };
    let index = common::FINGERS
        .iter()
        .position(|f| f == finger)
        .ok_or_else(usage)?;
    let subtype = u16::try_from(index + 1).map_err(|_| usage())?;
    let sid = Sid::for_uid(common::invoking_uid()?);
    let (mut session, setup, calib) = common::open_for_scanning()?;
    if db::user_storage(&mut session, STORAGE_NAME)
        .map_err(|e| format!("{e:?}"))?
        .is_none()
    {
        let id = db::create_storage(&mut session).map_err(|e| format!("create storage: {e:?}"))?;
        println!("created {STORAGE_NAME} storage (record {id})");
    }
    println!("enrolling {finger} for {sid}; touch the sensor repeatedly until done");
    let mut hooks = common::CliHooks::new(Duration::from_secs(120));
    let record = enroll(&mut session, &setup, &calib, &sid, subtype, &mut hooks)
        .map_err(|e| format!("enroll: {e:?}"))?;
    println!("enrolled: finger record {record}");
    Ok(())
}
