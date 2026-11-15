//! Read-only M2 check: reads the pairing partition, opens the TLS channel with it and asks
//! for ROM info over TLS. Never writes, resets or pairs; prints no key material.

mod common;

use std::process::ExitCode;

use validity::probe::RomInfo;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-tls-check: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut session = common::open_paired()?;
    let reply = session
        .cmd(&[0x01])
        .map_err(|e| format!("TLS cmd: {e:?}"))?;
    let rom = RomInfo::parse(&reply).map_err(|e| format!("rom info over TLS: {e:?}"))?;
    println!("ROM info over TLS: {rom:?}");
    Ok(())
}
