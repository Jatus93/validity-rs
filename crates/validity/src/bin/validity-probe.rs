//! Read-only probe: opens the `06cb:009a` sensor and prints ROM, flash and firmware info.
//! Sends only `01`, `3e` and `43 02`; never writes, resets or pairs.

use std::process::ExitCode;

use validity::init::{self, InitError};
use validity::probe::{self, ProbeError, Report};
use validity::transport::{TransportError, UsbTransport};

fn main() -> ExitCode {
    match UsbTransport::open()
        .map_err(ProbeError::Transport)
        .and_then(|mut t| {
            init::settle(&mut t).map_err(|e| match e {
                InitError::Transport(e) => ProbeError::Transport(e),
                InitError::Command(name, e) => ProbeError::Command(name, e),
            })?;
            probe::probe(&mut t)
        }) {
        Ok(report) => {
            print_report(&report);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("validity-probe: {}", describe(&e));
            ExitCode::FAILURE
        }
    }
}

fn describe(e: &ProbeError) -> String {
    match e {
        ProbeError::Transport(TransportError::Open(io)) => format!(
            "{io}\n  hint: the device node is root-only; run with sudo, or install the udev rule \
             from packaging/ (see README)"
        ),
        ProbeError::Transport(t) => t.to_string(),
        ProbeError::Command(name, c) => format!("{name}: {c:?}"),
    }
}

fn print_report(r: &Report) {
    let rom = &r.rom;
    println!(
        "ROM: version {}.{} build {} timestamp {:#010x} product {:#04x} u1 {}",
        rom.major, rom.minor, rom.build, rom.timestamp, rom.product, rom.u1
    );
    let f = &r.flash;
    println!(
        "Flash: JEDEC {:04x}:{:04x}, {} blocks x {} bytes",
        f.jedec_id.0, f.jedec_id.1, f.blocks, f.block_size
    );
    for p in &f.partitions {
        println!(
            "  partition {} type {} access {:#06x} offset {:#010x} size {:#010x}",
            p.id, p.kind, p.access_lvl, p.offset, p.size
        );
    }
    match &r.firmware {
        None => println!("Firmware extension: not loaded"),
        Some(fw) => {
            println!(
                "Firmware extension: {}.{} built {:#010x}, {} modules",
                fw.major,
                fw.minor,
                fw.build_time,
                fw.modules.len()
            );
            for m in &fw.modules {
                println!(
                    "  module type {} subtype {} v{}.{} size {:#x}",
                    m.kind, m.subtype, m.major, m.minor, m.size
                );
            }
        }
    }
}
