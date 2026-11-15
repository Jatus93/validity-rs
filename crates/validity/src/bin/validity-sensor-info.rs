//! Read-only M4 check: identifies the sensor model, picks its base capture program and reads
//! the factory calibration bits (`75`, `01`, `6f` over TLS). Never writes or captures.

mod common;

use std::process::ExitCode;

use validity::capture::setup;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-sensor-info: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut session = common::open_paired()?;
    let s = setup::read(&mut session).map_err(|e| format!("setup: {e:?}"))?;
    println!(
        "sensor: {} (major {:#06x}, type {:#06x})",
        s.device.name, s.device.major, s.device.kind
    );
    println!("tuning: {:?}", s.tuning);
    println!(
        "geometry: {} lines/frame x {} bytes/line, line width {}, {} lines per calibration data",
        s.lines_per_frame,
        s.type_info.bytes_per_line,
        s.type_info.line_width,
        s.type_info.lines_per_calibration_data
    );
    let kinds: Vec<String> = s
        .base_prog
        .iter()
        .map(|c| format!("{:#04x}/{}", c.kind, c.data.len()))
        .collect();
    println!(
        "base capture program: {} chunks [{}]",
        kinds.len(),
        kinds.join(" ")
    );
    println!(
        "factory values: {} bytes; factory data: {}",
        s.factory_values.len(),
        s.factory_data
            .as_ref()
            .map_or("none".into(), |d| format!("{} bytes", d.len()))
    );
    Ok(())
}
