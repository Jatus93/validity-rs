//! Read-only M2 check: reads the pairing partition, opens the TLS channel with it and asks
//! for ROM info over TLS. Never writes, resets or pairs; prints no key material.

use std::process::ExitCode;

use rand_core::OsRng;
use validity::flash::{self, pairing};
use validity::probe::RomInfo;
use validity::tls::keys::psk_keys;
use validity::tls::session::Session;
use validity::transport::{Transport, UsbTransport};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-tls-check: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dmi(field: &str) -> Result<String, String> {
    let path = format!("/sys/class/dmi/id/{field}");
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_owned())
        .map_err(|e| format!("{path}: {e} (product_serial needs root)"))
}

fn run() -> Result<(), String> {
    let psk = psk_keys(&dmi("product_name")?, &dmi("product_serial")?)
        .map_err(|e| format!("DMI: {e:?}"))?;
    let mut usb = UsbTransport::open().map_err(|e| e.to_string())?;
    let command = flash::read_command(flash::TLS_PARTITION, 0, flash::TLS_FLASH_SIZE);
    let reply = usb.cmd(&command).map_err(|e| e.to_string())?;
    let image = flash::parse_read_reply(&reply).map_err(|e| format!("read_flash: {e:?}"))?;
    println!("pairing partition: read {} bytes", image.len());
    let pairing = pairing::parse(image, &psk, &pairing::firmware_key())
        .map_err(|e| format!("pairing: {e:?}"))?;
    println!(
        "pairing: ok (cert {} bytes, sensor key signed by firmware)",
        pairing.identity.cert.len()
    );
    let mut session = Session::open(usb, OsRng, &pairing.identity, &pairing.sensor_key)
        .map_err(|e| format!("TLS handshake: {e:?}"))?;
    println!("TLS handshake: ok");
    let reply = session
        .cmd(&[0x01])
        .map_err(|e| format!("TLS cmd: {e:?}"))?;
    let rom = RomInfo::parse(&reply).map_err(|e| format!("rom info over TLS: {e:?}"))?;
    println!("ROM info over TLS: {rom:?}");
    Ok(())
}
