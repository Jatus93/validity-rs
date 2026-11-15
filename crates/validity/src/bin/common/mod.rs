//! Shared by the CLI checks: open the TLS channel with the pairing stored in the sensor.
//! Read-only: DMI, one `read_flash` of the pairing partition, then the handshake.

use rand_core::OsRng;
use validity::flash::{self, pairing};
use validity::tls::keys::psk_keys;
use validity::tls::session::Session;
use validity::transport::{Transport, UsbTransport};

/// Opens the channel without the start-up sequence (the read-only checks).
#[allow(dead_code)] // not every binary uses both
pub fn open_paired() -> Result<Paired, String> {
    open_paired_with(false)
}

pub type Paired = Session<UsbTransport, OsRng>;

fn dmi(field: &str) -> Result<String, String> {
    let path = format!("/sys/class/dmi/id/{field}");
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_owned())
        .map_err(|e| format!("{path}: {e} (product_serial needs root)"))
}

/// Opens the channel. With `init`, first sends python-validity's start-up sequence
/// ([`validity::init::send_init`]), which capture needs.
#[allow(dead_code)]
pub fn open_paired_with(init: bool) -> Result<Paired, String> {
    let psk = psk_keys(&dmi("product_name")?, &dmi("product_serial")?)
        .map_err(|e| format!("DMI: {e:?}"))?;
    let mut usb = UsbTransport::open().map_err(|e| e.to_string())?;
    if init {
        let fw = validity::init::send_init(&mut usb).map_err(|e| format!("init: {e:?}"))?;
        println!(
            "init: ok (firmware {})",
            if fw { "loaded" } else { "not loaded" }
        );
    }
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
    let session = Session::open(usb, OsRng, &pairing.identity, &pairing.sensor_key)
        .map_err(|e| format!("TLS handshake: {e:?}"))?;
    println!("TLS handshake: ok");
    Ok(session)
}
