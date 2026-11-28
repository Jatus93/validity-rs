//! Opening the real sensor on this machine: DMI-bound PSK, USB, the pairing partition, the
//! TLS handshake and, for scanning, the start-up sequence, sensor setup and host calibration
//! data. Shared by the CLI tools and the daemon; the only module that reads `/sys` and
//! `/var/lib`.

use std::fmt;

use rand_core::OsRng;

use crate::calibration;
use crate::capture::setup::{self, Setup};
use crate::flash::{self, pairing};
use crate::tls::keys::psk_keys;
use crate::tls::session::Session;
use crate::transport::{Transport, UsbTransport};

/// An open TLS channel to the USB sensor.
pub type Paired = Session<UsbTransport, OsRng>;

/// Where `validity-calibrate --write` saves the host calibration data.
pub const CALIB_FILE: &str = "/var/lib/validity-rs/calib-data.bin";

/// Why the sensor could not be opened; the message says which step failed.
#[derive(Debug)]
pub struct HostError(pub String);

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostError {}

fn err(msg: impl Into<String>) -> HostError {
    HostError(msg.into())
}

fn dmi(field: &str) -> Result<String, HostError> {
    let path = format!("/sys/class/dmi/id/{field}");
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_owned())
        .map_err(|e| err(format!("{path}: {e} (product_serial needs root)")))
}

/// Opens the channel, reporting each step to `log`. With `init`, first sends the start-up
/// sequence ([`crate::init::send_init`]), which capture needs.
///
/// # Errors
/// [`HostError`] naming the failed step.
pub fn open(init: bool, log: &mut dyn FnMut(&str)) -> Result<Paired, HostError> {
    let psk = psk_keys(&dmi("product_name")?, &dmi("product_serial")?)
        .map_err(|e| err(format!("DMI: {e:?}")))?;
    let mut usb = UsbTransport::open().map_err(|e| err(e.to_string()))?;
    crate::init::settle(&mut usb).map_err(|e| err(format!("settle: {e:?}")))?;
    if init {
        let fw = crate::init::send_init(&mut usb).map_err(|e| err(format!("init: {e:?}")))?;
        log(&format!(
            "init: ok (firmware {})",
            if fw { "loaded" } else { "not loaded" }
        ));
    }
    let command = flash::read_command(flash::TLS_PARTITION, 0, flash::TLS_FLASH_SIZE);
    let reply = usb.cmd(&command).map_err(|e| err(e.to_string()))?;
    let image = flash::parse_read_reply(&reply).map_err(|e| err(format!("read_flash: {e:?}")))?;
    log(&format!("pairing partition: read {} bytes", image.len()));
    let pairing = pairing::parse(image, &psk, &pairing::firmware_key())
        .map_err(|e| err(format!("pairing: {e:?}")))?;
    log(&format!(
        "pairing: ok (cert {} bytes, sensor key signed by firmware)",
        pairing.identity.cert.len()
    ));
    let session = Session::open(usb, OsRng, &pairing.identity, &pairing.sensor_key)
        .map_err(|e| err(format!("TLS handshake: {e:?}")))?;
    log("TLS handshake: ok");
    Ok(session)
}

/// A sensor ready to scan.
pub struct Scanner {
    /// The channel.
    pub session: Paired,
    /// Sensor setup.
    pub setup: Setup,
    /// Host calibration data matching the clean slate in flash.
    pub calib: Vec<u8>,
}

/// Opens the channel with init, reads the setup and the host calibration data from
/// [`CALIB_FILE`], refusing a file that doesn't match the clean slate in flash.
///
/// # Errors
/// [`HostError`] naming the failed step.
pub fn open_scanner(log: &mut dyn FnMut(&str)) -> Result<Scanner, HostError> {
    let mut session = open(true, log)?;
    let setup = setup::read(&mut session).map_err(|e| err(format!("setup: {e:?}")))?;
    let stored = calibration::stored_clean_slate(&mut session)
        .map_err(|e| err(format!("partition 6: {e:?}")))?
        .ok_or_else(|| err("no clean slate in flash: run validity-calibrate --write"))?;
    let file = std::fs::read(CALIB_FILE).map_err(|e| err(format!("{CALIB_FILE}: {e}")))?;
    let calib = calibration::host_data(&file, &stored)
        .ok_or_else(|| {
            err(format!(
                "{CALIB_FILE} does not match the flash: run validity-calibrate --write"
            ))
        })?
        .to_vec();
    Ok(Scanner {
        session,
        setup,
        calib,
    })
}
