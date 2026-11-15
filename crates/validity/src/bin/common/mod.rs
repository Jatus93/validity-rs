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

/// Where `validity-calibrate --write` saves the host calibration data.
#[allow(dead_code)]
pub const CALIB_FILE: &str = "/var/lib/validity-rs/calib-data.bin";

/// Opens the channel with init, reads the sensor setup and the host calibration data,
/// refusing a file that doesn't match the clean slate in flash.
#[allow(dead_code)]
pub fn open_for_scanning() -> Result<(Paired, validity::capture::setup::Setup, Vec<u8>), String> {
    use validity::calibration;
    let mut session = open_paired_with(true)?;
    let setup =
        validity::capture::setup::read(&mut session).map_err(|e| format!("setup: {e:?}"))?;
    let stored = calibration::stored_clean_slate(&mut session)
        .map_err(|e| format!("partition 6: {e:?}"))?
        .ok_or("no clean slate in flash: run validity-calibrate --write")?;
    let file = std::fs::read(CALIB_FILE).map_err(|e| format!("{CALIB_FILE}: {e}"))?;
    let data = calibration::host_data(&file, &stored)
        .ok_or(format!(
            "{CALIB_FILE} does not match the flash: run validity-calibrate --write"
        ))?
        .to_vec();
    Ok((session, setup, data))
}

/// Prints progress; gives up waiting for a finger after `timeout`.
#[allow(dead_code)]
pub struct CliHooks {
    pub deadline: std::time::Instant,
}

#[allow(dead_code)]
impl CliHooks {
    pub fn new(timeout: std::time::Duration) -> Self {
        Self {
            deadline: std::time::Instant::now() + timeout,
        }
    }
}

impl validity::scan::Hooks for CliHooks {
    fn cancelled(&mut self) -> bool {
        std::time::Instant::now() > self.deadline
    }
    fn event(&mut self, event: validity::scan::Event) {
        use validity::scan::Event;
        match event {
            Event::PlaceFinger => println!("touch the sensor"),
            Event::EnrollProgress(_) => println!("image accepted; lift and touch again"),
            Event::Retry(why) => println!("retrying ({why})"),
        }
    }
    fn pause(&mut self) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// fprintd finger names, in sensor subtype order (1 = right thumb).
#[allow(dead_code)]
pub const FINGERS: [&str; 10] = [
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
];

/// The invoking user's uid: `SUDO_UID` under sudo, else the real uid from `/proc/self/status`.
#[allow(dead_code)]
pub fn invoking_uid() -> Result<u32, String> {
    if let Ok(uid) = std::env::var("SUDO_UID") {
        return uid.parse().map_err(|_| format!("SUDO_UID={uid}"));
    }
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "cannot read uid".into())
}
