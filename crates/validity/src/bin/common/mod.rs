//! Shared by the CLI tools: opening the sensor (via [`validity::host`], printing each step),
//! console progress for scans, finger names and the invoking uid.

pub use validity::host::Paired;

fn print(line: &str) {
    println!("{line}");
}

/// Opens the channel without the start-up sequence (the read-only checks).
#[allow(dead_code)] // not every binary uses every helper
pub fn open_paired() -> Result<Paired, String> {
    open_paired_with(false)
}

/// Opens the channel; with `init`, sends the start-up sequence first.
#[allow(dead_code)]
pub fn open_paired_with(init: bool) -> Result<Paired, String> {
    validity::host::open(init, &mut print).map_err(|e| e.to_string())
}

/// Opens the sensor ready to scan.
#[allow(dead_code)]
pub fn open_for_scanning() -> Result<(Paired, validity::capture::setup::Setup, Vec<u8>), String> {
    let s = validity::host::open_scanner(&mut print).map_err(|e| e.to_string())?;
    Ok((s.session, s.setup, s.calib))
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
