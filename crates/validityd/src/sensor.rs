//! [`Sensor`] over the real USB sensor: opened lazily, reopened after a USB/TLS failure.

use validity::db::DbError;
use validity::host::{self, Scanner};
use validity::prints;
use validity::scan::{Hooks, ScanError};
use validity::sid::Sid;

use crate::worker::{Enrolled, Sensor, Verdict};

/// The USB sensor.
#[derive(Default)]
pub struct UsbSensor {
    scanner: Option<Scanner>,
}

/// Whether an error means the channel is dead (reopen on the next job).
fn fatal_db<E>(e: &DbError<E>) -> bool {
    matches!(e, DbError::Channel(_))
}

fn fatal_scan<E>(e: &ScanError<E>) -> bool {
    matches!(
        e,
        ScanError::Channel(_) | ScanError::Db(DbError::Channel(_))
    )
}

impl UsbSensor {
    fn scanner(&mut self) -> Result<&mut Scanner, String> {
        if self.scanner.is_none() {
            let scanner =
                host::open_scanner(&mut |line| eprintln!("{line}")).map_err(|e| e.to_string())?;
            self.scanner = Some(scanner);
        }
        self.scanner
            .as_mut()
            .ok_or_else(|| "sensor not open".into())
    }

    /// Runs `f` on the open scanner; a fatal error closes it. With `retry`, a fatal error on
    /// a connection opened earlier (stale after resume or a USB reset) reopens it and runs `f`
    /// once more; only for operations that change nothing on the sensor.
    fn with<T, E: std::fmt::Debug>(
        &mut self,
        retry: bool,
        mut f: impl FnMut(&mut Scanner) -> Result<T, E>,
        fatal: impl Fn(&E) -> bool,
    ) -> Result<T, String> {
        let was_open = self.scanner.is_some();
        let mut result = f(self.scanner()?);
        if let Err(e) = &result
            && fatal(e)
        {
            self.scanner = None;
            if retry && was_open {
                eprintln!("validityd: sensor connection lost ({e:?}); reopening");
                result = f(self.scanner()?);
            }
        }
        result.map_err(|e| format!("{e:?}"))
    }
}

impl Sensor for UsbSensor {
    fn list(&mut self, sid: &Sid) -> Result<Vec<u16>, String> {
        self.with(true, |s| prints::fingers(&mut s.session, sid), fatal_db)
    }

    fn delete(&mut self, sid: &Sid, subtype: Option<u16>) -> Result<usize, String> {
        self.with(
            false,
            |s| prints::delete(&mut s.session, sid, subtype),
            fatal_db,
        )
    }

    fn close(&mut self) {
        self.scanner = None; // closes the USB handle; python-validity re-inits on resume too
    }

    fn verify(&mut self, sid: &Sid, hooks: &mut dyn Hooks) -> Result<Verdict, String> {
        self.with(
            true,
            |s| prints::verify(&mut s.session, &s.setup, &s.calib, sid, &mut &mut *hooks),
            fatal_scan,
        )
    }

    fn enroll(
        &mut self,
        sid: &Sid,
        subtype: u16,
        hooks: &mut dyn Hooks,
    ) -> Result<Enrolled, String> {
        self.with(
            false,
            |s| {
                prints::enroll(
                    &mut s.session,
                    &s.setup,
                    &s.calib,
                    sid,
                    subtype,
                    &mut &mut *hooks,
                )
            },
            fatal_scan,
        )
    }
}
