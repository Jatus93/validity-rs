//! [`Sensor`] over the real USB sensor: opened lazily, reopened after a USB/TLS failure.

use validity::command::ImageChannel;
use validity::db::{self, DbError, STORAGE_NAME};
use validity::host::{self, Scanner};
use validity::scan::{self, Hooks, ScanError};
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

fn storage<C: ImageChannel>(ch: &mut C) -> Result<Option<u16>, DbError<C::Error>> {
    Ok(db::user_storage(ch, STORAGE_NAME)?.map(|s| s.dbid))
}

/// A user's record id and `(record, subtype)` of each finger.
type Enrollment = (u16, Vec<(u16, u16)>);

/// The user's enrollment; `None` if not enrolled.
fn user<C: ImageChannel>(ch: &mut C, sid: &Sid) -> Result<Option<Enrollment>, DbError<C::Error>> {
    let Some(stg) = storage(ch)? else {
        return Ok(None);
    };
    Ok(db::lookup_user(ch, stg, sid)?.map(|u| {
        (
            u.dbid,
            u.fingers.iter().map(|f| (f.dbid, f.subtype)).collect(),
        )
    }))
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

    /// Runs `f` on the open scanner; a fatal error closes it.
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
        self.with(
            true,
            |s| {
                Ok(user(&mut s.session, sid)?
                    .map(|(_, f)| f.into_iter().map(|(_, t)| t).collect())
                    .unwrap_or_default())
            },
            fatal_db,
        )
    }

    fn delete(&mut self, sid: &Sid, subtype: Option<u16>) -> Result<usize, String> {
        self.with(
            false,
            |s| {
                let Some((user_id, fingers)) = user(&mut s.session, sid)? else {
                    return Ok(0);
                };
                let doomed: Vec<u16> = fingers
                    .iter()
                    .filter(|(_, t)| subtype.is_none_or(|w| w == *t))
                    .map(|(r, _)| *r)
                    .collect();
                for &record in &doomed {
                    db::delete(&mut s.session, record)?;
                }
                if doomed.len() == fingers.len() {
                    db::delete(&mut s.session, user_id)?; // no fingers left: drop the user too
                }
                Ok(doomed.len())
            },
            fatal_db,
        )
    }

    fn close(&mut self) {
        self.scanner = None; // closes the USB handle; python-validity re-inits on resume too
    }

    fn verify(&mut self, sid: &Sid, hooks: &mut dyn Hooks) -> Result<Verdict, String> {
        self.with(
            true,
            |s| {
                let found = match scan::identify::identify(
                    &mut s.session,
                    &s.setup,
                    &s.calib,
                    &mut &mut *hooks,
                ) {
                    Ok(m) => m,
                    Err(ScanError::NotRecognized) => return Ok(Verdict::NoMatch),
                    Err(ScanError::Cancelled) => return Ok(Verdict::Cancelled),
                    Err(e) => return Err(e),
                };
                // The sensor matches against everyone; only this user's fingers count.
                let mine =
                    user(&mut s.session, sid)?.is_some_and(|(id, _)| u32::from(id) == found.user);
                Ok(if mine {
                    Verdict::Match(found.subtype)
                } else {
                    Verdict::NoMatch
                })
            },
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
                if storage(&mut s.session)?.is_none() {
                    db::create_storage(&mut s.session)?;
                }
                let old: Vec<u16> = user(&mut s.session, sid)?
                    .map(|(_, f)| {
                        f.into_iter()
                            .filter(|(_, t)| *t == subtype)
                            .map(|(r, _)| r)
                            .collect()
                    })
                    .unwrap_or_default();
                match scan::enroll::enroll(
                    &mut s.session,
                    &s.setup,
                    &s.calib,
                    sid,
                    subtype,
                    &mut &mut *hooks,
                ) {
                    Ok(_) => {}
                    Err(ScanError::Cancelled) => return Ok(Enrolled::Cancelled),
                    Err(e) => return Err(e),
                }
                for record in old {
                    db::delete(&mut s.session, record)?; // re-enrolling replaces the old print
                }
                Ok(Enrolled::Done)
            },
            fatal_scan,
        )
    }
}
