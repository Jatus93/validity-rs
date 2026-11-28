//! The sensor thread: owns the sensor and runs jobs one at a time, turning scan results into
//! fprintd statuses. The sensor sits behind [`Sensor`] so the loop is testable.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use validity::prints::Digest;
use validity::scan::{Event, Hooks};
use validity::sid::Sid;

use crate::allowlist::{Allowlist, Owner};
use crate::state::State;

pub use validity::prints::{Enrolled, Verdict};

/// The sensor operations the daemon needs; errors are messages for the log.
pub trait Sensor {
    /// Enrolled finger subtypes of `sid`, each with the digest of its record.
    fn list(&mut self, sid: &Sid) -> Result<Vec<(u16, Digest)>, String>;
    /// Deletes `sid`'s finger `subtype`, or all its fingers; returns how many.
    fn delete(&mut self, sid: &Sid, subtype: Option<u16>) -> Result<usize, String>;
    /// One identify scan judged for `sid`.
    fn verify(&mut self, sid: &Sid, hooks: &mut dyn Hooks) -> Result<Verdict, String>;
    /// Drops the connection to the sensor (before sleep); the next job reopens it.
    fn close(&mut self);
    /// Enrolls `subtype` for `sid`, replacing an older enrollment of that finger.
    fn enroll(
        &mut self,
        sid: &Sid,
        subtype: u16,
        hooks: &mut dyn Hooks,
    ) -> Result<Enrolled, String>;
}

/// A D-Bus signal for the device object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// `VerifyFingerSelected`.
    FingerSelected(String),
    /// `VerifyStatus(result, done)`.
    Verify(&'static str, bool),
    /// `EnrollStatus(result, done)`.
    Enroll(&'static str, bool),
}

/// Replies go back over async channels so D-Bus handlers can await them.
pub type Reply<T> = async_channel::Sender<Result<T, String>>;

/// Work for the sensor thread.
pub enum Job {
    /// `ListEnrolledFingers`.
    List(Owner, Reply<Vec<u16>>),
    /// `DeleteEnrolledFinger(s)`.
    Delete(Owner, Option<u16>, Reply<usize>),
    /// `VerifyStart`: `finger` restricts the match; `None` = any.
    Verify {
        owner: Owner,
        finger: Option<u16>,
        cancel: Arc<AtomicBool>,
    },
    /// Close the sensor (the system is about to sleep).
    Close(Reply<()>),
    /// `EnrollStart`.
    Enroll {
        owner: Owner,
        subtype: u16,
        cancel: Arc<AtomicBool>,
    },
}

/// Hooks for one action: cancellation from the flag, progress as signals.
struct ActionHooks<'a> {
    cancel: &'a AtomicBool,
    emit: &'a dyn Fn(Signal),
    enrolling: bool,
}

impl Hooks for ActionHooks<'_> {
    fn cancelled(&mut self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn event(&mut self, event: Event) {
        let signal = match (event, self.enrolling) {
            (Event::PlaceFinger, _) => return,
            (Event::EnrollProgress(_), _) => Signal::Enroll("enroll-stage-passed", false),
            (Event::Retry(why), true) => {
                eprintln!("enroll: retrying ({why})");
                Signal::Enroll("enroll-retry-scan", false)
            }
            (Event::Retry(why), false) => {
                eprintln!("verify: retrying ({why})");
                Signal::Verify("verify-retry-scan", false)
            }
        };
        (self.emit)(signal);
    }

    fn pause(&mut self) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// The verify status for a verdict; `None` when cancelled (fprintd sends nothing then).
pub fn verify_status(
    verdict: &Result<Verdict, String>,
    finger: Option<u16>,
) -> Option<&'static str> {
    match verdict {
        Ok(Verdict::Match(subtype, _)) if finger.is_none_or(|f| f == *subtype) => {
            Some("verify-match")
        }
        Ok(Verdict::Match(..) | Verdict::NoMatch) => Some("verify-no-match"),
        Ok(Verdict::Cancelled) => None,
        Err(_) => Some("verify-unknown-error"),
    }
}

/// The final enroll status; `None` when cancelled.
pub fn enroll_status(result: &Result<Enrolled, String>) -> Option<&'static str> {
    match result {
        Ok(Enrolled::Done(_)) => Some("enroll-completed"),
        Ok(Enrolled::Cancelled) => None,
        Err(_) => Some("enroll-failed"),
    }
}

/// Runs jobs until the sender side is dropped. `allowlist` decides which matches count; this
/// thread is its only user.
pub fn run(
    sensor: &mut dyn Sensor,
    allowlist: &mut Allowlist,
    jobs: &mpsc::Receiver<Job>,
    state: &Mutex<State>,
    emit: &dyn Fn(Signal),
) {
    for job in jobs {
        match job {
            Job::List(owner, reply) => {
                let _ = reply.send_blocking(list(sensor, allowlist, &owner));
            }
            Job::Delete(owner, finger, reply) => {
                let _ = reply.send_blocking(delete(sensor, allowlist, &owner, finger));
            }
            Job::Close(reply) => {
                sensor.close();
                let _ = reply.send_blocking(Ok(()));
            }
            Job::Verify {
                owner,
                finger,
                cancel,
            } => verify(sensor, allowlist, &owner, finger, &cancel, state, emit),
            Job::Enroll {
                owner,
                subtype,
                cancel,
            } => enroll(sensor, allowlist, &owner, subtype, &cancel, state, emit),
        }
    }
}

/// The fingers `owner` has both on the sensor and in the allowlist: a print only on the
/// sensor can't verify, so it isn't offered (re-enrolling it fixes that).
fn list(sensor: &mut dyn Sensor, allowlist: &Allowlist, owner: &Owner) -> Result<Vec<u16>, String> {
    let fingers = sensor.list(&owner.sid())?;
    Ok(fingers
        .into_iter()
        .filter(|(subtype, digest)| allowlist.allows(owner, *subtype, digest))
        .map(|(subtype, _)| subtype)
        .collect())
}

/// Deletes `owner`'s finger `subtype` (or all): from the allowlist first, so a failure there
/// leaves the prints in place rather than a print that still verifies.
fn delete(
    sensor: &mut dyn Sensor,
    allowlist: &mut Allowlist,
    owner: &Owner,
    subtype: Option<u16>,
) -> Result<usize, String> {
    allowlist
        .remove(owner.uid, subtype)
        .map_err(|e| format!("allowlist: {e}"))?;
    sensor.delete(&owner.sid(), subtype)
}

/// A match on a print the allowlist doesn't hold for `owner` becomes no match.
fn vouch(verdict: Verdict, allowlist: &Allowlist, owner: &Owner) -> Verdict {
    match verdict {
        Verdict::Match(subtype, digest) if !allowlist.allows(owner, subtype, &digest) => {
            eprintln!("verify: matched a print validityd did not enroll; refused");
            Verdict::NoMatch
        }
        v => v,
    }
}

/// Records a completed enrollment in the allowlist; failing that, the enrollment failed (the
/// print is on the sensor but would never verify).
fn remember(
    result: Result<Enrolled, String>,
    allowlist: &mut Allowlist,
    owner: &Owner,
    subtype: u16,
) -> Result<Enrolled, String> {
    if let Ok(Enrolled::Done(digest)) = &result {
        allowlist
            .insert(owner, subtype, *digest)
            .map_err(|e| format!("allowlist: {e}"))?;
    }
    result
}

/// `VerifyStart`'s scan, then its final status.
fn verify(
    sensor: &mut dyn Sensor,
    allowlist: &Allowlist,
    owner: &Owner,
    finger: Option<u16>,
    cancel: &Arc<AtomicBool>,
    state: &Mutex<State>,
    emit: &dyn Fn(Signal),
) {
    let name = finger
        .and_then(crate::names::name)
        .unwrap_or(crate::names::ANY);
    emit(Signal::FingerSelected(name.into()));
    let mut hooks = ActionHooks {
        cancel,
        emit,
        enrolling: false,
    };
    let verdict = sensor
        .verify(&owner.sid(), &mut hooks)
        .map(|v| vouch(v, allowlist, owner));
    if let Err(e) = &verdict {
        eprintln!("verify: {e}");
    }
    let last = verify_status(&verdict, finger).map(|s| Signal::Verify(s, true));
    finish(
        state,
        cancel,
        last,
        Signal::Verify("verify-unknown-error", true),
        emit,
    );
}

/// `EnrollStart`'s scans, then its final status.
fn enroll(
    sensor: &mut dyn Sensor,
    allowlist: &mut Allowlist,
    owner: &Owner,
    subtype: u16,
    cancel: &Arc<AtomicBool>,
    state: &Mutex<State>,
    emit: &dyn Fn(Signal),
) {
    let mut hooks = ActionHooks {
        cancel,
        emit,
        enrolling: true,
    };
    let result = sensor.enroll(&owner.sid(), subtype, &mut hooks);
    let result = remember(result, allowlist, owner, subtype);
    if let Err(e) = &result {
        eprintln!("enroll: {e}");
    }
    let last = enroll_status(&result).map(|s| Signal::Enroll(s, true));
    finish(
        state,
        cancel,
        last,
        Signal::Enroll("enroll-failed", true),
        emit,
    );
}

/// Ends an action: marks it finished *before* the final signal, so a client that reacts by
/// starting the next action is not refused as busy. A client cancel sends nothing (as
/// fprintd); a suspend interruption sends `interrupted` so the client isn't left waiting.
fn finish(
    state: &Mutex<State>,
    cancel: &Arc<AtomicBool>,
    last: Option<Signal>,
    interrupted: Signal,
    emit: &dyn Fn(Signal),
) {
    let was_interrupted = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .finished(cancel);
    if was_interrupted {
        emit(interrupted);
    } else if let (Some(signal), false) = (last, cancel.load(Ordering::SeqCst)) {
        emit(signal);
    }
}

#[cfg(test)]
mod tests;
