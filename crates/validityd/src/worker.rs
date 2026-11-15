//! The sensor thread: owns the sensor and runs jobs one at a time, turning scan results into
//! fprintd statuses. The sensor sits behind [`Sensor`] so the loop is testable.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use validity::scan::{Event, Hooks};
use validity::sid::Sid;

use crate::state::State;

/// What a verify scan found.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Matched this user's finger with this subtype.
    Match(u16),
    /// Matched another user, or nobody.
    NoMatch,
    /// The caller stopped it.
    Cancelled,
}

/// What an enrollment ended with.
#[derive(Debug, PartialEq, Eq)]
pub enum Enrolled {
    /// Stored.
    Done,
    /// The caller stopped it.
    Cancelled,
}

/// The sensor operations the daemon needs; errors are messages for the log.
pub trait Sensor {
    /// Enrolled finger subtypes of `sid`.
    fn list(&mut self, sid: &Sid) -> Result<Vec<u16>, String>;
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
    List(Sid, Reply<Vec<u16>>),
    /// `DeleteEnrolledFinger(s)`.
    Delete(Sid, Option<u16>, Reply<usize>),
    /// `VerifyStart`: `finger` restricts the match; `None` = any.
    Verify {
        sid: Sid,
        finger: Option<u16>,
        cancel: Arc<AtomicBool>,
    },
    /// Close the sensor (the system is about to sleep).
    Close(Reply<()>),
    /// `EnrollStart`.
    Enroll {
        sid: Sid,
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
        Ok(Verdict::Match(subtype)) if finger.is_none_or(|f| f == *subtype) => Some("verify-match"),
        Ok(Verdict::Match(_) | Verdict::NoMatch) => Some("verify-no-match"),
        Ok(Verdict::Cancelled) => None,
        Err(_) => Some("verify-unknown-error"),
    }
}

/// The final enroll status; `None` when cancelled.
pub fn enroll_status(result: &Result<Enrolled, String>) -> Option<&'static str> {
    match result {
        Ok(Enrolled::Done) => Some("enroll-completed"),
        Ok(Enrolled::Cancelled) => None,
        Err(_) => Some("enroll-failed"),
    }
}

/// Runs jobs until the sender side is dropped.
pub fn run(
    sensor: &mut dyn Sensor,
    jobs: &mpsc::Receiver<Job>,
    state: &Mutex<State>,
    emit: &dyn Fn(Signal),
) {
    for job in jobs {
        match job {
            Job::List(sid, reply) => {
                let _ = reply.send_blocking(sensor.list(&sid));
            }
            Job::Delete(sid, finger, reply) => {
                let _ = reply.send_blocking(sensor.delete(&sid, finger));
            }
            Job::Close(reply) => {
                sensor.close();
                let _ = reply.send_blocking(Ok(()));
            }
            Job::Verify {
                sid,
                finger,
                cancel,
            } => {
                emit(Signal::FingerSelected(
                    finger
                        .and_then(crate::names::name)
                        .unwrap_or(crate::names::ANY)
                        .into(),
                ));
                let mut hooks = ActionHooks {
                    cancel: &cancel,
                    emit,
                    enrolling: false,
                };
                let verdict = sensor.verify(&sid, &mut hooks);
                if let Err(e) = &verdict {
                    eprintln!("verify: {e}");
                }
                finish(
                    state,
                    &cancel,
                    verify_status(&verdict, finger).map(|s| Signal::Verify(s, true)),
                    Signal::Verify("verify-unknown-error", true),
                    emit,
                );
            }
            Job::Enroll {
                sid,
                subtype,
                cancel,
            } => {
                let mut hooks = ActionHooks {
                    cancel: &cancel,
                    emit,
                    enrolling: true,
                };
                let result = sensor.enroll(&sid, subtype, &mut hooks);
                if let Err(e) = &result {
                    eprintln!("enroll: {e}");
                }
                finish(
                    state,
                    &cancel,
                    enroll_status(&result).map(|s| Signal::Enroll(s, true)),
                    Signal::Enroll("enroll-failed", true),
                    emit,
                );
            }
        }
    }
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
