//! Who holds the device and what it is doing: fprintd's claim/action rules, kept free of
//! D-Bus and the sensor so they can be tested.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A running verify or enroll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `VerifyStart`.
    Verify,
    /// `EnrollStart`.
    Enroll,
}

/// The client holding the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Unique bus name of the claiming connection.
    pub sender: String,
    /// User the device was claimed for.
    pub username: String,
    /// That user's uid.
    pub uid: u32,
}

/// A rule violation, mapped to the fprintd error of the same name.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Claimed by someone else, or an action is already running.
    AlreadyInUse,
    /// The caller has not claimed the device.
    ClaimDevice,
    /// Nothing to stop.
    NoActionInProgress,
}

/// A started action. After the worker finishes it stays until the client's `*Stop`, as in
/// fprintd, whose clients always stop after a `done` status.
#[derive(Debug)]
struct Action {
    kind: Kind,
    cancel: Arc<AtomicBool>,
    done: bool,
    /// Cancelled by a suspend rather than by the client.
    interrupted: bool,
}

/// Device state.
#[derive(Debug, Default)]
pub struct State {
    claim: Option<Claim>,
    action: Option<Action>,
}

impl State {
    /// `Claim`. A claim whose connection is gone (`holder_alive` false) is dropped first,
    /// like fprintd does when a client vanishes.
    pub fn claim(&mut self, claim: Claim, holder_alive: bool) -> Result<(), Refusal> {
        if self.claim.is_some() && holder_alive {
            return Err(Refusal::AlreadyInUse);
        }
        self.cancel();
        self.claim = Some(claim);
        Ok(())
    }

    /// Current claim.
    pub fn claimed(&self) -> Option<&Claim> {
        self.claim.as_ref()
    }

    /// The claim, if `sender` holds it.
    pub fn holder(&self, sender: &str) -> Result<&Claim, Refusal> {
        self.claim
            .as_ref()
            .filter(|c| c.sender == sender)
            .ok_or(Refusal::ClaimDevice)
    }

    /// `Release`: cancels any running action.
    pub fn release(&mut self, sender: &str) -> Result<(), Refusal> {
        self.holder(sender)?;
        self.cancel();
        self.claim = None;
        Ok(())
    }

    /// `VerifyStart`/`EnrollStart`: returns the cancel flag for the worker. A finished but
    /// unstopped action is replaced; a running one refuses.
    pub fn start(&mut self, sender: &str, kind: Kind) -> Result<Arc<AtomicBool>, Refusal> {
        self.holder(sender)?;
        if self.busy() {
            return Err(Refusal::AlreadyInUse);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.action = Some(Action {
            kind,
            cancel: Arc::clone(&cancel),
            done: false,
            interrupted: false,
        });
        Ok(cancel)
    }

    /// `VerifyStop`/`EnrollStop`.
    pub fn stop(&mut self, sender: &str, kind: Kind) -> Result<(), Refusal> {
        self.holder(sender)?;
        match &self.action {
            Some(a) if a.kind == kind => {
                self.cancel();
                Ok(())
            }
            _ => Err(Refusal::NoActionInProgress),
        }
    }

    /// Whether an action is running on the sensor.
    pub fn busy(&self) -> bool {
        self.action.as_ref().is_some_and(|a| !a.done)
    }

    /// The worker finished the action owning `flag` (a stale finish is ignored); returns
    /// whether a suspend interrupted it.
    pub fn finished(&mut self, flag: &Arc<AtomicBool>) -> bool {
        match self
            .action
            .as_mut()
            .filter(|a| Arc::ptr_eq(&a.cancel, flag))
        {
            Some(a) => {
                a.done = true;
                a.interrupted
            }
            None => false,
        }
    }

    /// The system is about to sleep: stop a running action; the claim stays.
    pub fn interrupt(&mut self) {
        if let Some(a) = self.action.as_mut().filter(|a| !a.done) {
            a.interrupted = true;
            a.cancel.store(true, Ordering::SeqCst);
        }
    }

    fn cancel(&mut self) {
        if let Some(a) = self.action.take() {
            a.cancel.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn suspend_interrupts_a_running_action_but_keeps_the_claim() {
        let mut s = State::default();
        s.claim(claim(":1.1"), true).unwrap();
        let flag = s.start(":1.1", Kind::Verify).unwrap();
        s.interrupt();
        assert!(flag.load(Ordering::SeqCst));
        assert!(s.finished(&flag), "the worker learns it was interrupted");
        assert_eq!(s.claimed().unwrap().sender, ":1.1");
        s.stop(":1.1", Kind::Verify).unwrap();
        let plain = s.start(":1.1", Kind::Verify).unwrap();
        assert!(!s.finished(&plain));
    }

    #[test]
    fn a_finished_action_is_stopped_normally_and_does_not_block_the_next() {
        let mut s = State::default();
        s.claim(claim(":1.1"), true).unwrap();
        let flag = s.start(":1.1", Kind::Verify).unwrap();
        s.finished(&flag);
        assert!(!s.busy());
        // fprintd clients always call VerifyStop after a `done` status.
        s.stop(":1.1", Kind::Verify).unwrap();
        assert_eq!(
            s.stop(":1.1", Kind::Verify),
            Err(Refusal::NoActionInProgress)
        );
        // ...and some start the next scan without stopping first.
        let next = s.start(":1.1", Kind::Verify).unwrap();
        s.finished(&next);
        s.start(":1.1", Kind::Enroll).unwrap();
        assert!(s.busy());
    }

    use std::sync::atomic::Ordering;

    use super::{Claim, Kind, Refusal, State};

    fn claim(sender: &str) -> Claim {
        Claim {
            sender: sender.into(),
            username: "gianm".into(),
            uid: 1000,
        }
    }

    #[test]
    fn one_claim_at_a_time_unless_the_holder_is_gone() {
        let mut s = State::default();
        s.claim(claim(":1.1"), true).unwrap();
        assert_eq!(s.claim(claim(":1.2"), true), Err(Refusal::AlreadyInUse));
        s.claim(claim(":1.2"), false).unwrap();
        assert_eq!(s.claimed().unwrap().sender, ":1.2");
    }

    #[test]
    fn only_the_holder_starts_stops_and_releases() {
        let mut s = State::default();
        assert_eq!(
            s.start(":1.1", Kind::Verify).err(),
            Some(Refusal::ClaimDevice)
        );
        s.claim(claim(":1.1"), true).unwrap();
        assert_eq!(s.release(":1.9"), Err(Refusal::ClaimDevice));
        let flag = s.start(":1.1", Kind::Verify).unwrap();
        assert_eq!(
            s.start(":1.1", Kind::Enroll).err(),
            Some(Refusal::AlreadyInUse)
        );
        assert_eq!(
            s.stop(":1.1", Kind::Enroll),
            Err(Refusal::NoActionInProgress)
        );
        s.stop(":1.1", Kind::Verify).unwrap();
        assert!(flag.load(Ordering::SeqCst));
        assert!(!s.busy());
    }

    #[test]
    fn release_cancels_and_stale_finish_is_ignored() {
        let mut s = State::default();
        s.claim(claim(":1.1"), true).unwrap();
        let old = s.start(":1.1", Kind::Enroll).unwrap();
        s.release(":1.1").unwrap();
        assert!(old.load(Ordering::SeqCst));
        s.claim(claim(":1.1"), true).unwrap();
        let new = s.start(":1.1", Kind::Verify).unwrap();
        s.finished(&old);
        assert!(s.busy());
        s.finished(&new);
        assert!(!s.busy());
    }
}
