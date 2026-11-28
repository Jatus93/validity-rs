//! Who holds the device and what it is doing: fprintd's claim/action rules, kept free of
//! D-Bus and the sensor so they can be tested.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::allowlist::Owner;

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

impl Claim {
    /// Whose prints the claim is for.
    pub fn owner(&self) -> Owner {
        Owner {
            uid: self.uid,
            username: self.username.clone(),
        }
    }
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
    /// `Claim`. `gone` is a holder's bus name the caller found disconnected; a claim still
    /// held by that name is dropped first, like fprintd does when a client vanishes. Any
    /// other claim refuses: it may be newer than that check.
    pub fn claim(&mut self, claim: Claim, gone: Option<&str>) -> Result<(), Refusal> {
        if let Some(held) = &self.claim
            && gone != Some(held.sender.as_str())
        {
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

    /// Bus name `sender` left the bus: if it held the claim, release it as `Release` would
    /// (cancelling its scan) so the device isn't stuck until the next `Claim`. Returns whether
    /// it did.
    pub fn vanished(&mut self, sender: &str) -> bool {
        self.release(sender).is_ok()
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
        s.claim(claim(":1.1"), None).unwrap();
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
        s.claim(claim(":1.1"), None).unwrap();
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
        s.claim(claim(":1.1"), None).unwrap();
        assert_eq!(s.claim(claim(":1.2"), None), Err(Refusal::AlreadyInUse));
        s.claim(claim(":1.2"), Some(":1.1")).unwrap();
        assert_eq!(s.claimed().unwrap().sender, ":1.2");
    }

    #[test]
    fn a_holder_found_gone_is_replaced_once_not_its_successor() {
        let mut s = State::default();
        s.claim(claim(":1.1"), None).unwrap();
        let running = s.start(":1.1", Kind::Verify).unwrap();
        // :1.2 and :1.3 both saw :1.1 disconnected; :1.2 gets there first.
        s.claim(claim(":1.2"), Some(":1.1")).unwrap();
        assert!(
            running.load(Ordering::SeqCst),
            "the vanished client's scan is cancelled"
        );
        let next = s.start(":1.2", Kind::Verify).unwrap();
        assert_eq!(
            s.claim(claim(":1.3"), Some(":1.1")),
            Err(Refusal::AlreadyInUse)
        );
        assert_eq!(s.claimed().unwrap().sender, ":1.2");
        assert!(!next.load(Ordering::SeqCst), ":1.2's scan keeps running");
    }

    #[test]
    fn only_the_holder_starts_stops_and_releases() {
        let mut s = State::default();
        assert_eq!(
            s.start(":1.1", Kind::Verify).err(),
            Some(Refusal::ClaimDevice)
        );
        s.claim(claim(":1.1"), None).unwrap();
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
    fn a_vanished_holder_loses_its_claim_and_its_scan() {
        let mut s = State::default();
        s.claim(claim(":1.1"), None).unwrap();
        let scan = s.start(":1.1", Kind::Verify).unwrap();
        assert!(!s.vanished(":1.2"), "someone else leaving changes nothing");
        assert!(!scan.load(Ordering::SeqCst));
        assert!(s.vanished(":1.1"));
        assert!(scan.load(Ordering::SeqCst), "its scan is cancelled");
        assert!(s.claimed().is_none());
        s.claim(claim(":1.2"), None).unwrap();
        assert!(!s.vanished(":1.1"), "a second notice is a no-op");
        assert_eq!(s.claimed().unwrap().sender, ":1.2");
    }

    #[test]
    fn release_cancels_and_stale_finish_is_ignored() {
        let mut s = State::default();
        s.claim(claim(":1.1"), None).unwrap();
        let old = s.start(":1.1", Kind::Enroll).unwrap();
        s.release(":1.1").unwrap();
        assert!(old.load(Ordering::SeqCst));
        s.claim(claim(":1.1"), None).unwrap();
        let new = s.start(":1.1", Kind::Verify).unwrap();
        s.finished(&old);
        assert!(s.busy());
        s.finished(&new);
        assert!(!s.busy());
    }
}
