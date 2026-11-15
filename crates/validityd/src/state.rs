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

/// Device state.
#[derive(Debug, Default)]
pub struct State {
    claim: Option<Claim>,
    action: Option<(Kind, Arc<AtomicBool>)>,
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

    /// `VerifyStart`/`EnrollStart`: returns the cancel flag for the worker.
    pub fn start(&mut self, sender: &str, kind: Kind) -> Result<Arc<AtomicBool>, Refusal> {
        self.holder(sender)?;
        if self.action.is_some() {
            return Err(Refusal::AlreadyInUse);
        }
        let flag = Arc::new(AtomicBool::new(false));
        self.action = Some((kind, Arc::clone(&flag)));
        Ok(flag)
    }

    /// `VerifyStop`/`EnrollStop`.
    pub fn stop(&mut self, sender: &str, kind: Kind) -> Result<(), Refusal> {
        self.holder(sender)?;
        match &self.action {
            Some((k, _)) if *k == kind => {
                self.cancel();
                Ok(())
            }
            _ => Err(Refusal::NoActionInProgress),
        }
    }

    /// Whether an action is running.
    pub fn busy(&self) -> bool {
        self.action.is_some()
    }

    /// The worker finished the action owning `flag` (a stale finish is ignored).
    pub fn finished(&mut self, flag: &Arc<AtomicBool>) {
        if self
            .action
            .as_ref()
            .is_some_and(|(_, f)| Arc::ptr_eq(f, flag))
        {
            self.action = None;
        }
    }

    fn cancel(&mut self) {
        if let Some((_, flag)) = self.action.take() {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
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
