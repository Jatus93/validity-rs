use std::cell::RefCell;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use validity::prints::Digest;
use validity::scan::{Event, Hooks};
use validity::sid::Sid;

use super::{Enrolled, Job, Sensor, Signal, Verdict, enroll_status, run, verify_status};
use crate::allowlist::tests::Scratch;
use crate::allowlist::{Allowlist, Owner};
use crate::state::{Claim, Kind, State};

/// The digest of the one print validityd enrolled (finger 2 of uid 1000, "u").
const ENROLLED: Digest = [0x11; 32];
/// A print that reached the sensor some other way.
const PLANTED: Digest = [0x66; 32];

/// The claimed user of [`claimed_state`].
fn owner() -> Owner {
    Owner {
        uid: 1000,
        username: "u".into(),
    }
}

/// An allowlist holding only [`ENROLLED`], in a scratch directory.
fn allowlist(dir: &Scratch) -> Allowlist {
    let mut list = Allowlist::load(dir.file());
    list.insert(&owner(), 2, ENROLLED).unwrap();
    list
}

struct Fake {
    verdict: Verdict,
    retries: usize,
    closed: usize,
    /// Calls to `delete`.
    deletes: usize,
    /// What `enroll` stores.
    enrolls: Digest,
    /// State to interrupt mid-verify, as a suspend would.
    suspend: Option<Arc<Mutex<State>>>,
}

fn fake(verdict: Verdict) -> Fake {
    Fake {
        verdict,
        retries: 0,
        closed: 0,
        deletes: 0,
        enrolls: ENROLLED,
        suspend: None,
    }
}

impl Sensor for Fake {
    fn list(&mut self, _: &Sid) -> Result<Vec<(u16, Digest)>, String> {
        Ok(vec![(2, self.enrolls), (3, PLANTED)])
    }
    fn delete(&mut self, _: &Sid, f: Option<u16>) -> Result<usize, String> {
        self.deletes += 1;
        Ok(if f.is_some() { 1 } else { 3 })
    }
    fn close(&mut self) {
        self.closed += 1;
    }
    fn verify(&mut self, _: &Sid, hooks: &mut dyn Hooks) -> Result<Verdict, String> {
        if let Some(state) = &self.suspend {
            state.lock().unwrap().interrupt();
            return Ok(if hooks.cancelled() {
                Verdict::Cancelled
            } else {
                Verdict::NoMatch
            });
        }
        for _ in 0..self.retries {
            hooks.event(Event::Retry("scan problem".into()));
        }
        Ok(std::mem::replace(&mut self.verdict, Verdict::NoMatch))
    }
    fn enroll(&mut self, _: &Sid, _: u16, hooks: &mut dyn Hooks) -> Result<Enrolled, String> {
        hooks.event(Event::PlaceFinger);
        hooks.event(Event::EnrollProgress(vec![]));
        hooks.event(Event::EnrollProgress(vec![]));
        Ok(if hooks.cancelled() {
            Enrolled::Cancelled
        } else {
            Enrolled::Done(self.enrolls)
        })
    }
}

/// Runs `jobs` with [`allowlist`].
fn run_jobs(sensor: &mut Fake, jobs: Vec<Job>, state: &Mutex<State>) -> Vec<Signal> {
    let dir = Scratch::new();
    run_with(sensor, &mut allowlist(&dir), jobs, state)
}

/// Runs `jobs` against `sensor` with the given allowlist; returns the signals emitted.
fn run_with(
    sensor: &mut Fake,
    list: &mut Allowlist,
    jobs: Vec<Job>,
    state: &Mutex<State>,
) -> Vec<Signal> {
    let signals = RefCell::new(vec![]);
    let (tx, rx) = mpsc::channel();
    for j in jobs {
        tx.send(j).unwrap();
    }
    drop(tx);
    run(sensor, list, &rx, state, &|s| signals.borrow_mut().push(s));
    signals.into_inner()
}

fn claimed_state() -> (Mutex<State>, Arc<AtomicBool>) {
    let mut s = State::default();
    s.claim(
        Claim {
            sender: ":1.1".into(),
            username: "u".into(),
            uid: 1000,
        },
        None,
    )
    .unwrap();
    let flag = s.start(":1.1", Kind::Verify).unwrap();
    (Mutex::new(s), flag)
}

#[test]
fn statuses_follow_fprintd_semantics() {
    assert_eq!(
        verify_status(&Ok(Verdict::Match(2, ENROLLED)), None),
        Some("verify-match")
    );
    assert_eq!(
        verify_status(&Ok(Verdict::Match(2, ENROLLED)), Some(2)),
        Some("verify-match")
    );
    assert_eq!(
        verify_status(&Ok(Verdict::Match(2, ENROLLED)), Some(7)),
        Some("verify-no-match")
    );
    assert_eq!(
        verify_status(&Ok(Verdict::NoMatch), None),
        Some("verify-no-match")
    );
    assert_eq!(verify_status(&Ok(Verdict::Cancelled), None), None);
    assert_eq!(
        verify_status(&Err("usb".into()), None),
        Some("verify-unknown-error")
    );
    assert_eq!(enroll_status(&Err("x".into())), Some("enroll-failed"));
}

#[test]
fn verify_selects_the_finger_reports_retries_then_the_verdict_and_frees_the_device() {
    let (state, cancel) = claimed_state();
    let mut sensor = Fake {
        retries: 1,
        ..fake(Verdict::Match(2, ENROLLED))
    };
    let signals = run_jobs(
        &mut sensor,
        vec![Job::Verify {
            owner: owner(),
            finger: None,
            cancel,
        }],
        &state,
    );
    assert_eq!(
        signals,
        [
            Signal::FingerSelected("any".into()),
            Signal::Verify("verify-retry-scan", false),
            Signal::Verify("verify-match", true)
        ]
    );
    assert!(!state.lock().unwrap().busy());
}

#[test]
fn cancelled_actions_send_no_final_status() {
    let (state, cancel) = claimed_state();
    cancel.store(true, Ordering::SeqCst);
    let mut sensor = fake(Verdict::NoMatch);
    let job = Job::Enroll {
        owner: owner(),
        subtype: 2,
        cancel,
    };
    let signals = run_jobs(&mut sensor, vec![job], &state);
    assert_eq!(
        signals,
        [
            Signal::Enroll("enroll-stage-passed", false),
            Signal::Enroll("enroll-stage-passed", false)
        ]
    );
}

#[test]
fn enroll_reports_stages_then_completion() {
    let (state, cancel) = claimed_state();
    let mut sensor = fake(Verdict::NoMatch);
    let job = Job::Enroll {
        owner: owner(),
        subtype: 2,
        cancel,
    };
    let signals = run_jobs(&mut sensor, vec![job], &state);
    assert_eq!(
        signals.last(),
        Some(&Signal::Enroll("enroll-completed", true))
    );
    assert_eq!(signals.len(), 3);
}

#[test]
fn list_and_delete_reply_on_their_channels() {
    let state = Mutex::new(State::default());
    let (ltx, lrx) = async_channel::bounded(1);
    let (dtx, drx) = async_channel::bounded(1);
    let jobs = vec![Job::List(owner(), ltx), Job::Delete(owner(), None, dtx)];
    run_jobs(&mut fake(Verdict::NoMatch), jobs, &state);
    assert_eq!(
        lrx.recv_blocking().unwrap(),
        Ok(vec![2]),
        "3 is not on the allowlist"
    );
    assert_eq!(drx.recv_blocking().unwrap(), Ok(3));
}

#[test]
fn close_job_closes_the_sensor_and_replies() {
    let state = Mutex::new(State::default());
    let (tx, rx) = async_channel::bounded(1);
    let mut sensor = fake(Verdict::NoMatch);
    run_jobs(&mut sensor, vec![Job::Close(tx)], &state);
    assert_eq!(sensor.closed, 1);
    assert_eq!(rx.recv_blocking().unwrap(), Ok(()));
}

#[test]
fn a_verify_interrupted_by_suspend_ends_with_an_error_status() {
    let (state, cancel) = claimed_state();
    let state = Arc::new(state);
    let mut sensor = Fake {
        suspend: Some(Arc::clone(&state)),
        ..fake(Verdict::NoMatch)
    };
    let job = Job::Verify {
        owner: owner(),
        finger: None,
        cancel,
    };
    let signals = run_jobs(&mut sensor, vec![job], &state);
    assert_eq!(
        signals.last(),
        Some(&Signal::Verify("verify-unknown-error", true))
    );
}

/// A verify job for any finger of [`owner`].
fn verify_job(cancel: Arc<AtomicBool>) -> Job {
    Job::Verify {
        owner: owner(),
        finger: None,
        cancel,
    }
}

#[test]
fn a_match_on_a_print_validityd_did_not_enroll_is_no_match() {
    let (state, cancel) = claimed_state();
    let signals = run_jobs(
        &mut fake(Verdict::Match(2, PLANTED)),
        vec![verify_job(cancel)],
        &state,
    );
    assert_eq!(
        signals.last(),
        Some(&Signal::Verify("verify-no-match", true))
    );
}

#[test]
fn an_enrolled_print_verifies_and_a_deleted_one_no_longer_does() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.file());
    let (state, cancel) = claimed_state();
    state.lock().unwrap().finished(&cancel);
    let mut sensor = Fake {
        enrolls: PLANTED,
        ..fake(Verdict::Match(3, PLANTED))
    };
    let enroll = state.lock().unwrap().start(":1.1", Kind::Enroll).unwrap();
    let job = Job::Enroll {
        owner: owner(),
        subtype: 3,
        cancel: enroll,
    };
    run_with(&mut sensor, &mut list, vec![job], &state);
    let verify = state.lock().unwrap().start(":1.1", Kind::Verify).unwrap();
    let signals = run_with(&mut sensor, &mut list, vec![verify_job(verify)], &state);
    assert_eq!(signals.last(), Some(&Signal::Verify("verify-match", true)));

    let (tx, rx) = async_channel::bounded(1);
    run_with(
        &mut sensor,
        &mut list,
        vec![Job::Delete(owner(), Some(3), tx)],
        &state,
    );
    assert!(rx.recv_blocking().unwrap().is_ok());
    sensor.verdict = Verdict::Match(3, PLANTED);
    let verify = state.lock().unwrap().start(":1.1", Kind::Verify).unwrap();
    let signals = run_with(&mut sensor, &mut list, vec![verify_job(verify)], &state);
    assert_eq!(
        signals.last(),
        Some(&Signal::Verify("verify-no-match", true))
    );
}

#[test]
fn an_enrollment_that_cannot_be_remembered_fails() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.0.join("missing-dir/allowlist"));
    let (state, cancel) = claimed_state();
    let job = Job::Enroll {
        owner: owner(),
        subtype: 2,
        cancel,
    };
    let signals = run_with(&mut fake(Verdict::NoMatch), &mut list, vec![job], &state);
    assert_eq!(signals.last(), Some(&Signal::Enroll("enroll-failed", true)));
    assert!(!state.lock().unwrap().busy());
}

#[test]
fn a_delete_the_allowlist_cannot_record_leaves_the_sensor_alone() {
    let dir = Scratch::new();
    let mut list = allowlist(&dir);
    fs::remove_dir_all(&dir.0).unwrap(); // the save now fails
    let (tx, rx) = async_channel::bounded(1);
    let mut sensor = fake(Verdict::NoMatch);
    let state = Mutex::new(State::default());
    run_with(
        &mut sensor,
        &mut list,
        vec![Job::Delete(owner(), None, tx)],
        &state,
    );
    assert!(rx.recv_blocking().unwrap().is_err());
    assert_eq!(sensor.deletes, 0);
    assert!(
        list.allows(&owner(), 2, &ENROLLED),
        "still consistent with the sensor"
    );
}

#[test]
fn a_finger_whose_print_was_replaced_outside_validityd_is_not_listed() {
    let dir = Scratch::new();
    let mut sensor = fake(Verdict::NoMatch);
    sensor.enrolls = PLANTED; // finger 2 now holds a record validityd didn't enroll
    let (tx, rx) = async_channel::bounded(1);
    let state = Mutex::new(State::default());
    run_with(
        &mut sensor,
        &mut allowlist(&dir),
        vec![Job::List(owner(), tx)],
        &state,
    );
    assert_eq!(rx.recv_blocking().unwrap(), Ok(vec![]));
}
