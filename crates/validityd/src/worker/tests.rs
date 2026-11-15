use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use validity::scan::{Event, Hooks};
use validity::sid::Sid;

use super::{Enrolled, Job, Sensor, Signal, Verdict, enroll_status, run, verify_status};
use crate::state::{Claim, Kind, State};

struct Fake {
    verdict: Verdict,
    retries: usize,
    closed: usize,
    /// State to interrupt mid-verify, as a suspend would.
    suspend: Option<Arc<Mutex<State>>>,
}

fn fake(verdict: Verdict) -> Fake {
    Fake {
        verdict,
        retries: 0,
        closed: 0,
        suspend: None,
    }
}

impl Sensor for Fake {
    fn list(&mut self, _: &Sid) -> Result<Vec<u16>, String> {
        Ok(vec![2])
    }
    fn delete(&mut self, _: &Sid, f: Option<u16>) -> Result<usize, String> {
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
            Enrolled::Done
        })
    }
}

fn run_jobs(sensor: &mut Fake, jobs: Vec<Job>, state: &Mutex<State>) -> Vec<Signal> {
    let signals = RefCell::new(vec![]);
    let (tx, rx) = mpsc::channel();
    for j in jobs {
        tx.send(j).unwrap();
    }
    drop(tx);
    run(sensor, &rx, state, &|s| signals.borrow_mut().push(s));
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
        true,
    )
    .unwrap();
    let flag = s.start(":1.1", Kind::Verify).unwrap();
    (Mutex::new(s), flag)
}

#[test]
fn statuses_follow_fprintd_semantics() {
    assert_eq!(
        verify_status(&Ok(Verdict::Match(2)), None),
        Some("verify-match")
    );
    assert_eq!(
        verify_status(&Ok(Verdict::Match(2)), Some(2)),
        Some("verify-match")
    );
    assert_eq!(
        verify_status(&Ok(Verdict::Match(2)), Some(7)),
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
        ..fake(Verdict::Match(2))
    };
    let sid = Sid::for_uid(1000);
    let signals = run_jobs(
        &mut sensor,
        vec![Job::Verify {
            sid,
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
        sid: Sid::for_uid(1000),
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
        sid: Sid::for_uid(1000),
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
    let jobs = vec![
        Job::List(Sid::for_uid(1), ltx),
        Job::Delete(Sid::for_uid(1), None, dtx),
    ];
    run_jobs(&mut fake(Verdict::NoMatch), jobs, &state);
    assert_eq!(lrx.recv_blocking().unwrap(), Ok(vec![2]));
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
        sid: Sid::for_uid(1000),
        finger: None,
        cancel,
    };
    let signals = run_jobs(&mut sensor, vec![job], &state);
    assert_eq!(
        signals.last(),
        Some(&Signal::Verify("verify-unknown-error", true))
    );
}
