//! The `net.reactivated.Fprint.Device` object (`/net/reactivated/Fprint/Device/0`) and the
//! `Manager` that lists it, following fprintd's interface contract.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};

use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::ObjectPath;

use crate::allowlist::Owner;
use crate::auth::{self, Action};
use crate::error::FprintError;
use crate::names;
use crate::state::{Claim, Kind, State};
use crate::worker::{Job, Reply};

/// Object path of the only device.
pub const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
/// Object path of the manager.
pub const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
/// Stages fprintd clients show. The sensor itself decides when a template is complete (9-12
/// touches on the T580), so this is the most observed; a shorter enrollment just ends early.
const ENROLL_STAGES: i32 = 12;

/// `net.reactivated.Fprint.Manager`.
pub struct Manager;

#[allow(clippy::unused_self)] // zbus methods and properties take &self
#[zbus::interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    /// `GetDevices`.
    #[zbus(name = "GetDevices")]
    fn get_devices(&self) -> Vec<ObjectPath<'static>> {
        vec![ObjectPath::from_static_str_unchecked(DEVICE_PATH)]
    }

    /// `GetDefaultDevice`.
    #[zbus(name = "GetDefaultDevice")]
    fn get_default_device(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(DEVICE_PATH)
    }
}

/// `net.reactivated.Fprint.Device`.
pub struct Device {
    state: Arc<Mutex<State>>,
    jobs: mpsc::SyncSender<Job>,
    /// Last known enrolled fingers per uid, served while the sensor is busy scanning.
    cache: Mutex<HashMap<u32, Vec<u16>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn sender(header: &Header<'_>) -> Result<String, FprintError> {
    header
        .sender()
        .map(ToString::to_string)
        .ok_or_else(|| FprintError::Internal("no sender".into()))
}

/// Whether bus name `name` is still connected (assumed so if the bus can't say).
async fn connected(conn: &zbus::Connection, name: &str) -> Result<bool, FprintError> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    let name =
        zbus::names::BusName::try_from(name).map_err(|e| FprintError::Internal(e.to_string()))?;
    Ok(dbus.name_has_owner(name).await.unwrap_or(true))
}

/// One journal line per D-Bus call: method, caller, outcome (fprintd's error name if refused).
fn call_line(call: &str, sender: &str, error: Option<&FprintError>) -> String {
    let Some(e) = error else {
        return format!("{call} from {sender}: ok");
    };
    let (name, detail) = match e {
        FprintError::ZBus(z) => ("ZBus", z.to_string()),
        FprintError::PermissionDenied(m) => ("PermissionDenied", m.clone()),
        FprintError::AlreadyInUse(m) => ("AlreadyInUse", m.clone()),
        FprintError::Internal(m) => ("Internal", m.clone()),
        FprintError::NoEnrolledPrints(m) => ("NoEnrolledPrints", m.clone()),
        FprintError::ClaimDevice(m) => ("ClaimDevice", m.clone()),
        FprintError::InvalidFingername(m) => ("InvalidFingername", m.clone()),
        FprintError::NoActionInProgress(m) => ("NoActionInProgress", m.clone()),
        FprintError::PrintsNotDeleted(m) => ("PrintsNotDeleted", m.clone()),
    };
    format!("{call} from {sender}: refused {name} ({detail})")
}

/// Queues `job` without waiting: a full queue (a client flooding requests) is refused as
/// busy, so it can't pile work up ahead of the next login's verify.
fn submit(jobs: &mpsc::SyncSender<Job>, job: Job) -> Result<(), FprintError> {
    jobs.try_send(job).map_err(|e| match e {
        mpsc::TrySendError::Full(_) => FprintError::AlreadyInUse("device busy".into()),
        mpsc::TrySendError::Disconnected(_) => FprintError::Internal("sensor thread gone".into()),
    })
}

/// `method(arg)` for the journal, with the caller's `arg` escaped (`{:?}`): it is any string
/// a bus client sends, and a raw newline in it would forge journal lines.
fn call_with(method: &str, arg: &str) -> String {
    format!("{method}({arg:?})")
}

/// Logs the call's outcome and passes the result through.
fn logged<T>(call: &str, sender: &str, result: Result<T, FprintError>) -> Result<T, FprintError> {
    eprintln!(
        "validityd: {}",
        call_line(call, sender, result.as_ref().err())
    );
    result
}

fn finger(name: &str) -> Result<u16, FprintError> {
    names::subtype(name).ok_or_else(|| FprintError::InvalidFingername(format!("{name:?}")))
}

impl Device {
    /// A device whose sensor work goes to `jobs`.
    pub fn new(state: Arc<Mutex<State>>, jobs: mpsc::SyncSender<Job>) -> Self {
        Self {
            state,
            jobs,
            cache: Mutex::default(),
        }
    }

    fn send(&self, job: Job) -> Result<(), FprintError> {
        submit(&self.jobs, job)
    }

    /// Queues a verify/enroll job for the action [`State::start`] just began; if it can't be
    /// queued, the action ends at once so the device isn't left busy with nothing running.
    fn send_action(&self, job: Job, cancel: &Arc<AtomicBool>) -> Result<(), FprintError> {
        self.send(job).inspect_err(|_| {
            lock(&self.state).finished(cancel);
        })
    }

    async fn ask<T>(&self, make: impl FnOnce(Reply<T>) -> Job) -> Result<T, FprintError> {
        let (tx, rx) = async_channel::bounded(1);
        self.send(make(tx))?;
        rx.recv()
            .await
            .map_err(|_| FprintError::Internal("sensor thread gone".into()))?
            .map_err(FprintError::Internal)
    }

    async fn fingers(&self, owner: Owner) -> Result<Vec<u16>, FprintError> {
        let uid = owner.uid;
        if lock(&self.state).busy() {
            return lock(&self.cache)
                .get(&uid)
                .cloned()
                .ok_or_else(|| FprintError::AlreadyInUse("device busy".into()));
        }
        let fingers = self.ask(|r| Job::List(owner, r)).await?;
        lock(&self.cache).insert(uid, fingers.clone());
        Ok(fingers)
    }

    async fn delete(&self, owner: Owner, subtype: Option<u16>) -> Result<usize, FprintError> {
        let uid = owner.uid;
        if lock(&self.state).busy() {
            return Err(FprintError::AlreadyInUse("device busy".into()));
        }
        lock(&self.cache).remove(&uid);
        self.ask(|r| Job::Delete(owner, subtype, r))
            .await
            .map_err(|e| FprintError::PrintsNotDeleted(format!("{e:?}")))
    }

    fn holder(&self, sender: &str) -> Result<Claim, FprintError> {
        Ok(lock(&self.state).holder(sender)?.clone())
    }
}

#[allow(clippy::unused_self, clippy::needless_pass_by_value)] // zbus passes the header by value
#[zbus::interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    /// `ListEnrolledFingers`.
    #[zbus(name = "ListEnrolledFingers")]
    async fn list_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<Vec<String>, FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let (username, uid) = auth::authorize(conn, &sender, username, Action::Verify).await?;
            let list: Vec<String> = self
                .fingers(Owner { uid, username })
                .await?
                .into_iter()
                .filter_map(names::name)
                .map(String::from)
                .collect();
            if list.is_empty() {
                Err(FprintError::NoEnrolledPrints("no fingers enrolled".into()))
            } else {
                Ok(list)
            }
        }
        .await;
        logged(&call_with("ListEnrolledFingers", username), &sender, result)
    }

    /// `DeleteEnrolledFingers` (deprecated, no claim needed).
    #[zbus(name = "DeleteEnrolledFingers")]
    async fn delete_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let (username, uid) = auth::authorize(conn, &sender, username, Action::Enroll).await?;
            self.delete(Owner { uid, username }, None).await.map(|_| ())
        }
        .await;
        logged(
            &call_with("DeleteEnrolledFingers", username),
            &sender,
            result,
        )
    }

    /// `DeleteEnrolledFingers2`: all fingers of the claimed user.
    #[zbus(name = "DeleteEnrolledFingers2")]
    async fn delete_enrolled_fingers2(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let claim = self.holder(&sender)?;
            auth::check(conn, &sender, Action::Enroll).await?;
            self.delete(claim.owner(), None).await.map(|_| ())
        }
        .await;
        logged("DeleteEnrolledFingers2", &sender, result)
    }

    /// `DeleteEnrolledFinger`: one finger of the claimed user.
    #[zbus(name = "DeleteEnrolledFinger")]
    async fn delete_enrolled_finger(
        &self,
        finger_name: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let claim = self.holder(&sender)?;
            let subtype = finger(finger_name)?;
            auth::check(conn, &sender, Action::Enroll).await?;
            match self.delete(claim.owner(), Some(subtype)).await? {
                0 => Err(FprintError::NoEnrolledPrints(format!(
                    "{finger_name} is not enrolled"
                ))),
                _ => Ok(()),
            }
        }
        .await;
        logged(
            &call_with("DeleteEnrolledFinger", finger_name),
            &sender,
            result,
        )
    }

    /// `Claim`.
    #[zbus(name = "Claim")]
    async fn claim(
        &self,
        username: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let (username, uid) = auth::authorize(conn, &sender, username, Action::Verify).await?;
            let holder = lock(&self.state).claimed().map(|c| c.sender.clone());
            let gone = match holder {
                Some(name) if !connected(conn, &name).await? => Some(name),
                _ => None,
            };
            let claim = Claim {
                sender: sender.clone(),
                username,
                uid,
            };
            lock(&self.state).claim(claim, gone.as_deref())?;
            Ok(())
        }
        .await;
        logged(&call_with("Claim", username), &sender, result)
    }

    /// `Release`.
    #[zbus(name = "Release")]
    fn release(&self, #[zbus(header)] header: Header<'_>) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = lock(&self.state)
            .release(&sender)
            .map_err(FprintError::from);
        logged("Release", &sender, result)
    }

    /// `VerifyStart`: `any` or one enrolled finger.
    #[zbus(name = "VerifyStart")]
    async fn verify_start(
        &self,
        finger_name: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let claim = self.holder(&sender)?;
            auth::check(conn, &sender, Action::Verify).await?;
            let wanted = if finger_name == names::ANY || finger_name.is_empty() {
                None
            } else {
                Some(finger(finger_name)?)
            };
            let enrolled = self.fingers(claim.owner()).await?;
            if enrolled.is_empty() || wanted.is_some_and(|w| !enrolled.contains(&w)) {
                return Err(FprintError::NoEnrolledPrints(
                    "no matching fingers enrolled".into(),
                ));
            }
            let cancel = lock(&self.state).start(&sender, Kind::Verify)?;
            self.send_action(
                Job::Verify {
                    owner: claim.owner(),
                    finger: wanted,
                    cancel: Arc::clone(&cancel),
                },
                &cancel,
            )
        }
        .await;
        logged(&call_with("VerifyStart", finger_name), &sender, result)
    }

    /// `VerifyStop`.
    #[zbus(name = "VerifyStop")]
    fn verify_stop(&self, #[zbus(header)] header: Header<'_>) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = lock(&self.state)
            .stop(&sender, Kind::Verify)
            .map_err(FprintError::from);
        logged("VerifyStop", &sender, result)
    }

    /// `EnrollStart`.
    #[zbus(name = "EnrollStart")]
    async fn enroll_start(
        &self,
        finger_name: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = async {
            let claim = self.holder(&sender)?;
            let subtype = finger(finger_name)?;
            auth::check(conn, &sender, Action::Enroll).await?;
            let cancel = lock(&self.state).start(&sender, Kind::Enroll)?;
            lock(&self.cache).remove(&claim.uid);
            self.send_action(
                Job::Enroll {
                    owner: claim.owner(),
                    subtype,
                    cancel: Arc::clone(&cancel),
                },
                &cancel,
            )
        }
        .await;
        logged(&call_with("EnrollStart", finger_name), &sender, result)
    }

    /// `EnrollStop`.
    #[zbus(name = "EnrollStop")]
    fn enroll_stop(&self, #[zbus(header)] header: Header<'_>) -> Result<(), FprintError> {
        let sender = sender(&header)?;
        let result = lock(&self.state)
            .stop(&sender, Kind::Enroll)
            .map_err(FprintError::from);
        logged("EnrollStop", &sender, result)
    }

    /// `VerifyFingerSelected`.
    #[zbus(signal, name = "VerifyFingerSelected")]
    pub async fn verify_finger_selected(
        emitter: &SignalEmitter<'_>,
        finger_name: &str,
    ) -> zbus::Result<()>;

    /// `VerifyStatus`.
    #[zbus(signal, name = "VerifyStatus")]
    pub async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    /// `EnrollStatus`.
    #[zbus(signal, name = "EnrollStatus")]
    pub async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    /// `name`.
    #[zbus(property, name = "name")]
    fn name(&self) -> String {
        "Synaptics/Validity 06cb:009a (validity-rs)".into()
    }

    /// `num-enroll-stages`.
    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        ENROLL_STAGES
    }

    /// `scan-type`.
    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> String {
        "press".into()
    }

    /// `finger-present` (not tracked).
    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        false
    }

    /// `finger-needed` (not tracked).
    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{Device, call_line, call_with, submit};
    use crate::error::FprintError;
    use crate::state::{Claim, Kind, State};
    use crate::worker::Job;

    #[test]
    fn an_action_the_queue_refuses_does_not_leave_the_device_busy() {
        let mut state = State::default();
        let claim = Claim {
            sender: ":1.1".into(),
            username: "u".into(),
            uid: 1000,
        };
        state.claim(claim.clone(), None).unwrap();
        let state = Arc::new(Mutex::new(state));
        let (tx, _rx) = std::sync::mpsc::sync_channel(0); // no room: every try_send is Full
        let device = Device::new(Arc::clone(&state), tx);
        let cancel = state.lock().unwrap().start(":1.1", Kind::Verify).unwrap();
        let job = Job::Verify {
            owner: claim.owner(),
            finger: None,
            cancel: Arc::clone(&cancel),
        };
        assert!(matches!(
            device.send_action(job, &cancel),
            Err(FprintError::AlreadyInUse(_))
        ));
        assert!(!state.lock().unwrap().busy());
    }

    #[test]
    fn a_full_queue_refuses_as_busy_instead_of_growing() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let close = || Job::Close(async_channel::bounded(1).0);
        assert!(submit(&tx, close()).is_ok());
        assert!(matches!(
            submit(&tx, close()),
            Err(FprintError::AlreadyInUse(_))
        ));
        drop(rx);
        assert!(matches!(
            submit(&tx, close()),
            Err(FprintError::Internal(_))
        ));
    }

    #[test]
    fn a_callers_argument_cannot_forge_journal_lines() {
        let forged = "any)\nvalidityd: Claim(\"root\") from :1.1: ok";
        let call = call_with("VerifyStart", forged);
        assert!(!call.contains('\n'), "{call}");
        assert_eq!(call_with("Claim", "gianm"), "Claim(\"gianm\")");
    }

    #[test]
    fn call_lines_name_the_method_caller_and_outcome() {
        assert_eq!(
            call_line("Claim(\"gianm\")", ":1.42", None),
            "Claim(\"gianm\") from :1.42: ok"
        );
        let refused = FprintError::AlreadyInUse("device busy".into());
        assert_eq!(
            call_line("VerifyStart(any)", ":1.7", Some(&refused)),
            "VerifyStart(any) from :1.7: refused AlreadyInUse (device busy)"
        );
    }
}
