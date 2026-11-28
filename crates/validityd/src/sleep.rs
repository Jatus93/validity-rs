//! Suspend handling through systemd-logind. The sensor loses its TLS session over a suspend
//! (python-validity's D-Bus service re-runs its whole open sequence on resume), so before
//! sleeping we stop any scan and close the sensor, holding a "delay" inhibitor until done;
//! the next request after resume reopens it.

use std::sync::{Arc, Mutex, PoisonError, mpsc};

use zbus::zvariant::OwnedFd;

use crate::state::State;
use crate::worker::Job;

fn inhibit(login: &zbus::blocking::Proxy<'_>) -> Option<OwnedFd> {
    login
        .call(
            "Inhibit",
            &(
                "sleep",
                "validityd",
                "Close the fingerprint sensor",
                "delay",
            ),
        )
        .map_err(|e| eprintln!("validityd: no sleep inhibitor ({e}); suspend may catch a scan"))
        .ok()
}

/// Watches `PrepareForSleep` until the bus connection ends.
///
/// # Errors
/// When logind can't be reached.
pub fn watch(
    conn: &zbus::blocking::Connection,
    state: &Arc<Mutex<State>>,
    jobs: &mpsc::SyncSender<Job>,
) -> zbus::Result<()> {
    let login = zbus::blocking::Proxy::new(
        conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )?;
    let mut lock = inhibit(&login);
    for signal in login.receive_signal("PrepareForSleep")? {
        let Ok(sleeping) = signal.body().deserialize::<bool>() else {
            continue;
        };
        if sleeping {
            state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .interrupt();
            let (tx, rx) = async_channel::bounded(1);
            if jobs.send(Job::Close(tx)).is_ok() {
                let _ = rx.recv_blocking();
            }
            eprintln!("validityd: sensor closed for sleep");
            drop(lock.take()); // let the system sleep
        } else {
            eprintln!("validityd: resumed; the sensor reopens on the next request");
            lock = inhibit(&login);
        }
    }
    Ok(())
}
