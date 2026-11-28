//! `validityd`: serves `net.reactivated.Fprint` for a Validity/Synaptics match-on-chip sensor,
//! so the stock `pam_fprintd` and `fprintd-*` clients work with it. Runs as root (systemd unit
//! in `packaging/`); the sensor is opened lazily on the first request.

mod allowlist;
mod auth;
mod clients;
mod device;
mod error;
mod names;
mod sensor;
mod sleep;
mod state;
mod worker;

use std::process::ExitCode;
use std::sync::{Arc, Mutex, mpsc};

use zbus::object_server::SignalEmitter;

use device::{DEVICE_PATH, Device, MANAGER_PATH, Manager};
use worker::Signal;

const BUS_NAME: &str = "net.reactivated.Fprint";
/// Sensor jobs that may wait; more are refused as busy (see `device::submit`).
const QUEUE: usize = 8;

fn emit(conn: &zbus::Connection, signal: &Signal) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(conn, DEVICE_PATH)?;
    zbus::block_on(async {
        match signal {
            Signal::FingerSelected(f) => Device::verify_finger_selected(&emitter, f).await,
            Signal::Verify(r, done) => Device::verify_status(&emitter, r, *done).await,
            Signal::Enroll(r, done) => Device::enroll_status(&emitter, r, *done).await,
        }
    })
}

fn main() -> ExitCode {
    let state = Arc::new(Mutex::new(state::State::default()));
    let (jobs, queue) = mpsc::sync_channel(QUEUE);
    let conn = zbus::blocking::connection::Builder::system()
        .and_then(|b| b.serve_at(MANAGER_PATH, Manager))
        .and_then(|b| b.serve_at(DEVICE_PATH, Device::new(Arc::clone(&state), jobs.clone())))
        .and_then(|b| b.name(BUS_NAME))
        .and_then(zbus::blocking::connection::Builder::build);
    let conn = match conn {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("validityd: cannot own {BUS_NAME} on the system bus: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("validityd: serving {BUS_NAME}");
    let (watch_conn, watch_state) = (conn.clone(), Arc::clone(&state));
    std::thread::spawn(move || {
        if let Err(e) = sleep::watch(&watch_conn, &watch_state, &jobs) {
            eprintln!("validityd: not watching suspend: {e}");
        }
    });
    let (clients_conn, clients_state) = (conn.clone(), Arc::clone(&state));
    std::thread::spawn(move || {
        if let Err(e) = clients::watch(&clients_conn, &clients_state) {
            eprintln!("validityd: not watching for clients leaving: {e}");
        }
    });
    let inner = conn.inner().clone();
    worker::run(
        &mut sensor::UsbSensor::default(),
        &mut allowlist::Allowlist::load(allowlist::PATH),
        &queue,
        &state,
        &|signal| {
            eprintln!("validityd: signal {signal:?}");
            if let Err(e) = emit(&inner, &signal) {
                eprintln!("validityd: emitting {signal:?}: {e}");
            }
        },
    );
    ExitCode::SUCCESS
}
