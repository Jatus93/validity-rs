//! Driver for Synaptics/Validity match-on-chip fingerprint sensors (`06cb:009a` and
//! relatives), ported from [python-validity](https://github.com/uunicorn/python-validity).
//!
//! See `docs/ARCHITECTURE.md` for the layering and `docs/ROADMAP.md` for what exists.

pub mod blobs;
pub mod calibration;
pub mod capture;
pub mod command;
pub mod db;
pub mod flash;
pub mod fwext;
mod hexlit;
pub mod host;
pub mod init;
pub mod prints;
pub mod probe;
pub mod scan;
pub mod sensor;
pub mod sid;
pub mod tables;
pub mod tls;
pub mod transport;

#[cfg(test)]
mod robustness_tests;
