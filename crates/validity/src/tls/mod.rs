//! The sensor's TLS 1.2-like secure channel. Pure functions only: no USB, no I/O.

pub mod handshake;
pub mod keys;
pub mod padding;
pub mod prf;
pub mod record;
pub mod session;
mod wire;

#[cfg(test)]
mod fake_sensor;
