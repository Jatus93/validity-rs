//! Finger scans (python-validity `Sensor.capture`, `enroll`, `identify`): start a capture
//! program, follow the interrupt events (start → finger down → scan complete), then enroll
//! the image or match it against the on-chip database.

pub mod enroll;
pub mod identify;

use std::time::Duration;

use crate::capture::program::{self, Mode, ProgramError};
use crate::capture::setup::Setup;
use crate::command::{self, CommandError, ImageChannel, Reader};
use crate::db::DbError;

/// Poll interval for interrupts, so cancellation is noticed (python-validity: 100 ms).
const POLL: Duration = Duration::from_millis(100);
/// Consecutive failed attempts before giving up (python-validity retries forever). On the T580
/// the sensor rejects some enrollment images with status `0x0526` several times in a row
/// (2026-11-15), so 5 was too few.
pub const MAX_ATTEMPTS: usize = 10;

/// LED pattern while scanning (`glow_start_scan`).
const GLOW_START: &str = "3920bf0200ffff0000019900200000000099990000000000000000000000000020000000000000000000000000ffff000000990020000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
/// LED pattern after scanning (`glow_end_scan`).
const GLOW_END: &str = "39f4010000f401000001ff002000000000ffff0000000000000000000000000020000000000000000000000000f401000000ff0020000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Something the caller is told about while scanning.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// Waiting for a finger.
    PlaceFinger,
    /// An enrollment image was accepted; the header is the sensor's progress record.
    EnrollProgress(Vec<u8>),
    /// An attempt failed and will be retried.
    Retry(String),
}

/// How a scan reaches its caller: cancellation, progress, and the pause between retries.
pub trait Hooks {
    /// Whether the caller wants to stop.
    fn cancelled(&mut self) -> bool;
    /// Progress.
    fn event(&mut self, event: Event);
    /// Pause after a failed attempt (python-validity sleeps 1 s on identify).
    fn pause(&mut self);
}

impl<H: Hooks + ?Sized> Hooks for &mut H {
    fn cancelled(&mut self) -> bool {
        (**self).cancelled()
    }
    fn event(&mut self, event: Event) {
        (**self).event(event);
    }
    fn pause(&mut self) {
        (**self).pause();
    }
}

/// Why a scan failed.
#[derive(Debug)]
pub enum ScanError<E> {
    /// The channel failed.
    Channel(E),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
    /// The capture program could not be built.
    Program(ProgramError),
    /// An interrupt or reply the reference doesn't expect.
    Unexpected(&'static str, Vec<u8>),
    /// The sensor reported a scanning problem (finger moved, too fast, ...).
    ScanProblem(u32),
    /// The finger matched nobody.
    NotRecognized,
    /// The caller cancelled.
    Cancelled,
    /// Too many failed attempts in a row.
    GaveUp,
    /// A database operation failed.
    Db(DbError<E>),
}

impl<E> ScanError<E> {
    /// Whether python-validity would retry after this (anything but USB failure/cancel).
    fn retryable(&self) -> bool {
        !matches!(
            self,
            Self::Channel(_) | Self::Cancelled | Self::GaveUp | Self::Db(DbError::Channel(_))
        )
    }
}

impl<E> ScanError<E> {
    /// A description of a retryable error (those never carry a channel error).
    fn describe(&self) -> String {
        match self {
            Self::Command(name, e) | Self::Db(DbError::Command(name, e)) => {
                format!("{name}: {e:?}")
            }
            Self::Program(e) => format!("capture program: {e:?}"),
            Self::Unexpected(what, bytes) => format!("unexpected {what}: {bytes:02x?}"),
            Self::ScanProblem(code) => format!("scan problem {code:#06x}"),
            Self::NotRecognized => "not recognized".into(),
            Self::Channel(_) | Self::Cancelled | Self::GaveUp | Self::Db(DbError::Channel(_)) => {
                "fatal".into()
            }
        }
    }
}

impl<E> From<DbError<E>> for ScanError<E> {
    fn from(e: DbError<E>) -> Self {
        Self::Db(e)
    }
}

pub(crate) type Result<T, E> = std::result::Result<T, ScanError<E>>;

pub(crate) fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub(crate) fn ask<C: ImageChannel>(ch: &mut C, command: &[u8]) -> Result<Vec<u8>, C::Error> {
    ch.cmd(command).map_err(ScanError::Channel)
}

pub(crate) fn ok<C: ImageChannel>(
    ch: &mut C,
    name: &'static str,
    command: &[u8],
) -> Result<Vec<u8>, C::Error> {
    let reply = ask(ch, command)?;
    command::payload(&reply)
        .map(<[u8]>::to_vec)
        .map_err(|e| ScanError::Command(name, e))
}

/// Waits for the next interrupt, polling `hooks` for cancellation.
pub(crate) fn wait<C: ImageChannel>(
    ch: &mut C,
    hooks: &mut impl Hooks,
) -> Result<Vec<u8>, C::Error> {
    loop {
        if let Some(event) = ch.wait_interrupt(POLL).map_err(ScanError::Channel)? {
            return Ok(event);
        }
        if hooks.cancelled() {
            return Err(ScanError::Cancelled);
        }
    }
}

/// LED: scanning.
pub(crate) fn glow_start<C: ImageChannel>(ch: &mut C) -> Result<(), C::Error> {
    ok(ch, "glow start (39)", &hex(GLOW_START)).map(|_| ())
}

/// LED: done.
pub(crate) fn glow_end<C: ImageChannel>(ch: &mut C) -> Result<(), C::Error> {
    ok(ch, "glow end (39)", &hex(GLOW_END)).map(|_| ())
}

/// Where the finger was, from `get_prg_status2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    /// X.
    pub x: u16,
    /// Y.
    pub y: u16,
    /// Unknown (`w1`).
    pub w1: u16,
    /// Unknown (`w2`).
    pub w2: u16,
}

/// `Sensor.capture`: one scan in `mode`; always sends `04` (stop/cleanup) afterwards.
///
/// # Errors
/// [`ScanError`].
pub fn capture<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    mode: Mode,
    hooks: &mut impl Hooks,
) -> Result<Placement, C::Error> {
    let result = capture_inner(ch, setup, calib, mode, hooks);
    let _ = ch.cmd(&[0x04]); // stop if still running; errors ignored, as in python-validity
    result
}

fn capture_inner<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    mode: Mode,
    hooks: &mut impl Hooks,
) -> Result<Placement, C::Error> {
    let cmd = program::build(setup, mode, calib).map_err(ScanError::Program)?;
    ok(ch, "capture (02)", &cmd)?;
    let start = wait(ch, hooks)?;
    if start.first() != Some(&0) {
        return Err(ScanError::Unexpected("capture start interrupt", start));
    }
    hooks.event(Event::PlaceFinger);
    while wait(ch, hooks)?.first() != Some(&2) {}
    loop {
        let event = wait(ch, hooks)?;
        match (event.first(), event.get(2)) {
            (Some(3), Some(flags)) if flags & 4 != 0 => break,
            (Some(3), Some(_)) => {}
            _ => return Err(ScanError::Unexpected("capture progress interrupt", event)),
        }
    }
    let status = ok(ch, "prg status (51)", &[0x51, 0, 0x20, 0, 0])?;
    parse_placement(&status)
}

fn parse_placement<E>(payload: &[u8]) -> Result<Placement, E> {
    let unexpected = || ScanError::Unexpected("prg status", payload.to_vec());
    let mut r = Reader(payload);
    let len = r.u32().map_err(|_| unexpected())?;
    if usize::try_from(len).ok() != Some(r.0.len()) {
        return Err(unexpected());
    }
    let mut field = || r.u16().map_err(|_| unexpected());
    let (x, y, w1, w2) = (field()?, field()?, field()?, field()?);
    match r.u32().map_err(|_| unexpected())? {
        0 => Ok(Placement { x, y, w1, w2 }),
        error => Err(ScanError::ScanProblem(error)),
    }
}

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;
