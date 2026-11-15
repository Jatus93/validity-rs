//! Identification (python-validity `Sensor.identify` + `match_finger`): capture, then let the
//! sensor match the image against every enrolled finger. Read-only on the database.

use super::{Hooks, Result, ScanError, capture, glow_start, ok, wait};
use crate::capture::program::Mode;
use crate::capture::setup::Setup;
use crate::command::{ImageChannel, Reader};

/// Who matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// User record id.
    pub user: u32,
    /// Finger index.
    pub subtype: u16,
    /// Template hash the sensor reports.
    pub hash: Vec<u8>,
}

/// `match_finger` command: `<BBBHHHHH` = 0x5e, 2, 0xff, storage 0 (any), user 0 (any), 1, 0, 0.
const MATCH: [u8; 13] = [0x5e, 2, 0xff, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
const RESULT: [u8; 5] = [0x60, 0, 0, 0, 0];
const CLEANUP: [u8; 5] = [0x62, 0, 0, 0, 0];

/// Parses the `60` result: `<H len>` then `<HH tag,len>` entries; 1 = user (u32),
/// 3 = subtype (u16), 4 = hash.
///
/// # Errors
/// [`ScanError::Unexpected`] for a bad layout or missing entries.
pub fn parse_result<E>(payload: &[u8]) -> Result<Match, E> {
    let bad = || ScanError::Unexpected("match result", payload.to_vec());
    let mut r = Reader(payload);
    if usize::from(r.u16().map_err(|_| bad())?) != r.0.len() {
        return Err(bad());
    }
    let (mut user, mut subtype, mut hash) = (None, None, None);
    while !r.0.is_empty() {
        let (tag, len) = (
            r.u16().map_err(|_| bad())?,
            usize::from(r.u16().map_err(|_| bad())?),
        );
        let (value, rest) = r.0.split_at_checked(len).ok_or_else(bad)?;
        r.0 = rest;
        match tag {
            1 => user = Reader(value).u32().ok(),
            3 => subtype = Reader(value).u16().ok(),
            4 => hash = Some(value.to_vec()),
            _ => {}
        }
    }
    Ok(Match {
        user: user.ok_or_else(bad)?,
        subtype: subtype.ok_or_else(bad)?,
        hash: hash.ok_or_else(bad)?,
    })
}

/// `match_finger`; always sends the `62` cleanup.
fn match_finger<C: ImageChannel>(ch: &mut C, hooks: &mut impl Hooks) -> Result<Match, C::Error> {
    let result = (|| {
        ok(ch, "match finger (5e)", &MATCH)?;
        let event = wait(ch, hooks)?;
        if event.first() != Some(&3) {
            return Err(ScanError::NotRecognized);
        }
        parse_result(&ok(ch, "match result (60)", &RESULT)?)
    })();
    let _ = ch.cmd(&CLEANUP); // errors ignored, as in python-validity
    result
}

/// `Sensor.identify`: captures (retrying failed scans) and matches.
///
/// # Errors
/// [`ScanError::NotRecognized`] when nobody matches; other [`ScanError`]s.
pub fn identify<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    hooks: &mut impl Hooks,
) -> Result<Match, C::Error> {
    let mut failures = 0;
    loop {
        let scanned =
            glow_start(ch).and_then(|()| capture(ch, setup, calib, Mode::Identify, hooks));
        match scanned {
            Ok(_) => return match_finger(ch, hooks),
            Err(ScanError::Cancelled) => {
                let _ = super::glow_end(ch);
                return Err(ScanError::Cancelled);
            }
            Err(e) if e.retryable() && failures + 1 < super::MAX_ATTEMPTS => {
                failures += 1;
                hooks.event(super::Event::Retry(e.describe()));
                hooks.pause();
            }
            Err(e) if e.retryable() => return Err(ScanError::GaveUp),
            Err(e) => return Err(e),
        }
    }
}
