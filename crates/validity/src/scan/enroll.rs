//! Enrollment (python-validity `Sensor.enroll`): repeated captures merged by the sensor into
//! a template; when the sensor hands back a template id, the finger is stored in the database.
//! **Writes** (enrollment updates and the new user/finger records).

use super::{Event, Hooks, Result, ScanError, capture, glow_end, glow_start, ok, wait};
use crate::blobs::DB_WRITE_ENABLE;
use crate::capture::program::Mode;
use crate::capture::setup::Setup;
use crate::command::{ImageChannel, Reader};
use crate::db::{self, STORAGE_NAME, TYPE_FINGER, TYPE_USER};
use crate::flash::{CLEANUP, check_cleanup};
use crate::sid::Sid;

/// Fixed header length in front of each tagged enrollment value ("hardcoded in the DLL").
const MAGIC_LEN: usize = 0x38;

/// What one enrollment update returned.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Update {
    /// Progress header (tag 1).
    pub header: Option<Vec<u8>>,
    /// Template so far (tag 0, with its 0x38-byte prefix).
    pub template: Option<Vec<u8>>,
    /// Template id (tag 3): present once enrollment is complete.
    pub tid: Option<Vec<u8>>,
}

/// Parses the `6b` reply: `<H len>` then `<HH tag,len>`-prefixed values, each data at 0x38.
///
/// # Errors
/// [`ScanError::Unexpected`] for a length mismatch or a truncated value.
pub fn parse_update<E>(payload: &[u8]) -> Result<Update, E> {
    let bad = || ScanError::Unexpected("enrollment update", payload.to_vec());
    let mut r = Reader(payload);
    let len = r.u16().map_err(|_| bad())?;
    let mut rest = r.0;
    if usize::from(len) != rest.len() {
        return Err(bad());
    }
    let mut update = Update::default();
    while !rest.is_empty() {
        let mut h = Reader(rest);
        let (tag, l) = (
            h.u16().map_err(|_| bad())?,
            usize::from(h.u16().map_err(|_| bad())?),
        );
        let item = rest.get(..MAGIC_LEN + l).ok_or_else(bad)?;
        let data = item[MAGIC_LEN..].to_vec();
        match tag {
            0 => update.template = Some(item.to_vec()),
            1 => update.header = Some(data),
            3 => update.tid = Some(data),
            _ => {} // python-validity logs and ignores unknown tags
        }
        rest = &rest[MAGIC_LEN + l..];
    }
    Ok(update)
}

/// `make_finger_data`: the finger record value.
///
/// # Panics
/// If template or tid exceed `u16::MAX` bytes.
#[must_use]
pub fn finger_data(subtype: u16, template: &[u8], tid: &[u8]) -> Vec<u8> {
    let len = |n: usize| {
        u16::try_from(n)
            .expect("enrollment data fits in u16")
            .to_le_bytes()
    };
    let tinfo = [
        &1_u16.to_le_bytes()[..],
        &len(template.len()),
        template,
        &2_u16.to_le_bytes(),
        &len(tid.len()),
        tid,
    ]
    .concat();
    let mut out = [
        &subtype.to_le_bytes()[..],
        &3_u16.to_le_bytes(),
        &len(tinfo.len()),
        &0x20_u16.to_le_bytes(),
    ]
    .concat();
    out.extend(tinfo);
    out.extend([0; 0x20]);
    out
}

/// `enrollment_update`: write-enabled `6b` + previous template, always committed.
fn enrollment_update<C: ImageChannel>(ch: &mut C, prev: &[u8]) -> Result<Vec<u8>, C::Error> {
    ok(ch, "db_write_enable", DB_WRITE_ENABLE)?;
    let rsp = ok(ch, "enrollment update (6b)", &[&[0x6b][..], prev].concat());
    let committed = super::ask(ch, &CLEANUP)
        .and_then(|r| check_cleanup(&r).map_err(|e| ScanError::Command("call_cleanups (1a)", e)));
    let rsp = rsp?;
    committed.map(|()| rsp)
}

/// One capture merged into the template: returns the new key and the update.
fn attempt<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    key: u32,
    template: &[u8],
    hooks: &mut impl Hooks,
) -> Result<(u32, Update), C::Error> {
    glow_start(ch)?;
    capture(ch, setup, calib, Mode::Enroll, hooks)?;
    let mut start = vec![0x68];
    start.extend_from_slice(&key.to_le_bytes());
    start.extend_from_slice(&[0; 4]);
    let rsp = ok(ch, "enrollment update start (68)", &start)?;
    let key = Reader(&rsp)
        .u32()
        .map_err(|e| ScanError::Command("enrollment update start (68)", e))?;
    wait(ch, hooks)?;
    enrollment_update(ch, template)?;
    wait(ch, hooks)?;
    let update = parse_update(&enrollment_update(ch, template)?)?;
    Ok((key, update))
}

fn update_end<C: ImageChannel>(ch: &mut C) -> Result<(), C::Error> {
    ok(ch, "enrollment end (69 00)", &[0x69, 0, 0, 0, 0]).map(|_| ())
}

/// A completed enrollment, captured but not yet stored.
#[derive(Debug)]
pub struct Template {
    /// The merged template (tag 0, with its 0x38-byte prefix).
    template: Vec<u8>,
    /// The template id the sensor handed back (tag 3).
    tid: Vec<u8>,
}

/// Captures until the sensor completes a template. Touches no database record.
///
/// # Errors
/// [`ScanError`]: `Cancelled`, `GaveUp` after too many failed captures, or a sensor error.
pub fn collect<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    hooks: &mut impl Hooks,
) -> Result<Template, C::Error> {
    let (mut key, mut template, mut failures) = (0, Vec::new(), 0);
    ok(ch, "create enrollment (69 01)", &[0x69, 1, 0, 0, 0])?;
    loop {
        let result = attempt(ch, setup, calib, key, &template, hooks);
        update_end(ch)?; // python-validity's `finally`
        match result {
            Ok((k, update)) => {
                failures = 0;
                key = k;
                template = update.template.unwrap_or_default();
                hooks.event(Event::EnrollProgress(update.header.unwrap_or_default()));
                if let Some(tid) = update.tid {
                    update_end(ch)?; // "done twice for some reason"
                    return Ok(Template { template, tid });
                }
            }
            Err(ScanError::Cancelled) => {
                let _ = glow_end(ch);
                return Err(ScanError::Cancelled);
            }
            Err(e) if e.retryable() && failures + 1 < super::MAX_ATTEMPTS => {
                failures += 1;
                hooks.event(Event::Retry(e.describe()));
                hooks.pause();
            }
            Err(e) if e.retryable() => return Err(ScanError::GaveUp),
            Err(e) => return Err(e),
        }
    }
}

/// Stores `template` as finger `subtype` of `sid` (creating the user if needed); returns the
/// new finger record id. The sensor refuses (status `0x04c3`) a second record for a subtype
/// the user already has, so a re-enrolled finger's old record must be deleted first.
/// **Writes.**
///
/// # Errors
/// [`ScanError`]; [`ScanError::Db`] when the database has no `StgWindsor` storage.
pub fn store<C: ImageChannel>(
    ch: &mut C,
    sid: &Sid,
    subtype: u16,
    template: &Template,
    hooks: &mut impl Hooks,
) -> Result<u16, C::Error> {
    let storage = storage(ch)?;
    let user = match db::lookup_user(ch, storage, sid)? {
        Some(user) => user.dbid,
        None => db::new_record(ch, storage, TYPE_USER, storage, &db::identity_bytes(sid))?,
    };
    let data = finger_data(subtype, &template.template, &template.tid);
    let finger = db::new_record(ch, user, TYPE_FINGER, storage, &data)?;
    // The record is stored: a cancel now must not report it lost (validityd would then never
    // list it). We deliberately differ from python-validity, which raises here too.
    match wait(ch, hooks) {
        Ok(_) | Err(ScanError::Cancelled) => {}
        Err(e) => return Err(e),
    }
    glow_end(ch)?;
    Ok(finger)
}

/// The `StgWindsor` storage's record id.
fn storage<C: ImageChannel>(ch: &mut C) -> Result<u16, C::Error> {
    Ok(db::user_storage(ch, STORAGE_NAME)?
        .ok_or(ScanError::Unexpected("no StgWindsor storage", vec![]))?
        .dbid)
}

/// `Sensor.enroll`: [`collect`] then [`store`]; returns the new finger record id. Checks the
/// storage first so a missing one fails before the user is asked for a dozen touches.
/// **Writes.**
///
/// # Errors
/// [`ScanError`]; [`ScanError::Db`] when the database has no `StgWindsor` storage.
pub fn enroll<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    sid: &Sid,
    subtype: u16,
    hooks: &mut impl Hooks,
) -> Result<u16, C::Error> {
    storage(ch)?;
    let template = collect(ch, setup, calib, hooks)?;
    store(ch, sid, subtype, &template, hooks)
}
