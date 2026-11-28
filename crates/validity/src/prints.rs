//! A Unix user's prints on the sensor, as the daemon manages them: list, delete, verify and
//! enroll, with the rules that decide who may pass. Built on [`crate::db`] and
//! [`crate::scan`]; generic over the channel so the rules are tested against a fake sensor.

use sha2::{Digest as _, Sha256};

use crate::capture::setup::Setup;
use crate::command::{Channel, ImageChannel};
use crate::db::{self, DbError, STORAGE_NAME, User};
use crate::scan::{self, Hooks, ScanError, identify};
use crate::sid::Sid;

/// SHA-256 of a finger record's value as the sensor holds it. The daemon remembers the
/// digest of every print it enrolls and accepts a match only for a remembered one, so a record
/// that reached the sensor some other way never authenticates.
pub type Digest = [u8; 32];

/// What a verify scan found.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Matched one of this user's fingers: its subtype and its record's [`Digest`].
    Match(u16, Digest),
    /// Matched another user, or nobody.
    NoMatch,
    /// The caller stopped it.
    Cancelled,
}

/// What an enrollment ended with.
#[derive(Debug, PartialEq, Eq)]
pub enum Enrolled {
    /// Stored; the new record's [`Digest`].
    Done(Digest),
    /// The caller stopped it.
    Cancelled,
}

/// `sid`'s user record; `None` when not enrolled or there is no `StgWindsor` storage yet.
fn lookup<C: Channel>(ch: &mut C, sid: &Sid) -> Result<Option<User>, DbError<C::Error>> {
    match db::user_storage(ch, STORAGE_NAME)? {
        Some(storage) => db::lookup_user(ch, storage.dbid, sid),
        None => Ok(None),
    }
}

/// Finger subtypes enrolled for `sid`, each with its record's [`Digest`], in finger order
/// (empty when not enrolled). Sorted because the sensor keeps record order, which a
/// re-enroll changes; clients such as `fprintd-verify` default to the first finger listed.
/// A finger that [`verify`] could never vouch for (two records, or an empty one) is left out.
///
/// # Errors
/// [`ScanError::Db`].
pub fn fingers<C: Channel>(
    ch: &mut C,
    sid: &Sid,
) -> Result<Vec<(u16, Digest)>, ScanError<C::Error>> {
    let records = lookup(ch, sid)?.map(|u| u.fingers).unwrap_or_default();
    let mut listed = Vec::new();
    for finger in &records {
        if records
            .iter()
            .filter(|f| f.subtype == finger.subtype)
            .count()
            != 1
        {
            continue;
        }
        match digest(ch, finger.dbid) {
            Ok(d) => listed.push((finger.subtype, d)),
            Err(ScanError::Unexpected(..)) => {}
            Err(e) => return Err(e),
        }
    }
    listed.sort_unstable_by_key(|&(subtype, _)| subtype);
    Ok(listed)
}

/// Deletes `sid`'s finger `subtype`, or all its fingers; returns how many. A user record
/// left without fingers is deleted too. **Writes.**
///
/// # Errors
/// [`DbError`].
pub fn delete<C: Channel>(
    ch: &mut C,
    sid: &Sid,
    subtype: Option<u16>,
) -> Result<usize, DbError<C::Error>> {
    let Some(user) = lookup(ch, sid)? else {
        return Ok(0);
    };
    let doomed: Vec<u16> = user
        .fingers
        .iter()
        .filter(|f| subtype.is_none_or(|s| s == f.subtype))
        .map(|f| f.dbid)
        .collect();
    for &record in &doomed {
        db::delete(ch, record)?;
    }
    if doomed.len() == user.fingers.len() {
        db::delete(ch, user.dbid)?;
    }
    Ok(doomed.len())
}

/// One identify scan, judged for `sid`. The sensor matches against every user's prints, so
/// a match counts only when the matched user record is `sid`'s own and holds exactly one
/// record for the matched finger (with two, which one matched is unknown; python-validity's
/// `get_finger_blobs` refuses that too). The match carries that record's digest.
///
/// # Errors
/// [`ScanError`] except `NotRecognized` and `Cancelled`, which are verdicts.
pub fn verify<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    sid: &Sid,
    hooks: &mut impl Hooks,
) -> Result<Verdict, ScanError<C::Error>> {
    let found = match identify::identify(ch, setup, calib, hooks) {
        Ok(found) => found,
        Err(ScanError::NotRecognized) => return Ok(Verdict::NoMatch),
        Err(ScanError::Cancelled) => return Ok(Verdict::Cancelled),
        Err(e) => return Err(e),
    };
    let Some(user) = lookup(ch, sid)?.filter(|u| u32::from(u.dbid) == found.user) else {
        return Ok(Verdict::NoMatch);
    };
    let mut records = user.fingers.iter().filter(|f| f.subtype == found.subtype);
    let (Some(finger), None) = (records.next(), records.next()) else {
        return Ok(Verdict::NoMatch);
    };
    Ok(Verdict::Match(found.subtype, digest(ch, finger.dbid)?))
}

/// The [`Digest`] of finger record `dbid`, read back from the sensor.
///
/// # Errors
/// [`ScanError::Db`]; [`ScanError::Unexpected`] for a reply about another record, or an
/// empty value (which would make every empty record look alike). The kind isn't checked:
/// a finger is created as 0xb but python-validity (`db.py` `new_finger`) says the sensor
/// stores it as 0x6.
fn digest<C: Channel>(ch: &mut C, dbid: u16) -> Result<Digest, ScanError<C::Error>> {
    let record = db::record_value(ch, dbid)?;
    if record.dbid != dbid {
        return Err(ScanError::Unexpected("not the record asked for", vec![]));
    }
    if record.value.is_empty() {
        return Err(ScanError::Unexpected("empty finger record", vec![]));
    }
    Ok(Sha256::digest(&record.value).into())
}

/// Enrolls finger `subtype` for `sid`, creating the storage if needed. An older print of the
/// same finger is deleted once the scan has completed, just before the new one is stored:
/// the sensor refuses two records for one finger, so it cannot go after the store
/// (python-validity never re-enrolls). A failed or cancelled scan keeps the old print; only
/// a failure of the store itself loses it. The outcome carries the stored record's digest,
/// read back from the sensor; if that read fails the print is stored but the daemon won't
/// list it, and enrolling that finger again replaces it. **Writes.**
///
/// # Errors
/// [`ScanError`] except `Cancelled`, which is an outcome.
pub fn enroll<C: ImageChannel>(
    ch: &mut C,
    setup: &Setup,
    calib: &[u8],
    sid: &Sid,
    subtype: u16,
    hooks: &mut impl Hooks,
) -> Result<Enrolled, ScanError<C::Error>> {
    if db::user_storage(ch, STORAGE_NAME)?.is_none() {
        db::create_storage(ch)?;
    }
    let old: Vec<u16> = lookup(ch, sid)?
        .map(|u| {
            u.fingers
                .iter()
                .filter(|f| f.subtype == subtype)
                .map(|f| f.dbid)
                .collect()
        })
        .unwrap_or_default();
    let template = match scan::enroll::collect(ch, setup, calib, hooks) {
        Ok(template) => template,
        Err(ScanError::Cancelled) => return Ok(Enrolled::Cancelled),
        Err(e) => return Err(e),
    };
    for record in old {
        db::delete(ch, record)?;
    }
    let record = scan::enroll::store(ch, sid, subtype, &template, hooks)?;
    Ok(Enrolled::Done(digest(ch, record)?))
}

#[cfg(test)]
mod tests;
