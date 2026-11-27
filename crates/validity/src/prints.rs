//! A Unix user's prints on the sensor, as the daemon manages them: list, delete, verify and
//! enroll, with the rules that decide who may pass. Built on [`crate::db`] and
//! [`crate::scan`]; generic over the channel so the rules are tested against a fake sensor.

use crate::capture::setup::Setup;
use crate::command::{Channel, ImageChannel};
use crate::db::{self, DbError, STORAGE_NAME, User};
use crate::scan::{self, Hooks, ScanError, identify};
use crate::sid::Sid;

/// What a verify scan found.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Matched one of this user's fingers, with this subtype.
    Match(u16),
    /// Matched another user, or nobody.
    NoMatch,
    /// The caller stopped it.
    Cancelled,
}

/// What an enrollment ended with.
#[derive(Debug, PartialEq, Eq)]
pub enum Enrolled {
    /// Stored.
    Done,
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

/// Finger subtypes enrolled for `sid`, in finger order (empty when not enrolled). Sorted
/// because the sensor keeps record order, which a re-enroll changes; clients such as
/// `fprintd-verify` default to the first finger listed.
///
/// # Errors
/// [`DbError`].
pub fn fingers<C: Channel>(ch: &mut C, sid: &Sid) -> Result<Vec<u16>, DbError<C::Error>> {
    let mut subtypes: Vec<u16> = lookup(ch, sid)?
        .map(|u| u.fingers.iter().map(|f| f.subtype).collect())
        .unwrap_or_default();
    subtypes.sort_unstable();
    Ok(subtypes)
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
/// a match counts only when the matched user record is `sid`'s own.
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
    let mine = lookup(ch, sid)?.is_some_and(|u| u32::from(u.dbid) == found.user);
    Ok(if mine {
        Verdict::Match(found.subtype)
    } else {
        Verdict::NoMatch
    })
}

/// Enrolls finger `subtype` for `sid`, creating the storage if needed. An older print of the
/// same finger is deleted once the scan has completed, just before the new one is stored:
/// the sensor refuses two records for one finger, so it cannot go after the store
/// (python-validity never re-enrolls). A failed or cancelled scan keeps the old print; only
/// a failure of the store itself loses it. **Writes.**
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
    scan::enroll::store(ch, sid, subtype, &template, hooks)?;
    Ok(Enrolled::Done)
}

#[cfg(test)]
mod tests;
