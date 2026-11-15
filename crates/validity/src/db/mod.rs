//! The on-chip template database (python-validity `db.py`): user storages, users (named by
//! SID), fingers and their records. Reads are harmless; [`new_record`] and [`delete`] write.

mod parse;

pub use parse::{DbInfo, Finger, Record, User, UserStorage};

use crate::blobs::DB_WRITE_ENABLE;
use crate::command::{self, Channel, CommandError};
use crate::flash::{CLEANUP, check_cleanup};
use crate::sid::Sid;

/// The storage python-validity and the Windows driver use.
pub const STORAGE_NAME: &str = "StgWindsor";
/// "Not found" status for storage and user lookups.
pub const NOT_FOUND: u16 = 0x04b3;
/// Record type of a user.
pub const TYPE_USER: u16 = 5;
/// Record type asked for a finger (stored as 6, see python-validity's `new_finger`).
pub const TYPE_FINGER: u16 = 0xb;
/// Record type of a data blob.
pub const TYPE_DATA: u16 = 8;

/// Why a database operation failed.
#[derive(Debug)]
pub enum DbError<E> {
    /// The channel failed.
    Channel(E),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
}

type Result<T, E> = std::result::Result<T, DbError<E>>;

fn ask<C: Channel>(ch: &mut C, command: &[u8]) -> Result<Vec<u8>, C::Error> {
    ch.cmd(command).map_err(DbError::Channel)
}

fn fail<E>(name: &'static str) -> impl Fn(CommandError) -> DbError<E> {
    move |e| DbError::Command(name, e)
}

fn le(fields: &[u16]) -> Vec<u8> {
    fields.iter().flat_map(|f| f.to_le_bytes()).collect()
}

/// The identity blob of a user record: `<LL 3, len>` + SID, zero-padded to 0x4c bytes
/// (lookups treat the same SID with another padding as another key).
///
/// # Panics
/// Never for real SIDs (a SID is at most 1028 bytes).
#[must_use]
pub fn identity_bytes(sid: &Sid) -> Vec<u8> {
    let raw = sid.to_bytes();
    let mut b = 3_u32.to_le_bytes().to_vec();
    b.extend_from_slice(&u32::try_from(raw.len()).expect("SID length").to_le_bytes());
    b.extend_from_slice(&raw);
    b.resize(b.len().max(0x4c), 0);
    b
}

fn with_len(head: &[u16], data: &[u8]) -> Vec<u8> {
    let mut cmd = le(head);
    cmd.extend_from_slice(&u16::try_from(data.len()).unwrap_or(u16::MAX).to_le_bytes());
    cmd.extend_from_slice(data);
    cmd
}

/// `get_user_storage` (`4b`) by name; `None` when it does not exist.
///
/// # Errors
/// [`DbError`].
pub fn user_storage<C: Channel>(ch: &mut C, name: &str) -> Result<Option<UserStorage>, C::Error> {
    let name = [name.as_bytes(), &[0]].concat();
    let reply = ask(ch, &[&[0x4b][..], &with_len(&[0], &name)].concat())?;
    parse::not_found(&reply)
        .map_or_else(|| parse::user_storage(&reply).map(Some), |()| Ok(None))
        .map_err(fail("user storage (4b)"))
}

/// `get_user` (`4a`) by record id.
///
/// # Errors
/// [`DbError`].
pub fn user<C: Channel>(ch: &mut C, dbid: u16) -> Result<User, C::Error> {
    let reply = ask(ch, &[&[0x4a][..], &le(&[dbid, 0, 0])].concat())?;
    parse::user(&reply).map_err(fail("user (4a)"))
}

/// `lookup_user` (`4a` by identity) in `storage`; `None` when not enrolled.
///
/// # Errors
/// [`DbError`].
pub fn lookup_user<C: Channel>(
    ch: &mut C,
    storage: u16,
    sid: &Sid,
) -> Result<Option<User>, C::Error> {
    let reply = ask(
        ch,
        &[&[0x4a][..], &with_len(&[0, storage], &identity_bytes(sid))].concat(),
    )?;
    parse::not_found(&reply)
        .map_or_else(|| parse::user(&reply).map(Some), |()| Ok(None))
        .map_err(fail("lookup user (4a)"))
}

/// `get_record_value` (`49`).
///
/// # Errors
/// [`DbError`].
pub fn record_value<C: Channel>(ch: &mut C, dbid: u16) -> Result<Record, C::Error> {
    let reply = ask(ch, &[&[0x49][..], &le(&[dbid])].concat())?;
    parse::record_value(&reply).map_err(fail("record value (49)"))
}

/// `get_record_children` (`46`).
///
/// # Errors
/// [`DbError`].
pub fn record_children<C: Channel>(ch: &mut C, dbid: u16) -> Result<Record, C::Error> {
    let reply = ask(ch, &[&[0x46][..], &le(&[dbid])].concat())?;
    parse::record_children(&reply).map_err(fail("record children (46)"))
}

/// `db_info` (`45`).
///
/// # Errors
/// [`DbError`].
pub fn info<C: Channel>(ch: &mut C) -> Result<DbInfo, C::Error> {
    let reply = ask(ch, &[0x45])?;
    parse::db_info(&reply).map_err(fail("db info (45)"))
}

/// `new_record` (`47`) under `parent`; returns the new record id. **Writes.**
///
/// # Errors
/// [`DbError`].
pub fn new_record<C: Channel>(
    ch: &mut C,
    parent: u16,
    kind: u16,
    storage: u16,
    data: &[u8],
) -> Result<u16, C::Error> {
    info(ch)?; // python-validity does this first (TODO there: check free space)
    command::payload(&ask(ch, DB_WRITE_ENABLE)?).map_err(fail("db_write_enable"))?;
    let created = ask(
        ch,
        &[&[0x47][..], &with_len(&[parent, kind, storage], data)].concat(),
    )
    .and_then(|r| {
        let mut p = command::Reader(command::payload(&r).map_err(fail("new record (47)"))?);
        p.u16().map_err(fail("new record (47)"))
    });
    let committed =
        ask(ch, &CLEANUP).and_then(|r| check_cleanup(&r).map_err(fail("call_cleanups (1a)")));
    let id = created?;
    committed.map(|()| id)
}

/// `init_db`: creates the `StgWindsor` storage (`new_record(1, 4, 3, name)`). **Writes.**
///
/// # Errors
/// [`DbError`].
pub fn create_storage<C: Channel>(ch: &mut C) -> Result<u16, C::Error> {
    new_record(ch, 1, 4, 3, &[STORAGE_NAME.as_bytes(), &[0]].concat())
}

/// `del_record` (`48`). **Writes.**
///
/// # Errors
/// [`DbError`].
pub fn delete<C: Channel>(ch: &mut C, dbid: u16) -> Result<(), C::Error> {
    let reply = ask(ch, &[&[0x48][..], &le(&[dbid])].concat())?;
    command::payload(&reply)
        .map(|_| ())
        .map_err(fail("delete record (48)"))
}

#[cfg(test)]
mod tests;
