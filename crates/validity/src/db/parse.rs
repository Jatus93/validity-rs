//! Reply layouts of the database commands, field by field from python-validity `db.py`.

use crate::command::{self, CommandError, Reader};
use crate::sid::Sid;

/// A user storage (`parse_user_storage`).
#[derive(Debug, PartialEq, Eq)]
pub struct UserStorage {
    /// Record id.
    pub dbid: u16,
    /// Name, without the trailing NUL.
    pub name: String,
    /// `(user record id, value size)` per user.
    pub users: Vec<(u16, u16)>,
}

/// One finger of a user.
#[derive(Debug, PartialEq, Eq)]
pub struct Finger {
    /// Record id.
    pub dbid: u16,
    /// Finger index (1 = right thumb … 10 = left little finger).
    pub subtype: u16,
    /// Storage record id.
    pub storage: u16,
    /// Value size.
    pub value_size: u16,
}

/// A user (`parse_user`).
#[derive(Debug, PartialEq, Eq)]
pub struct User {
    /// Record id.
    pub dbid: u16,
    /// Who it is.
    pub sid: Sid,
    /// Enrolled fingers.
    pub fingers: Vec<Finger>,
}

/// A record with its value or children.
#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    /// Record id.
    pub dbid: u16,
    /// Record type.
    pub kind: u16,
    /// Storage record id.
    pub storage: u16,
    /// Value (from `49`), empty for `46`.
    pub value: Vec<u8>,
    /// `(record id, type)` children (from `46`), empty for `49`.
    pub children: Vec<(u16, u16)>,
}

/// `db_info` (`45`).
#[derive(Debug, PartialEq, Eq)]
pub struct DbInfo {
    /// Partition size.
    pub total: u32,
    /// Used (not deleted).
    pub used: u32,
    /// Unallocated.
    pub free: u32,
    /// Records, including deleted ones.
    pub records: u16,
    /// Root record ids.
    pub roots: Vec<u16>,
}

type R<T> = Result<T, CommandError>;

/// `Some(())` for the "not found" status.
pub(super) fn not_found(reply: &[u8]) -> Option<()> {
    (reply.get(..2) == Some(&super::NOT_FOUND.to_le_bytes()[..])).then_some(())
}

fn take<'a>(r: &mut Reader<'a>, n: usize) -> R<&'a [u8]> {
    let (head, rest) = r.0.split_at_checked(n).ok_or(CommandError::Short)?;
    r.0 = rest;
    Ok(head)
}

fn done(r: &Reader) -> R<()> {
    if r.0.is_empty() {
        Ok(())
    } else {
        Err(CommandError::Unexpected)
    }
}

pub(super) fn user_storage(reply: &[u8]) -> R<UserStorage> {
    let mut r = Reader(command::payload(reply)?);
    let (dbid, count, name_len) = (r.u16()?, r.u16()?, r.u16()?);
    r.skip(2)?;
    let users = (0..count)
        .map(|_| Ok((r.u16()?, r.u16()?)))
        .collect::<R<_>>()?;
    let name = take(&mut r, usize::from(name_len))?;
    done(&r)?;
    let name = String::from_utf8_lossy(name.strip_suffix(&[0]).unwrap_or(name)).into_owned();
    Ok(UserStorage { dbid, name, users })
}

fn identity(b: &[u8]) -> R<Sid> {
    let mut r = Reader(b);
    if r.u32()? != 3 {
        return Err(CommandError::Unexpected); // python-validity only knows SID identities too
    }
    let len = usize::try_from(r.u32()?).map_err(|_| CommandError::Short)?;
    Sid::from_bytes(take(&mut r, len)?).map_err(|_| CommandError::Unexpected)
}

pub(super) fn user(reply: &[u8]) -> R<User> {
    let mut r = Reader(command::payload(reply)?);
    let (dbid, count) = (r.u16()?, r.u16()?);
    r.skip(2)?;
    let id_len = r.u16()?;
    let fingers = (0..count)
        .map(|_| {
            Ok(Finger {
                dbid: r.u16()?,
                subtype: r.u16()?,
                storage: r.u16()?,
                value_size: r.u16()?,
            })
        })
        .collect::<R<_>>()?;
    let sid = identity(take(&mut r, usize::from(id_len))?)?;
    done(&r)?;
    Ok(User { dbid, sid, fingers })
}

pub(super) fn record_value(reply: &[u8]) -> R<Record> {
    let mut r = Reader(command::payload(reply)?);
    let (dbid, kind, storage, size) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
    r.skip(2)?;
    let value = take(&mut r, usize::from(size))?.to_vec();
    Ok(Record {
        dbid,
        kind,
        storage,
        value,
        children: vec![],
    })
}

pub(super) fn record_children(reply: &[u8]) -> R<Record> {
    let mut r = Reader(command::payload(reply)?);
    let (dbid, kind, storage) = (r.u16()?, r.u16()?, r.u16()?);
    r.skip(2)?; // value size
    let count = r.u16()?;
    r.skip(2)?;
    let children = (0..count)
        .map(|_| Ok((r.u16()?, r.u16()?)))
        .collect::<R<_>>()?;
    Ok(Record {
        dbid,
        kind,
        storage,
        value: vec![],
        children,
    })
}

pub(super) fn db_info(reply: &[u8]) -> R<DbInfo> {
    let mut r = Reader(command::payload(reply)?);
    r.skip(8)?;
    let (total, used, free, records, roots) = (r.u32()?, r.u32()?, r.u32()?, r.u16()?, r.u16()?);
    let roots = (0..roots).map(|_| r.u16()).collect::<R<_>>()?;
    Ok(DbInfo {
        total,
        used,
        free,
        records,
        roots,
    })
}
