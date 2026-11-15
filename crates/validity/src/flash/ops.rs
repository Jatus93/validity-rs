//! Flash operations over a [`Channel`] (python-validity `flash.py`): read, write in 4 KiB
//! chunks with `db_write_enable` + commit, and erase.

use super::{CLEANUP, WRITE_CHUNK, check_cleanup, parse_read_reply, read_command, write_command};
use crate::blobs::DB_WRITE_ENABLE;
use crate::command::{self, Channel, CommandError};

/// Why a flash operation failed.
#[derive(Debug)]
pub enum FlashError<E> {
    /// The channel failed.
    Channel(E),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
}

/// [`WRITE_CHUNK`] as a flash length.
const CHUNK: u32 = 0x1000;

type Result<T, E> = std::result::Result<T, FlashError<E>>;

fn ask<C: Channel>(ch: &mut C, command: &[u8]) -> Result<Vec<u8>, C::Error> {
    ch.cmd(command).map_err(FlashError::Channel)
}

fn status<E>(reply: &[u8], name: &'static str) -> Result<(), E> {
    command::payload(reply)
        .map(|_| ())
        .map_err(|e| FlashError::Command(name, e))
}

/// `read_flash`: one read of `size` bytes.
///
/// # Errors
/// [`FlashError`].
pub fn read<C: Channel>(
    ch: &mut C,
    partition: u8,
    addr: u32,
    size: u32,
) -> Result<Vec<u8>, C::Error> {
    let reply = ask(ch, &read_command(partition, addr, size))?;
    parse_read_reply(&reply)
        .map(<[u8]>::to_vec)
        .map_err(|e| FlashError::Command("read_flash (40)", e))
}

/// `read_flash_all`: `size` bytes from `start`, read in 4 KiB blocks.
///
/// # Errors
/// [`FlashError`]; also [`CommandError::Short`] if the sensor returns less than asked.
pub fn read_all<C: Channel>(
    ch: &mut C,
    partition: u8,
    start: u32,
    size: u32,
) -> Result<Vec<u8>, C::Error> {
    let short = || FlashError::Command("read_flash (40)", CommandError::Short);
    let mut out = Vec::new();
    for addr in (start..start.checked_add(size).ok_or_else(short)?).step_by(WRITE_CHUNK) {
        out.extend(read(ch, partition, addr, CHUNK)?);
    }
    let size = usize::try_from(size).map_err(|_| short())?;
    if out.len() < size {
        return Err(short());
    }
    out.truncate(size);
    Ok(out)
}

/// One `write_flash`: enable, write, then always commit (python-validity's `finally`).
/// Unlike python-validity, a failed `db_write_enable` stops instead of being ignored.
fn write_chunk<C: Channel>(
    ch: &mut C,
    partition: u8,
    addr: u32,
    chunk: &[u8],
) -> Result<(), C::Error> {
    status(&ask(ch, DB_WRITE_ENABLE)?, "db_write_enable")?;
    let written = ask(ch, &write_command(partition, addr, chunk))
        .and_then(|r| status(&r, "write_flash (41)"));
    let committed = ask(ch, &CLEANUP)
        .and_then(|r| check_cleanup(&r).map_err(|e| FlashError::Command("call_cleanups (1a)", e)));
    written.and(committed)
}

/// `write_flash_all`: writes `data` from `addr` in 4 KiB chunks.
///
/// # Errors
/// [`FlashError`]; stops at the first failed chunk.
pub fn write_all<C: Channel>(
    ch: &mut C,
    partition: u8,
    addr: u32,
    data: &[u8],
) -> Result<(), C::Error> {
    for (chunk, at) in data.chunks(WRITE_CHUNK).zip((addr..).step_by(WRITE_CHUNK)) {
        write_chunk(ch, partition, at, chunk)?;
    }
    Ok(())
}

/// `erase_flash` (`3f`): erases a whole partition, then commits.
///
/// # Errors
/// [`FlashError`].
pub fn erase<C: Channel>(ch: &mut C, partition: u8) -> Result<(), C::Error> {
    status(&ask(ch, DB_WRITE_ENABLE)?, "db_write_enable")?;
    let erased = ask(ch, &[0x3f, partition]).and_then(|r| status(&r, "erase_flash (3f)"));
    let committed = ask(ch, &CLEANUP)
        .and_then(|r| check_cleanup(&r).map_err(|e| FlashError::Command("call_cleanups (1a)", e)));
    erased.and(committed)
}
