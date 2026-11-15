//! Firmware extension ("fwext") upload, python-validity's `upload_fwext`: the Lenovo
//! `.xpfwext` file is written to flash partition 2 in 4 KiB chunks, then its signature.
//!
//! [`check`] is read-only (firmware info, partition size); [`upload`] writes. A cut-off
//! upload leaves no valid firmware (`43 02` keeps answering `b0 04`), so it is resumed by
//! running it again from the start.

use crate::blobs::DB_WRITE_ENABLE;
use crate::command::{self, Channel, CommandError};
use crate::flash::{self, FWEXT_PARTITION, WRITE_CHUNK};
use crate::probe::{FlashInfo, FwInfo};
use crate::sensor;

/// Trailing RSA signature length.
pub const SIGNATURE_LEN: usize = 0x100;
/// "No idea what this is" register written before the upload (python-validity).
const PREP_REG: (u32, u32) = (0x8000_205c, 7);
/// Register that must read 2 or 3 after [`PREP_REG`] is set.
const STATE_REG: u32 = 0x8000_2080;

/// A parsed `.xpfwext` file.
#[derive(Debug, PartialEq, Eq)]
pub struct Image<'a> {
    /// What goes to partition 2.
    pub body: &'a [u8],
    /// The trailing signature, sent with `42`.
    pub signature: &'a [u8],
}

/// Why an `.xpfwext` file was rejected.
#[derive(Debug, PartialEq, Eq)]
pub enum ImageError {
    /// No `0x1a` byte ending the text header.
    NoHeaderEnd,
    /// Nothing left once header and signature are removed.
    TooShort,
}

/// What [`check`] found.
#[derive(Debug)]
pub enum Plan {
    /// Firmware already present; nothing to write.
    AlreadyLoaded(FwInfo),
    /// No firmware; the image fits a partition of this many bytes.
    Upload {
        /// Partition 2 size.
        partition_size: u32,
    },
    /// [`upload`] wrote the image; the sensor now reports this firmware.
    Uploaded(FwInfo),
}

/// Why checking or uploading failed.
#[derive(Debug)]
pub enum UploadError<E> {
    /// The channel failed.
    Channel(E),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
    /// The flash layout has no partition 2.
    NoPartition,
    /// The image is larger than partition 2.
    TooLarge {
        /// Image body length.
        body: usize,
        /// Partition 2 size.
        partition: u32,
    },
    /// [`STATE_REG`] read something other than 2 or 3.
    UnexpectedRegister(u32),
    /// The sensor still reports no firmware after the upload.
    NotLoaded,
}

impl<'a> Image<'a> {
    /// Splits a file into body and signature, dropping the text header up to the first `0x1a`.
    ///
    /// # Errors
    /// [`ImageError`] when the file does not have that shape.
    pub fn parse(file: &'a [u8]) -> Result<Self, ImageError> {
        let start = file
            .iter()
            .position(|&b| b == 0x1a)
            .ok_or(ImageError::NoHeaderEnd)?
            + 1;
        let rest = &file[start..];
        let split = rest
            .len()
            .checked_sub(SIGNATURE_LEN)
            .filter(|&n| n > 0)
            .ok_or(ImageError::TooShort)?;
        let (body, signature) = rest.split_at(split);
        Ok(Self { body, signature })
    }
}

/// Read-only: is firmware loaded, and does `image` fit partition 2?
///
/// # Errors
/// [`UploadError`] on a channel or command failure, a missing or too small partition.
pub fn check<C: Channel>(ch: &mut C, image: &Image) -> Result<Plan, UploadError<C::Error>> {
    if let Some(info) = fw_info(ch)? {
        return Ok(Plan::AlreadyLoaded(info));
    }
    let reply = ask(ch, &[0x3e])?;
    let flash = FlashInfo::parse(&reply).map_err(|e| UploadError::Command("flash info (3e)", e))?;
    let partition = flash
        .partitions
        .iter()
        .find(|p| p.id == FWEXT_PARTITION)
        .ok_or(UploadError::NoPartition)?
        .size;
    if usize::try_from(partition).is_ok_and(|size| image.body.len() <= size) {
        Ok(Plan::Upload {
            partition_size: partition,
        })
    } else {
        Err(UploadError::TooLarge {
            body: image.body.len(),
            partition,
        })
    }
}

/// Writes `image` unless firmware is already loaded; returns the firmware info afterwards.
/// The caller then reboots the sensor ([`sensor::REBOOT`]), as python-validity does.
///
/// # Errors
/// [`UploadError`]; nothing is written if [`check`] fails or the register check fails.
pub fn upload<C: Channel>(ch: &mut C, image: &Image) -> Result<Plan, UploadError<C::Error>> {
    if let plan @ Plan::AlreadyLoaded(_) = check(ch, image)? {
        return Ok(plan);
    }
    prepare(ch)?;
    for (chunk, addr) in image
        .body
        .chunks(WRITE_CHUNK)
        .zip((0..).step_by(WRITE_CHUNK))
    {
        write_chunk(ch, addr, chunk)?;
    }
    let reply = ask(
        ch,
        &flash::signature_command(FWEXT_PARTITION, image.signature),
    )?;
    status(&reply, "write_fw_signature (42)")?;
    fw_info(ch)?
        .map(Plan::Uploaded)
        .ok_or(UploadError::NotLoaded)
}

/// The register dance and `identify_sensor` python-validity does before writing.
fn prepare<C: Channel>(ch: &mut C) -> Result<(), UploadError<C::Error>> {
    let (addr, value) = PREP_REG;
    status(
        &ask(ch, &sensor::write_reg32_command(addr, value))?,
        "write_hw_reg32 (08)",
    )?;
    let reply = ask(ch, &sensor::read_reg32_command(STATE_REG))?;
    match sensor::parse_reg32(&reply) {
        Ok(2 | 3) => {}
        Ok(other) => return Err(UploadError::UnexpectedRegister(other)),
        Err(e) => return Err(UploadError::Command("read_hw_reg32 (07)", e)),
    }
    let reply = ask(ch, &sensor::IDENTIFY)?;
    sensor::parse_identify(&reply).map_err(|e| UploadError::Command("identify_sensor (75)", e))?;
    Ok(())
}

/// One `write_flash`: enable, write, then always commit (python-validity's `finally`).
///
/// Unlike python-validity, a failed `db_write_enable` stops the upload instead of being ignored.
fn write_chunk<C: Channel>(
    ch: &mut C,
    addr: u32,
    chunk: &[u8],
) -> Result<(), UploadError<C::Error>> {
    status(&ask(ch, DB_WRITE_ENABLE)?, "db_write_enable")?;
    let written = ask(ch, &flash::write_command(FWEXT_PARTITION, addr, chunk))
        .and_then(|reply| status(&reply, "write_flash (41)"));
    let committed = ask(ch, &flash::CLEANUP).and_then(|reply| {
        flash::check_cleanup(&reply).map_err(|e| UploadError::Command("call_cleanups (1a)", e))
    });
    written.and(committed)
}

fn fw_info<C: Channel>(ch: &mut C) -> Result<Option<FwInfo>, UploadError<C::Error>> {
    let reply = ask(ch, &[0x43, FWEXT_PARTITION])?;
    FwInfo::parse(&reply).map_err(|e| UploadError::Command("firmware info (43 02)", e))
}

fn ask<C: Channel>(ch: &mut C, command: &[u8]) -> Result<Vec<u8>, UploadError<C::Error>> {
    ch.cmd(command).map_err(UploadError::Channel)
}

fn status<E>(reply: &[u8], name: &'static str) -> Result<(), UploadError<E>> {
    command::payload(reply)
        .map(|_| ())
        .map_err(|e| UploadError::Command(name, e))
}

#[cfg(test)]
mod tests;
