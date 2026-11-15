//! Read-only identification: ROM info (`01`), flash layout (`3e`) and firmware info (`43 02`),
//! the plain commands python-validity sends before any setup. Nothing here writes or resets.

use crate::command::{self, CommandError, Reader};
use crate::transport::{Transport, TransportError};

/// `RomInfo.get` (`01`).
#[derive(Debug, PartialEq, Eq)]
pub struct RomInfo {
    /// ROM build timestamp (Unix time).
    pub timestamp: u32,
    /// ROM build number.
    pub build: u32,
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u8,
    /// Product id.
    pub product: u8,
    /// Unknown (python-validity `u1`).
    pub u1: u8,
}

/// One flash partition from `get_flash_info` (`3e`).
#[derive(Debug, PartialEq, Eq)]
pub struct Partition {
    /// Partition id.
    pub id: u8,
    /// Partition type.
    pub kind: u8,
    /// Access level.
    pub access_lvl: u16,
    /// Byte offset in flash.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
}

/// `get_flash_info` (`3e`): JEDEC ids, geometry and partition table.
#[derive(Debug, PartialEq, Eq)]
pub struct FlashInfo {
    /// Flash chip JEDEC ids.
    pub jedec_id: (u16, u16),
    /// Number of erase blocks.
    pub blocks: u16,
    /// Erase block size in bytes.
    pub block_size: u16,
    /// Partition table.
    pub partitions: Vec<Partition>,
}

/// One firmware module from `get_fw_info`.
#[derive(Debug, PartialEq, Eq)]
pub struct FwModule {
    /// Module type.
    pub kind: u16,
    /// Module subtype.
    pub subtype: u16,
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
    /// Size in bytes.
    pub size: u32,
}

/// `get_fw_info(2)` (`43 02`), the firmware extension partition.
#[derive(Debug, PartialEq, Eq)]
pub struct FwInfo {
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
    /// Build timestamp (Unix time).
    pub build_time: u32,
    /// Loaded modules.
    pub modules: Vec<FwModule>,
}

/// Everything the probe learned.
#[derive(Debug)]
pub struct Report {
    /// ROM info.
    pub rom: RomInfo,
    /// Flash layout.
    pub flash: FlashInfo,
    /// `None`: no firmware extension loaded (reply `b0 04`).
    pub firmware: Option<FwInfo>,
}

/// Why probing failed.
#[derive(Debug)]
pub enum ProbeError {
    /// USB failure.
    Transport(TransportError),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
}

impl RomInfo {
    /// Parses a `01` reply (`<LLBBxBxxxB` after the status).
    ///
    /// # Errors
    /// [`CommandError`] for a bad status or short reply.
    pub fn parse(reply: &[u8]) -> Result<Self, CommandError> {
        let mut r = Reader(command::payload(reply)?);
        let (timestamp, build) = (r.u32()?, r.u32()?);
        let (major, minor) = (r.u8()?, r.u8()?);
        r.skip(1)?;
        let product = r.u8()?;
        r.skip(3)?;
        let u1 = r.u8()?;
        Ok(Self {
            timestamp,
            build,
            major,
            minor,
            product,
            u1,
        })
    }
}

impl FlashInfo {
    /// Parses a `3e` reply: 7×`u16` header, then `<BBHLL` per partition.
    ///
    /// # Errors
    /// [`CommandError`] for a bad status or short reply.
    pub fn parse(reply: &[u8]) -> Result<Self, CommandError> {
        let mut r = Reader(command::payload(reply)?);
        let jedec_id = (r.u16()?, r.u16()?);
        let blocks = r.u16()?;
        r.skip(2)?;
        let block_size = r.u16()?;
        r.skip(2)?;
        let partitions = (0..r.u16()?)
            .map(|_| {
                Ok(Partition {
                    id: r.u8()?,
                    kind: r.u8()?,
                    access_lvl: r.u16()?,
                    offset: r.u32()?,
                    size: r.u32()?,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            jedec_id,
            blocks,
            block_size,
            partitions,
        })
    }
}

impl FwInfo {
    /// Parses a `43 02` reply; `Ok(None)` when no firmware extension is loaded.
    ///
    /// # Errors
    /// [`CommandError`] for a bad status or short reply.
    pub fn parse(reply: &[u8]) -> Result<Option<Self>, CommandError> {
        if reply == [0xb0, 0x04] {
            return Ok(None); // status 0x04b0: normal before the firmware is uploaded
        }
        let mut r = Reader(command::payload(reply)?);
        let (major, minor, count, build_time) = (r.u16()?, r.u16()?, r.u16()?, r.u32()?);
        let modules = (0..count)
            .map(|_| {
                Ok(FwModule {
                    kind: r.u16()?,
                    subtype: r.u16()?,
                    major: r.u16()?,
                    minor: r.u16()?,
                    size: r.u32()?,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Some(Self {
            major,
            minor,
            build_time,
            modules,
        }))
    }
}

/// Runs the three read-only commands.
///
/// # Errors
/// [`ProbeError`] on USB failure or an unexpected reply.
pub fn probe(transport: &mut impl Transport) -> Result<Report, ProbeError> {
    let mut ask = |name: &'static str, command: &[u8]| {
        let reply = transport.cmd(command).map_err(ProbeError::Transport)?;
        Ok::<_, ProbeError>((name, reply))
    };
    let fail = |name| move |e| ProbeError::Command(name, e);
    let (name, reply) = ask("rom info (01)", &[0x01])?;
    let rom = RomInfo::parse(&reply).map_err(fail(name))?;
    let (name, reply) = ask("flash info (3e)", &[0x3e])?;
    let flash = FlashInfo::parse(&reply).map_err(fail(name))?;
    let (name, reply) = ask("firmware info (43 02)", &[0x43, 0x02])?;
    let firmware = FwInfo::parse(&reply).map_err(fail(name))?;
    Ok(Report {
        rom,
        flash,
        firmware,
    })
}

#[cfg(test)]
mod tests;
