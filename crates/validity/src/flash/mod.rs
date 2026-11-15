//! The sensor's flash: commands, operations over a channel, and the TLS pairing partition.

pub mod ops;
pub mod pairing;

use crate::command::{self, CommandError, Reader};

/// The TLS pairing data lives at the start of partition 1.
pub const TLS_PARTITION: u8 = 1;
/// python-validity reads 0x1000 bytes of it.
pub const TLS_FLASH_SIZE: u32 = 0x1000;

/// The firmware extension partition (written blocks are decrypted on the fly by the sensor).
pub const FWEXT_PARTITION: u8 = 2;
/// python-validity's `write_flash_all` block size.
pub const WRITE_CHUNK: usize = 0x1000;
/// `call_cleanups` (`1a`): commits pending flash writes.
pub const CLEANUP: [u8; 1] = [0x1a];
/// `call_cleanups` status meaning there was nothing to commit; not an error.
pub const NOTHING_TO_COMMIT: u16 = 0x0491;

/// `write_flash` command (`41`): `<BBBHLL` = 0x41, partition, 1, 0, addr, len, then the data.
///
/// # Panics
/// If `data` is longer than `u32::MAX` (callers write [`WRITE_CHUNK`]-sized pieces).
#[must_use]
pub fn write_command(partition: u8, addr: u32, data: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).expect("flash write chunk fits in u32");
    let mut cmd = vec![0x41, partition, 1, 0, 0];
    cmd.extend_from_slice(&addr.to_le_bytes());
    cmd.extend_from_slice(&len.to_le_bytes());
    cmd.extend_from_slice(data);
    cmd
}

/// `write_fw_signature` command (`42`): `<BBxH` = 0x42, partition, 0, len, then the signature.
///
/// # Panics
/// If `signature` is longer than `u16::MAX` (it is 0x100 bytes).
#[must_use]
pub fn signature_command(partition: u8, signature: &[u8]) -> Vec<u8> {
    let len = u16::try_from(signature.len()).expect("signature fits in u16");
    let mut cmd = vec![0x42, partition, 0];
    cmd.extend_from_slice(&len.to_le_bytes());
    cmd.extend_from_slice(signature);
    cmd
}

/// Checks a `call_cleanups` reply: success or "nothing to commit".
///
/// # Errors
/// [`CommandError`] for any other status.
pub fn check_cleanup(reply: &[u8]) -> Result<(), CommandError> {
    match command::payload(reply) {
        Ok(_) | Err(CommandError::Status(NOTHING_TO_COMMIT)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `read_flash` command (`40`): `<BBBHLL` = 0x40, partition, 1, 0, addr, size.
#[must_use]
pub fn read_command(partition: u8, addr: u32, size: u32) -> Vec<u8> {
    let mut cmd = vec![0x40, partition, 1, 0, 0];
    cmd.extend_from_slice(&addr.to_le_bytes());
    cmd.extend_from_slice(&size.to_le_bytes());
    cmd
}

/// Parses a `read_flash` reply: status, `u32` length, 2 unknown bytes, data.
///
/// # Errors
/// [`CommandError`] for a bad status or a reply shorter than its length field.
pub fn parse_read_reply(reply: &[u8]) -> Result<&[u8], CommandError> {
    let mut r = Reader(command::payload(reply)?);
    let len = usize::try_from(r.u32()?).map_err(|_| CommandError::Short)?;
    r.skip(2)?;
    r.0.get(..len).ok_or(CommandError::Short)
}

#[cfg(test)]
mod tests {
    use super::{check_cleanup, parse_read_reply, read_command, signature_command, write_command};
    use crate::command::CommandError;

    #[test]
    fn write_and_signature_command_layouts() {
        assert_eq!(
            hex::encode(write_command(2, 0x1000, &[0xaa, 0xbb])),
            "41020100000010000002000000aabb"
        );
        assert_eq!(
            hex::encode(signature_command(2, &[0xcc; 3])),
            "4202000300cccccc"
        );
    }

    #[test]
    fn cleanup_accepts_nothing_to_commit_only() {
        assert_eq!(check_cleanup(&[0, 0]), Ok(()));
        assert_eq!(check_cleanup(&[0x91, 0x04]), Ok(()));
        assert_eq!(
            check_cleanup(&[0x01, 0x04]),
            Err(CommandError::Status(0x0401))
        );
    }

    #[test]
    fn read_command_layout() {
        assert_eq!(
            hex::encode(read_command(1, 0x10, 0x1000)),
            "40010100001000000000100000"
        );
    }

    #[test]
    fn read_reply_returns_exactly_the_announced_bytes() {
        let reply = [0, 0, 3, 0, 0, 0, 0xee, 0xee, 1, 2, 3, 4];
        assert_eq!(parse_read_reply(&reply), Ok(&[1, 2, 3][..]));
        assert_eq!(parse_read_reply(&reply[..10]), Err(CommandError::Short));
    }
}
