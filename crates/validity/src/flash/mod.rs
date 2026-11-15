//! The sensor's flash: read commands and the TLS pairing partition.

pub mod pairing;

use crate::command::{self, CommandError, Reader};

/// The TLS pairing data lives at the start of partition 1.
pub const TLS_PARTITION: u8 = 1;
/// python-validity reads 0x1000 bytes of it.
pub const TLS_FLASH_SIZE: u32 = 0x1000;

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
    use super::{parse_read_reply, read_command};
    use crate::command::CommandError;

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
