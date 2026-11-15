//! Sensor-core commands: hardware registers, `identify_sensor` and reboot.

use crate::command::{self, CommandError, Reader};

/// `identify_sensor` (`75`).
pub const IDENTIFY: [u8; 1] = [0x75];
/// `reboot` (`05 02 00`): the sensor resets and re-enumerates on USB.
pub const REBOOT: [u8; 3] = [0x05, 0x02, 0x00];

/// `read_hw_reg32` (`07`): `<BLB` = 7, addr, 4.
#[must_use]
pub fn read_reg32_command(addr: u32) -> Vec<u8> {
    let mut cmd = vec![0x07];
    cmd.extend_from_slice(&addr.to_le_bytes());
    cmd.push(4);
    cmd
}

/// `write_hw_reg32` (`08`): `<BLLB` = 8, addr, value, 4.
#[must_use]
pub fn write_reg32_command(addr: u32, value: u32) -> Vec<u8> {
    let mut cmd = vec![0x08];
    cmd.extend_from_slice(&addr.to_le_bytes());
    cmd.extend_from_slice(&value.to_le_bytes());
    cmd.push(4);
    cmd
}

/// Parses a `read_hw_reg32` reply: status, then the `u32` value.
///
/// # Errors
/// [`CommandError`] for a bad status or short reply.
pub fn parse_reg32(reply: &[u8]) -> Result<u32, CommandError> {
    Reader(command::payload(reply)?).u32()
}

/// Parses an `identify_sensor` reply (`<LHH` = zeroes, minor, major) into `(major, minor)`.
///
/// # Errors
/// [`CommandError::Unexpected`] when the leading word is not zero (python-validity raises too).
pub fn parse_identify(reply: &[u8]) -> Result<(u16, u16), CommandError> {
    let mut r = Reader(command::payload(reply)?);
    if r.u32()? != 0 {
        return Err(CommandError::Unexpected);
    }
    let minor = r.u16()?;
    Ok((r.u16()?, minor))
}

#[cfg(test)]
mod tests {
    use super::{parse_identify, parse_reg32, read_reg32_command, write_reg32_command};
    use crate::command::CommandError;

    #[test]
    fn register_command_layouts() {
        assert_eq!(hex::encode(read_reg32_command(0x8000_2080)), "078020008004");
        assert_eq!(
            hex::encode(write_reg32_command(0x8000_205c, 7)),
            "085c2000800700000004"
        );
        assert_eq!(parse_reg32(&[0, 0, 3, 0, 0, 0]), Ok(3));
    }

    #[test]
    fn identify_needs_leading_zeroes() {
        assert_eq!(
            parse_identify(&[0, 0, 0, 0, 0, 0, 2, 0, 0x0d, 0]),
            Ok((0x0d, 2))
        );
        assert_eq!(
            parse_identify(&[0, 0, 1, 0, 0, 0, 2, 0, 0x0d, 0]),
            Err(CommandError::Unexpected)
        );
    }
}
