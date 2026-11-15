//! `get_factory_bits` (`6f`): per-unit calibration values burnt in at the factory. Read-only.

use std::collections::BTreeMap;

use crate::command::{self, CommandError, Reader};

/// The tag python-validity reads (`0x0e00`).
pub const CALIBRATION_TAG: u16 = 0x0e00;
/// Subtag holding the factory calibration values.
pub const SUBTAG_VALUES: u16 = 3;
/// Optional subtag holding factory calibration data.
pub const SUBTAG_DATA: u16 = 7;

/// `<BHHL` = 0x6f, tag, 0, 0.
#[must_use]
pub fn command(tag: u16) -> Vec<u8> {
    let mut cmd = vec![0x6f];
    cmd.extend_from_slice(&tag.to_le_bytes());
    cmd.extend_from_slice(&[0; 6]);
    cmd
}

/// Parses the reply into subtag → value. Entries are `<LHHHH` (ptr, len, tag, subtag, flags)
/// followed by `len` bytes; a later duplicate subtag replaces an earlier one, as in python.
///
/// # Errors
/// [`CommandError::Short`] for a truncated entry, [`CommandError::Unexpected`] for trailing bytes.
pub fn parse(reply: &[u8]) -> Result<BTreeMap<u16, Vec<u8>>, CommandError> {
    let mut r = Reader(command::payload(reply)?);
    r.skip(4)?;
    let entries = r.u32()?;
    let mut out = BTreeMap::new();
    for _ in 0..entries {
        r.skip(4)?;
        let len = usize::from(r.u16()?);
        r.skip(2)?;
        let subtag = r.u16()?;
        r.skip(2)?;
        let (value, rest) = r.0.split_at_checked(len).ok_or(CommandError::Short)?;
        out.insert(subtag, value.to_vec());
        r.0 = rest;
    }
    if r.0.is_empty() {
        Ok(out)
    } else {
        Err(CommandError::Unexpected)
    }
}

#[cfg(test)]
mod tests {
    use super::{command, parse};
    use crate::command::CommandError;

    // Shaped like the dump in python-validity's sensor.py comment above `get_factory_bits`.
    fn reply(trailing: &[u8]) -> Vec<u8> {
        let mut r = vec![0, 0, 0x88, 0x0d, 0, 0, 2, 0, 0, 0];
        for (subtag, value) in [
            (3_u16, &[7_u8, 0, 0, 0, 0x7e, 0x7f][..]),
            (8, &[0xdb, 0][..]),
        ] {
            r.extend(8_u32.to_le_bytes());
            r.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
            r.extend(0x0e00_u16.to_le_bytes());
            r.extend(subtag.to_le_bytes());
            r.extend(0x8000_u16.to_le_bytes());
            r.extend(value);
        }
        r.extend(trailing);
        r
    }

    #[test]
    fn command_layout() {
        assert_eq!(hex::encode(command(0x0e00)), "6f000e000000000000");
    }

    #[test]
    fn parses_entries_by_subtag() {
        let bits = parse(&reply(&[])).unwrap();
        assert_eq!(bits[&3], [7, 0, 0, 0, 0x7e, 0x7f]);
        assert_eq!(bits[&8], [0xdb, 0]);
    }

    #[test]
    fn truncated_and_trailing_bytes_are_errors() {
        let full = reply(&[]);
        assert_eq!(parse(&full[..full.len() - 1]), Err(CommandError::Short));
        assert_eq!(parse(&reply(&[0])), Err(CommandError::Unexpected));
    }
}
