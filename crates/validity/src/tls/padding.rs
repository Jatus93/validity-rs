//! TLS 1.2 CBC record padding (RFC 5246 §6.2.3.2), as the sensor expects it.
//!
//! `n + 1` bytes of value `n` are appended so the length becomes a multiple of the AES
//! block (16); a full block is added when it already is. Unlike python-validity's
//! `unpad`, which trusts the last byte, [`unpad`] checks every padding byte and rejects
//! malformed input instead of returning a truncated or panicking slice.

/// AES block size.
pub const BLOCK: usize = 16;

/// Why a decrypted record's padding was rejected.
#[derive(Debug, PartialEq, Eq)]
pub enum PaddingError {
    /// Input is empty or not a whole number of blocks.
    NotBlockAligned,
    /// The padding length byte points before the start of the record.
    TooLong,
    /// A padding byte differs from the padding length.
    Malformed,
}

/// Appends TLS CBC padding to `data`.
#[must_use]
pub fn pad(data: &[u8]) -> Vec<u8> {
    let fill = BLOCK - data.len() % BLOCK; // 1..=16 bytes, each holding `fill - 1`
    #[allow(clippy::cast_possible_truncation)] // fill - 1 <= 15
    let value = (fill - 1) as u8;
    let mut padded = Vec::with_capacity(data.len() + fill);
    padded.extend_from_slice(data);
    padded.resize(data.len() + fill, value);
    padded
}

/// Strips and verifies TLS CBC padding, returning the plaintext.
///
/// # Errors
/// [`PaddingError`] when `padded` is not block aligned or its padding is invalid.
pub fn unpad(padded: &[u8]) -> Result<&[u8], PaddingError> {
    if padded.is_empty() || !padded.len().is_multiple_of(BLOCK) {
        return Err(PaddingError::NotBlockAligned);
    }
    let value = padded[padded.len() - 1];
    let fill = usize::from(value) + 1;
    if fill > BLOCK || fill > padded.len() {
        return Err(PaddingError::TooLong);
    }
    let (data, padding) = padded.split_at(padded.len() - fill);
    if padding.iter().any(|&b| b != value) {
        return Err(PaddingError::Malformed);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, PaddingError, pad, unpad};

    #[test]
    fn empty_input_gets_a_full_block_of_0x0f() {
        assert_eq!(pad(b""), vec![0x0f; BLOCK]);
    }

    #[test]
    fn fifteen_bytes_get_one_zero_byte() {
        let padded = pad(&[0xaa; 15]);
        assert_eq!(padded.len(), BLOCK);
        assert_eq!(padded[15], 0x00);
    }

    #[test]
    fn aligned_input_still_gets_a_full_block() {
        let padded = pad(&[0xaa; BLOCK]);
        assert_eq!(padded.len(), 2 * BLOCK);
        assert_eq!(&padded[BLOCK..], &[0x0f; BLOCK]);
    }

    #[test]
    fn roundtrip_for_every_length_up_to_three_blocks() {
        for len in 0..=3 * BLOCK {
            let data: Vec<u8> = (0..len).map(|i| u8::try_from(i).unwrap()).collect();
            let padded = pad(&data);
            assert_eq!(padded.len() % BLOCK, 0, "len {len}");
            assert_eq!(unpad(&padded), Ok(&data[..]), "len {len}");
        }
    }

    #[test]
    fn rejects_empty_and_unaligned_input() {
        assert_eq!(unpad(b""), Err(PaddingError::NotBlockAligned));
        assert_eq!(unpad(&[0x00; 15]), Err(PaddingError::NotBlockAligned));
    }

    #[test]
    fn rejects_padding_longer_than_the_record() {
        assert_eq!(unpad(&[0x10; BLOCK]), Err(PaddingError::TooLong));
    }

    #[test]
    fn rejects_a_wrong_padding_byte() {
        let mut padded = pad(b"hello");
        let last = padded.len() - 1;
        padded[last - 1] ^= 0x01;
        assert_eq!(unpad(&padded), Err(PaddingError::Malformed));
    }
}
