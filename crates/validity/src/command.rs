//! Plain sensor command replies: a little-endian 16-bit status word, then the payload.

/// Why a command reply was rejected.
#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    /// The sensor answered with a non-zero status (`0x044f`: signature validation failed).
    Status(u16),
    /// The reply is shorter than its fixed layout.
    Short,
    /// A field holds a value the reference never expects.
    Unexpected,
}

/// Something that carries sensor commands and returns their replies: the TLS session once it
/// is open (python-validity's `tls.cmd`), or a test double.
pub trait Channel {
    /// Why a command could not be exchanged.
    type Error;
    /// Sends one command and returns its reply.
    ///
    /// # Errors
    /// [`Channel::Error`] when the exchange fails.
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// A [`Channel`] that also reaches the side endpoints: image data and interrupts.
pub trait ImageChannel: Channel {
    /// Reads one image from the data endpoint.
    ///
    /// # Errors
    /// [`Channel::Error`] when the read fails.
    fn read_image(&mut self) -> Result<Vec<u8>, Self::Error>;

    /// Waits up to `timeout` for one interrupt event; `Ok(None)` on timeout.
    ///
    /// # Errors
    /// [`Channel::Error`] when the read fails.
    fn wait_interrupt(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<Option<Vec<u8>>, Self::Error>;
}

/// Checks the status word and returns the payload after it.
///
/// # Errors
/// [`CommandError::Short`] for replies under 2 bytes, [`CommandError::Status`] otherwise.
pub fn payload(reply: &[u8]) -> Result<&[u8], CommandError> {
    let (status, rest) = reply.split_at_checked(2).ok_or(CommandError::Short)?;
    match u16::from_le_bytes([status[0], status[1]]) {
        0 => Ok(rest),
        s => Err(CommandError::Status(s)),
    }
}

/// Little-endian field reader over a reply payload; running out is [`CommandError::Short`].
pub struct Reader<'a>(pub &'a [u8]);

impl Reader<'_> {
    /// Skips `n` bytes.
    ///
    /// # Errors
    /// [`CommandError::Short`] when fewer than `n` bytes remain.
    pub fn skip(&mut self, n: usize) -> Result<(), CommandError> {
        self.take::<0>(n).map(|_| ())
    }

    /// Reads a `u8`.
    ///
    /// # Errors
    /// [`CommandError::Short`] when the payload is exhausted.
    pub fn u8(&mut self) -> Result<u8, CommandError> {
        Ok(self.take::<1>(1)?[0])
    }

    /// Reads a little-endian `u16`.
    ///
    /// # Errors
    /// [`CommandError::Short`] when the payload is exhausted.
    pub fn u16(&mut self) -> Result<u16, CommandError> {
        Ok(u16::from_le_bytes(self.take::<2>(2)?))
    }

    /// Reads a little-endian `u32`.
    ///
    /// # Errors
    /// [`CommandError::Short`] when the payload is exhausted.
    pub fn u32(&mut self) -> Result<u32, CommandError> {
        Ok(u32::from_le_bytes(self.take::<4>(4)?))
    }

    /// Consumes `n` bytes, returning the first `N` as an array (`N <= n`).
    fn take<const N: usize>(&mut self, n: usize) -> Result<[u8; N], CommandError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(CommandError::Short)?;
        self.0 = rest;
        let mut out = [0; N];
        out.copy_from_slice(&head[..N]);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{CommandError, payload};

    #[test]
    fn zero_status_yields_the_payload() {
        assert_eq!(payload(&[0, 0, 0xaa]), Ok(&[0xaa][..]));
        assert_eq!(payload(&[0, 0]), Ok(&[][..]));
    }

    #[test]
    fn non_zero_status_is_little_endian() {
        assert_eq!(payload(&[0x4f, 0x04]), Err(CommandError::Status(0x044f)));
    }

    #[test]
    fn short_reply_is_rejected() {
        assert_eq!(payload(&[0]), Err(CommandError::Short));
    }
}
