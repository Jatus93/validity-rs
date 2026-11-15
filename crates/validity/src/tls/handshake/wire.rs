//! TLS framing: 5-byte record headers and 4-byte handshake message headers.
//!
//! Stricter than python-validity, which zero-pads truncated headers and slices short
//! bodies: any truncation here is [`HandshakeError::Malformed`].

use super::HandshakeError;

/// `ChangeCipherSpec` record type.
pub(super) const CHANGE_CIPHER_SPEC: u8 = 0x14;
/// Plain or protected handshake record type.
pub(super) const HANDSHAKE: u8 = 0x16;

/// One record as `(content type, body)`.
pub(super) type Record<'a> = (u8, &'a [u8]);

/// Frames `body` as a TLS 1.2 record.
pub(super) fn record(content_type: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("handshake records are far below 64 KiB");
    let mut out = vec![content_type, 0x03, 0x03];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Splits `data` into records, requiring version 3.3 and exact lengths.
pub(super) fn parse_records(mut data: &[u8]) -> Result<Vec<Record<'_>>, HandshakeError> {
    let mut records = Vec::new();
    while !data.is_empty() {
        let (hdr, rest) = data.split_at_checked(5).ok_or(HandshakeError::Malformed)?;
        if hdr[1..3] != [0x03, 0x03] {
            return Err(HandshakeError::Unsupported);
        }
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let (body, rest) = rest
            .split_at_checked(len)
            .ok_or(HandshakeError::Malformed)?;
        records.push((hdr[0], body));
        data = rest;
    }
    Ok(records)
}

/// Frames `body` as a handshake message (`type`, 24-bit length).
pub(super) fn message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("handshake messages are far below 16 MiB");
    let mut out = vec![msg_type];
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// One handshake message: type, body, and the whole message (header included) for the
/// transcript hash.
pub(super) struct Message<'a> {
    pub msg_type: u8,
    pub body: &'a [u8],
    pub raw: &'a [u8],
}

/// Splits concatenated handshake messages.
pub(super) fn parse_messages(mut data: &[u8]) -> Result<Vec<Message<'_>>, HandshakeError> {
    let mut messages = Vec::new();
    while !data.is_empty() {
        let hdr = data.get(..4).ok_or(HandshakeError::Malformed)?;
        let len = usize::from(hdr[1]) << 16 | usize::from(hdr[2]) << 8 | usize::from(hdr[3]);
        let (raw, rest) = data
            .split_at_checked(4 + len)
            .ok_or(HandshakeError::Malformed)?;
        messages.push(Message {
            msg_type: hdr[0],
            body: &raw[4..],
            raw,
        });
        data = rest;
    }
    Ok(messages)
}
