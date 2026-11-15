//! Bodies of the handshake messages, laid out exactly as python-validity's `make_*` and
//! checked as its `handle_*` (quirks included and marked).

use p256::PublicKey;
use p256::elliptic_curve::sec1::ToEncodedPoint;

use super::HandshakeError;
use crate::tls::keys::RANDOM_LEN;

/// `TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA`, the only suite the sensor accepts.
const SUITE: [u8; 2] = [0xc0, 0x05];
/// `CertificateRequest` sign+hash algorithm python-validity accepts (`0x0140`).
const CERT_REQ_ALGO: [u8; 2] = [0x01, 0x40];

/// `ClientHello` body: TLS 1.2, our random, a 7-byte zero session id, three suites, no
/// compression, `truncated_hmac` and `ec_point_formats` extensions.
pub(super) fn client_hello(random: &[u8; RANDOM_LEN]) -> Vec<u8> {
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(random);
    b.extend_from_slice(&[0x07, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&[0x00, 0x06, 0xc0, 0x05, 0x00, 0x3d, 0x00, 0x8d]);
    b.push(0x00); // no compression methods
    // Quirk (python-validity: "-2? WHY?!"): the extensions length is 2 short (10, not 12).
    b.extend_from_slice(&[0x00, 0x0a]);
    b.extend_from_slice(&[0x00, 0x04, 0x00, 0x02, 0x00, 0x17]); // truncated_hmac
    b.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // ec_point_formats: uncompressed
    b
}

/// Checks a `ServerHello` body and returns the server random.
pub(super) fn parse_server_hello(body: &[u8]) -> Result<[u8; RANDOM_LEN], HandshakeError> {
    let (version, rest) = body.split_at_checked(2).ok_or(HandshakeError::Malformed)?;
    if version != [0x03, 0x03] {
        return Err(HandshakeError::Unsupported);
    }
    let (random, rest) = rest
        .split_at_checked(RANDOM_LEN)
        .ok_or(HandshakeError::Malformed)?;
    let (&sid_len, rest) = rest.split_first().ok_or(HandshakeError::Malformed)?;
    let rest = rest
        .get(usize::from(sid_len)..)
        .ok_or(HandshakeError::Malformed)?;
    match rest {
        [s0, s1, 0x00] if [*s0, *s1] == SUITE => Ok(random.try_into().expect("split at 32")),
        [_, _, _] => Err(HandshakeError::Unsupported),
        _ => Err(HandshakeError::Malformed),
    }
}

/// Checks a `CertificateRequest`: our algorithm, no CA list.
pub(super) fn check_cert_request(body: &[u8]) -> Result<(), HandshakeError> {
    match body {
        [a0, a1, 0x00, 0x00] if [*a0, *a1] == CERT_REQ_ALGO => Ok(()),
        [_, _, _, _] => Err(HandshakeError::Unsupported),
        _ => Err(HandshakeError::Malformed),
    }
}

/// `Certificate` body. Quirk kept from python-validity: both length fields hold the length
/// of the bare certificate, not of what follows them, and the cert is prefixed `ac 16`.
pub(super) fn certificate(cert: &[u8]) -> Vec<u8> {
    let len = u16::try_from(cert.len()).expect("the pairing certificate is a few hundred bytes");
    let mut b = Vec::with_capacity(cert.len() + 8);
    for _ in 0..2 {
        b.push(0x00);
        b.extend_from_slice(&len.to_be_bytes());
    }
    b.extend_from_slice(&[0xac, 0x16]);
    b.extend_from_slice(cert);
    b
}

/// `ClientKeyExchange` body: the uncompressed SEC1 point `04 || x || y`.
///
/// python-validity strips leading zero bytes of x and y (its `to_bytes`), producing a
/// malformed point about 1 time in 128; we always send 32-byte coordinates.
pub(super) fn client_key_exchange(public: &PublicKey) -> Vec<u8> {
    public.to_encoded_point(false).as_bytes().to_vec()
}
