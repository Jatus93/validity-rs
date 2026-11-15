//! Client side of the sensor's TLS handshake, as python-validity's `Tls.open`.
//!
//! Sans-IO typestate machine: each step takes the sensor's reply bytes and returns the next
//! flight to send. Wrapping flights in the USB `44000000` command is the caller's job.
//!
//! ```text
//! start()             → ClientHello
//! on_server_hello()   ← ServerHello, CertificateRequest, ServerHelloDone
//!                     → Certificate, ClientKeyExchange, CertificateVerify, CCS, {Finished}
//! on_server_finished()← CCS, {Finished}                       → SessionKeys
//! ```
//!
//! Protocol quirks kept from the reference: the key exchange is ECDH against the sensor's
//! *static* key from flash (`TLS_ECDH_ECDSA`), and the client `Finished` is **not** added to
//! the transcript, so both `Finished` messages are computed over the same hash.

mod messages;

#[cfg(test)]
mod tests;

use p256::PublicKey;
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::{DerSignature, SigningKey, signature::hazmat::PrehashSigner};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::keys::{self, MASTER_SECRET_LEN, RANDOM_LEN, SessionKeys};
use super::prf::prf;
use super::record::{self, ContentType, IV_LEN};
use super::wire::{self, CHANGE_CIPHER_SPEC, HANDSHAKE, WireError};

/// `Finished` verify-data length.
const VERIFY_LEN: usize = 12;

/// Handshake message types.
mod msg {
    pub const CLIENT_HELLO: u8 = 0x01;
    pub const SERVER_HELLO: u8 = 0x02;
    pub const CERTIFICATE: u8 = 0x0b;
    pub const CERTIFICATE_REQUEST: u8 = 0x0d;
    pub const SERVER_HELLO_DONE: u8 = 0x0e;
    pub const CERTIFICATE_VERIFY: u8 = 0x0f;
    pub const CLIENT_KEY_EXCHANGE: u8 = 0x10;
    pub const FINISHED: u8 = 0x14;
}

/// The host's pairing identity, as stored (encrypted) in the sensor's flash.
pub struct ClientIdentity {
    /// The client certificate's ECDSA P-256 private key.
    pub key: SigningKey,
    /// The client certificate blob, sent as-is.
    pub cert: Vec<u8>,
}

/// Why the handshake failed.
#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    /// Truncated or inconsistent framing.
    Malformed,
    /// Valid framing, but a version, suite or parameter we don't support.
    Unsupported,
    /// A message or record arrived out of order or was not expected.
    Unexpected,
    /// The sensor's encrypted `Finished` record failed its padding/MAC check.
    BadRecord,
    /// The sensor's `Finished` verify data is wrong (different keys or transcript).
    BadFinished,
}

impl From<WireError> for HandshakeError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Malformed => Self::Malformed,
            WireError::Unsupported => Self::Unsupported,
        }
    }
}

/// Waiting for the sensor's `ServerHello` flight.
pub struct AwaitingServerHello<'a> {
    identity: &'a ClientIdentity,
    sensor_key: &'a PublicKey,
    client_random: [u8; RANDOM_LEN],
    ephemeral: EphemeralSecret,
    transcript: Sha256,
}

/// Waiting for the sensor's `ChangeCipherSpec` + `Finished`.
pub struct AwaitingServerFinished {
    keys: SessionKeys,
    expected_verify: Zeroizing<[u8; VERIFY_LEN]>,
}

/// Starts a handshake with the sensor whose static ECDH key (flash block 6) is
/// `sensor_key`. Returns the state and the `ClientHello` flight.
pub fn start<'a>(
    identity: &'a ClientIdentity,
    sensor_key: &'a PublicKey,
    rng: &mut impl CryptoRngCore,
) -> (AwaitingServerHello<'a>, Vec<u8>) {
    let mut client_random = [0; RANDOM_LEN];
    rng.fill_bytes(&mut client_random);
    let ephemeral = EphemeralSecret::random(rng);
    let hello = wire::message(msg::CLIENT_HELLO, &messages::client_hello(&client_random));
    let mut transcript = Sha256::new();
    transcript.update(&hello);
    let state = AwaitingServerHello {
        identity,
        sensor_key,
        client_random,
        ephemeral,
        transcript,
    };
    (state, wire::record(HANDSHAKE, &hello))
}

impl AwaitingServerHello<'_> {
    /// Processes the `ServerHello` flight; returns the next state and the client's
    /// second flight.
    ///
    /// # Errors
    /// [`HandshakeError`] when the flight is malformed, unexpected or unsupported.
    ///
    /// # Panics
    /// Never in practice: the only sealed record is the fixed-size `Finished`.
    pub fn on_server_hello(
        mut self,
        reply: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<(AwaitingServerFinished, Vec<u8>), HandshakeError> {
        let server_random = self.read_server_flight(reply)?;
        let shared = self.ephemeral.diffie_hellman(self.sensor_key);
        let (client, server) = (&self.client_random, &server_random);
        let master = keys::master_secret(shared.raw_secret_bytes(), client, server);
        let keys = keys::session_keys(&master, client, server);
        let auth = self.client_auth_messages();
        let hash = self.transcript.finalize();
        // Quirk: the client Finished is not hashed, so both sides use the same transcript.
        let client_verify = verify_data(&master, b"client finished", &hash);
        let finished = wire::message(msg::FINISHED, client_verify.as_slice());
        let mut iv = [0; IV_LEN];
        rng.fill_bytes(&mut iv);
        let sealed = record::seal(&keys.host_to_sensor, ContentType::Handshake, &finished, &iv)
            .expect("Finished is 16 bytes");
        let flight = [
            wire::record(HANDSHAKE, &auth),
            wire::record(CHANGE_CIPHER_SPEC, &[0x01]),
            wire::record(HANDSHAKE, &sealed),
        ]
        .concat();
        let expected_verify = verify_data(&master, b"server finished", &hash);
        Ok((
            AwaitingServerFinished {
                keys,
                expected_verify,
            },
            flight,
        ))
    }

    /// Checks `ServerHello`, `CertificateRequest`, `ServerHelloDone` (in that order, possibly
    /// spread over several records), hashes them and returns the server random.
    fn read_server_flight(&mut self, reply: &[u8]) -> Result<[u8; RANDOM_LEN], HandshakeError> {
        let mut data = Vec::new();
        for (content_type, body) in wire::parse_records(reply)? {
            if content_type != HANDSHAKE {
                return Err(HandshakeError::Unexpected);
            }
            data.extend_from_slice(body);
        }
        let msgs = wire::parse_messages(&data)?;
        let [hello, cert_req, done] = msgs.as_slice() else {
            return Err(HandshakeError::Unexpected);
        };
        let types = [hello.msg_type, cert_req.msg_type, done.msg_type];
        if types
            != [
                msg::SERVER_HELLO,
                msg::CERTIFICATE_REQUEST,
                msg::SERVER_HELLO_DONE,
            ]
        {
            return Err(HandshakeError::Unexpected);
        }
        let server_random = messages::parse_server_hello(hello.body)?;
        messages::check_cert_request(cert_req.body)?;
        if !done.body.is_empty() {
            return Err(HandshakeError::Malformed);
        }
        for m in &msgs {
            self.transcript.update(m.raw);
        }
        Ok(server_random)
    }

    /// `Certificate`, `ClientKeyExchange` and `CertificateVerify` (signed over the
    /// transcript so far), each added to the transcript.
    fn client_auth_messages(&mut self) -> Vec<u8> {
        let cert = messages::certificate(&self.identity.cert);
        let kex = messages::client_key_exchange(&self.ephemeral.public_key());
        let mut out = Vec::new();
        for m in [
            wire::message(msg::CERTIFICATE, &cert),
            wire::message(msg::CLIENT_KEY_EXCHANGE, &kex),
        ] {
            self.transcript.update(&m);
            out.extend(m);
        }
        let hash = self.transcript.clone().finalize();
        let signature: DerSignature = self
            .identity
            .key
            .sign_prehash(&hash)
            .expect("SHA-256 is a valid prehash");
        let verify = wire::message(msg::CERTIFICATE_VERIFY, signature.as_bytes());
        self.transcript.update(&verify);
        out.extend(verify);
        out
    }
}

impl AwaitingServerFinished {
    /// Verifies the sensor's `Finished`; on success the channel is up.
    ///
    /// # Errors
    /// [`HandshakeError`] when the reply is malformed or the `Finished` doesn't verify.
    pub fn on_server_finished(self, reply: &[u8]) -> Result<SessionKeys, HandshakeError> {
        let records = wire::parse_records(reply)?;
        let [(CHANGE_CIPHER_SPEC, [0x01]), (HANDSHAKE, sealed)] = records.as_slice() else {
            return Err(HandshakeError::Unexpected);
        };
        let plain = record::open(&self.keys.sensor_to_host, ContentType::Handshake, sealed)
            .map_err(|_| HandshakeError::BadRecord)?;
        let msgs = wire::parse_messages(&plain)?;
        let [finished] = msgs.as_slice() else {
            return Err(HandshakeError::Unexpected);
        };
        if finished.msg_type != msg::FINISHED || finished.body.len() != VERIFY_LEN {
            return Err(HandshakeError::Unexpected);
        }
        if !bool::from(finished.body.ct_eq(self.expected_verify.as_slice())) {
            return Err(HandshakeError::BadFinished);
        }
        Ok(self.keys)
    }
}

/// `Finished` verify data: `PRF(master, label || transcript hash)[..12]`.
fn verify_data(
    master: &[u8; MASTER_SECRET_LEN],
    label: &[u8],
    hash: &[u8],
) -> Zeroizing<[u8; VERIFY_LEN]> {
    let out = Zeroizing::new(prf(master, &[label, hash].concat(), VERIFY_LEN));
    let mut verify = Zeroizing::new([0; VERIFY_LEN]);
    verify.copy_from_slice(&out);
    verify
}
