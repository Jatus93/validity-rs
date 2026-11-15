//! An open TLS channel to the sensor over a [`Transport`] (python-validity's `Tls.open`
//! driving the handshake, then `Tls.app` for every command).
//!
//! Handshake flights go out as the plain USB command `44 00 00 00 || records`; once the
//! channel is up, each command is one protected application-data record, with no prefix.

use p256::PublicKey;
use rand_core::CryptoRngCore;

use super::handshake::{self, ClientIdentity, HandshakeError};
use super::keys::SessionKeys;
use super::record::{self, ContentType, IV_LEN};
use super::wire::{self, WireError};
use crate::transport::{Transport, TransportError};

/// USB command that carries handshake flights.
const TLS_HANDSHAKE_CMD: [u8; 4] = [0x44, 0x00, 0x00, 0x00];
/// Application-data record type.
const APPLICATION_DATA: u8 = 0x17;

/// Why the channel failed.
#[derive(Debug)]
pub enum SessionError {
    /// USB failure.
    Transport(TransportError),
    /// The handshake failed.
    Handshake(HandshakeError),
    /// A reply had bad framing or a non-application-data record.
    Unexpected,
    /// A reply record failed its padding/MAC check.
    BadRecord,
}

/// An established channel: commands are protected with the session keys.
pub struct Session<T, R> {
    transport: T,
    rng: R,
    keys: SessionKeys,
}

impl<T: Transport, R: CryptoRngCore> Session<T, R> {
    /// Runs the handshake over `transport` with the pairing identity and sensor key.
    ///
    /// # Errors
    /// [`SessionError`] on USB failure or when the handshake fails.
    pub fn open(
        transport: T,
        rng: R,
        identity: &ClientIdentity,
        sensor_key: &PublicKey,
    ) -> Result<Self, SessionError> {
        let (mut transport, mut rng) = (transport, rng);
        let (state, hello) = handshake::start(identity, sensor_key, &mut rng);
        let reply = handshake_cmd(&mut transport, &hello)?;
        let (state, flight) = state
            .on_server_hello(&reply, &mut rng)
            .map_err(SessionError::Handshake)?;
        let reply = handshake_cmd(&mut transport, &flight)?;
        let keys = state
            .on_server_finished(&reply)
            .map_err(SessionError::Handshake)?;
        Ok(Self {
            transport,
            rng,
            keys,
        })
    }

    /// Sends `command` through the channel and returns the decrypted reply.
    ///
    /// # Errors
    /// [`SessionError`] on USB failure or a bad reply.
    pub fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, SessionError> {
        let mut iv = [0; IV_LEN];
        self.rng.fill_bytes(&mut iv);
        let sealed = record::seal(
            &self.keys.host_to_sensor,
            ContentType::ApplicationData,
            command,
            &iv,
        )
        .map_err(|_| SessionError::Unexpected)?;
        let reply = self
            .transport
            .cmd(&wire::record(APPLICATION_DATA, &sealed))
            .map_err(SessionError::Transport)?;
        self.open_reply(&reply)
    }

    /// Decrypts every application-data record of a reply, concatenated.
    fn open_reply(&self, reply: &[u8]) -> Result<Vec<u8>, SessionError> {
        let records =
            wire::parse_records(reply).map_err(|_: WireError| SessionError::Unexpected)?;
        let mut out = Vec::new();
        for (content_type, body) in records {
            if content_type != APPLICATION_DATA {
                return Err(SessionError::Unexpected);
            }
            let plain = record::open(
                &self.keys.sensor_to_host,
                ContentType::ApplicationData,
                body,
            )
            .map_err(|_| SessionError::BadRecord)?;
            out.extend(plain);
        }
        Ok(out)
    }
}

impl<T: Transport, R: CryptoRngCore> crate::command::Channel for Session<T, R> {
    type Error = SessionError;
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, SessionError> {
        Session::cmd(self, command)
    }
}

impl<T: Transport, R: CryptoRngCore> crate::command::ImageChannel for Session<T, R> {
    /// Image data comes in clear on its own endpoint, outside the TLS records.
    fn read_image(&mut self) -> Result<Vec<u8>, SessionError> {
        self.transport.read_image().map_err(SessionError::Transport)
    }

    fn wait_interrupt(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<Option<Vec<u8>>, SessionError> {
        self.transport
            .wait_interrupt(timeout)
            .map_err(SessionError::Transport)
    }
}

/// Sends a handshake flight wrapped in the `44 00 00 00` command.
fn handshake_cmd(transport: &mut impl Transport, flight: &[u8]) -> Result<Vec<u8>, SessionError> {
    let command = [&TLS_HANDSHAKE_CMD[..], flight].concat();
    transport.cmd(&command).map_err(SessionError::Transport)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use p256::SecretKey;
    use p256::ecdsa::SigningKey;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::{Session, SessionError};
    use crate::tls::fake_sensor::FakeSensor;
    use crate::tls::handshake::ClientIdentity;
    use crate::transport::{Transport, TransportError};

    /// Routes USB commands to the fake sensor and logs them.
    struct FakeUsb {
        sensor: FakeSensor,
        log: Log,
        tamper: bool,
    }

    impl Transport for FakeUsb {
        fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.log.borrow_mut().push(command.to_vec());
            let mut reply = match command.strip_prefix(&[0x44, 0, 0, 0][..]) {
                Some(flight) if flight[5] == 0x01 => self.sensor.answer_hello(flight),
                Some(flight) => self.sensor.answer_finish(flight),
                None => self.sensor.answer_app(command),
            };
            if self.tamper && self.sensor.keys.is_some() && command[0] == 0x17 {
                *reply.last_mut().unwrap() ^= 1;
            }
            Ok(reply)
        }
    }

    type Log = Rc<RefCell<Vec<Vec<u8>>>>;
    type Opened = Result<Session<FakeUsb, ChaCha20Rng>, SessionError>;

    fn open(tamper: bool) -> (Opened, Log) {
        let identity = ClientIdentity {
            key: SigningKey::from_slice(&[0x11; 32]).unwrap(),
            cert: vec![0xc0; 64],
        };
        let static_key = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let sensor_key = static_key.public_key();
        let sensor = FakeSensor::new(
            static_key,
            *identity.key.verifying_key(),
            identity.cert.clone(),
        );
        let log = Rc::default();
        let usb = FakeUsb {
            sensor,
            log: Rc::clone(&log),
            tamper,
        };
        let rng = ChaCha20Rng::seed_from_u64(9);
        (Session::open(usb, rng, &identity, &sensor_key), log)
    }

    #[test]
    fn handshake_flights_are_prefixed_and_commands_are_protected() {
        let (session, log) = open(false);
        let mut session = session.unwrap();
        assert_eq!(session.cmd(&[0x01, 0x02, 0x03]).unwrap(), [0, 0, 3, 2, 1]);
        let log = log.borrow();
        assert_eq!(log.len(), 3);
        assert!(
            log[..2]
                .iter()
                .all(|c| c.starts_with(&[0x44, 0, 0, 0, 0x16, 3, 3]))
        );
        assert_eq!(&log[2][..3], &[0x17, 3, 3]);
        assert!(
            !log[2].windows(3).any(|w| w == [1, 2, 3]),
            "command sent in clear"
        );
    }

    #[test]
    fn tampered_reply_is_rejected() {
        let (session, _) = open(true);
        let result = session.unwrap().cmd(&[0x01]);
        assert!(matches!(result, Err(SessionError::BadRecord)), "{result:?}");
    }
}
