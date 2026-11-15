//! A fake sensor: the server side of the handshake, written from the protocol description
//! (python-validity's `Tls.open` read as a spec) with its own framing code, so it doesn't
//! share parsing with the client under test. It reuses `tls::record`, `tls::keys` and
//! `tls::prf`, which have independent vectors.

use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use crate::tls::keys::{self, SessionKeys};
use crate::tls::prf::prf;
use crate::tls::record::{self, ContentType};

/// How the fake misbehaves, to test the client's checks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    WrongSuite,
    SkipHelloDone,
    BadFinished,
}

pub struct FakeSensor {
    pub static_key: SecretKey,
    pub client_key: VerifyingKey,
    pub cert: Vec<u8>,
    pub fault: Fault,
    server_random: [u8; 32],
    client_random: [u8; 32],
    transcript: Sha256,
    /// Keys the sensor derived, to compare with the client's.
    pub keys: Option<SessionKeys>,
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = data.split_at(n);
    *data = tail;
    head
}

/// Splits records: `(type, body)`; panics on bad framing (the fake trusts the test).
fn records(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let hdr = take(&mut data, 5);
        assert_eq!(&hdr[1..3], &[3, 3]);
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        out.push((hdr[0], take(&mut data, len).to_vec()));
    }
    out
}

/// Splits handshake messages: `(type, raw message including header)`.
fn messages(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let len = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
        let raw = take(&mut data, 4 + len);
        out.push((raw[0], raw.to_vec()));
    }
    out
}

fn record(t: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).unwrap().to_be_bytes();
    [&[t, 3, 3, len[0], len[1]], body].concat()
}

fn message(t: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&[t, len[1], len[2], len[3]], body].concat()
}

impl FakeSensor {
    pub fn new(static_key: SecretKey, client_key: VerifyingKey, cert: Vec<u8>) -> Self {
        Self {
            static_key,
            client_key,
            cert,
            fault: Fault::None,
            server_random: core::array::from_fn(|i| 0xb0 ^ u8::try_from(i).unwrap()),
            client_random: [0; 32],
            transcript: Sha256::new(),
            keys: None,
        }
    }

    /// Answers the `ClientHello` flight with `ServerHello`, `CertificateRequest`, `Done`.
    pub fn answer_hello(&mut self, flight: &[u8]) -> Vec<u8> {
        let recs = records(flight);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].0, 0x16);
        let msgs = messages(&recs[0].1);
        assert_eq!(msgs.len(), 1);
        let (t, hello) = &msgs[0];
        assert_eq!(*t, 0x01);
        assert_eq!(&hello[4..6], &[3, 3]);
        self.client_random.copy_from_slice(&hello[6..38]);
        self.transcript.update(hello);

        let suite: &[u8] = if self.fault == Fault::WrongSuite {
            &[0x00, 0x3d]
        } else {
            &[0xc0, 0x05]
        };
        let sid = [0x07, 1, 2, 3, 4, 5, 6, 7];
        let server_hello = [&[3, 3][..], &self.server_random, &sid, suite, &[0]].concat();
        let mut body = message(0x02, &server_hello);
        body.extend(message(0x0d, &[0x01, 0x40, 0, 0]));
        if self.fault != Fault::SkipHelloDone {
            body.extend(message(0x0e, &[]));
        }
        self.transcript.update(&body);
        record(0x16, &body)
    }

    /// Checks the client's second flight and answers `ChangeCipherSpec` + `{Finished}`.
    pub fn answer_finish(&mut self, flight: &[u8]) -> Vec<u8> {
        let recs = records(flight);
        let kinds: Vec<u8> = recs.iter().map(|r| r.0).collect();
        assert_eq!(kinds, [0x16, 0x14, 0x16]);
        assert_eq!(recs[1].1, [0x01]);
        let msgs = messages(&recs[0].1);
        let kinds: Vec<u8> = msgs.iter().map(|m| m.0).collect();
        assert_eq!(kinds, [0x0b, 0x10, 0x0f]);

        let len = u16::try_from(self.cert.len()).unwrap().to_be_bytes();
        let expected_cert = [
            &[0, len[0], len[1], 0, len[0], len[1], 0xac, 0x16],
            &self.cert[..],
        ]
        .concat();
        assert_eq!(&msgs[0].1[4..], &expected_cert[..]);
        let client_eph = PublicKey::from_sec1_bytes(&msgs[1].1[4..]).unwrap();
        self.transcript.update(&msgs[0].1);
        self.transcript.update(&msgs[1].1);
        let signature = Signature::from_der(&msgs[2].1[4..]).unwrap();
        let hash = self.transcript.clone().finalize();
        self.client_key.verify_prehash(&hash, &signature).unwrap();
        self.transcript.update(&msgs[2].1);

        let shared =
            p256::ecdh::diffie_hellman(self.static_key.to_nonzero_scalar(), client_eph.as_affine());
        let master = keys::master_secret(
            shared.raw_secret_bytes(),
            &self.client_random,
            &self.server_random,
        );
        let keys = keys::session_keys(&master, &self.client_random, &self.server_random);
        let hash = self.transcript.clone().finalize();

        let finished =
            record::open(&keys.host_to_sensor, ContentType::Handshake, &recs[2].1).unwrap();
        let client_vd = prf(
            &*master,
            &[b"client finished".as_slice(), &hash].concat(),
            12,
        );
        assert_eq!(finished, message(0x14, &client_vd));

        let mut server_vd = prf(
            &*master,
            &[b"server finished".as_slice(), &hash].concat(),
            12,
        );
        if self.fault == Fault::BadFinished {
            server_vd[0] ^= 1;
        }
        let sealed = record::seal(
            &keys.sensor_to_host,
            ContentType::Handshake,
            &message(0x14, &server_vd),
            &[0x5a; 16],
        )
        .unwrap();
        self.keys = Some(keys);
        [record(0x14, &[1]), record(0x16, &sealed)].concat()
    }

    /// Answers one application-data command with `00 00 || command reversed`.
    pub fn answer_app(&self, flight: &[u8]) -> Vec<u8> {
        let keys = self.keys.as_ref().expect("handshake done");
        let recs = records(flight);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].0, 0x17);
        let mut command = record::open(
            &keys.host_to_sensor,
            ContentType::ApplicationData,
            &recs[0].1,
        )
        .unwrap();
        command.reverse();
        let reply = [&[0, 0][..], &command].concat();
        let sealed = record::seal(
            &keys.sensor_to_host,
            ContentType::ApplicationData,
            &reply,
            &[0x6b; 16],
        )
        .unwrap();
        record(0x17, &sealed)
    }
}
