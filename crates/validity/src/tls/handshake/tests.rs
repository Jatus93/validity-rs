use p256::SecretKey;
use p256::ecdsa::SigningKey;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{ClientIdentity, HandshakeError, start};
use crate::tls::fake_sensor::{FakeSensor, Fault};
use crate::tls::keys::SessionKeys;

fn identity() -> ClientIdentity {
    ClientIdentity {
        key: SigningKey::from_bytes(&[0x11; 32].into()).unwrap(),
        cert: (0..=200u8).collect(),
    }
}

fn sensor(identity: &ClientIdentity, fault: Fault) -> FakeSensor {
    let static_key = SecretKey::from_bytes(&[0x22; 32].into()).unwrap();
    let mut s = FakeSensor::new(
        static_key,
        *identity.key.verifying_key(),
        identity.cert.clone(),
    );
    s.fault = fault;
    s
}

/// Runs a full handshake; returns every flight the client sent and the outcome.
fn run(
    fault: Fault,
    seed: u64,
) -> (
    Vec<Vec<u8>>,
    Result<SessionKeys, HandshakeError>,
    FakeSensor,
) {
    let identity = identity();
    let mut sensor = sensor(&identity, fault);
    let sensor_pub = sensor.static_key.public_key();
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (state, hello) = start(&identity, &sensor_pub, &mut rng);
    let reply = sensor.answer_hello(&hello);
    let (state, flight2) = match state.on_server_hello(&reply, &mut rng) {
        Ok(next) => next,
        Err(e) => return (vec![hello], Err(e), sensor),
    };
    let reply = sensor.answer_finish(&flight2);
    (
        vec![hello, flight2],
        state.on_server_finished(&reply),
        sensor,
    )
}

#[test]
fn completes_against_the_fake_sensor_with_matching_keys() {
    let (_, result, sensor) = run(Fault::None, 1);
    let client = result.unwrap();
    let server = sensor.keys.unwrap();
    assert_eq!(client.host_to_sensor.mac_key, server.host_to_sensor.mac_key);
    assert_eq!(client.host_to_sensor.enc_key, server.host_to_sensor.enc_key);
    assert_eq!(client.sensor_to_host.mac_key, server.sensor_to_host.mac_key);
    assert_eq!(client.sensor_to_host.enc_key, server.sensor_to_host.enc_key);
}

#[test]
fn client_hello_is_byte_exact_with_the_reference_layout() {
    let (flights, _, _) = run(Fault::None, 2);
    let hello = &flights[0];
    // record hdr, msg hdr, version; random at 11..43; then session id, suites, ext.
    assert_eq!(
        hex::encode(&hello[..11]),
        "160303004501000041".to_owned() + "0303"
    );
    assert_eq!(
        hex::encode(&hello[43..]),
        "0700000000000000\
         0006c005003d008d\
         00\
         000a\
         000400020017\
         000b00020100"
    );
}

#[test]
fn replays_byte_for_byte_with_the_same_randomness() {
    let (a, _, _) = run(Fault::None, 3);
    let (b, _, _) = run(Fault::None, 3);
    let (c, _, _) = run(Fault::None, 4);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn rejects_an_unsupported_cipher_suite() {
    assert_eq!(
        run(Fault::WrongSuite, 5).1.err(),
        Some(HandshakeError::Unsupported)
    );
}

#[test]
fn rejects_a_server_flight_without_hello_done() {
    assert_eq!(
        run(Fault::SkipHelloDone, 6).1.err(),
        Some(HandshakeError::Unexpected)
    );
}

#[test]
fn rejects_a_wrong_server_finished() {
    assert_eq!(
        run(Fault::BadFinished, 7).1.err(),
        Some(HandshakeError::BadFinished)
    );
}

#[test]
fn rejects_truncated_and_tampered_replies() {
    let identity = identity();
    let sensor_pub = sensor(&identity, Fault::None).static_key.public_key();
    let mut rng = ChaCha20Rng::seed_from_u64(8);
    let truncated = [0x16, 0x03, 0x03, 0x00, 0x10, 0x02];
    let (state, _) = start(&identity, &sensor_pub, &mut rng);
    let result = state.on_server_hello(&truncated, &mut rng).map(|_| ());
    assert_eq!(result, Err(HandshakeError::Malformed));

    let mut sensor = sensor(&identity, Fault::None);
    let (state, hello) = start(&identity, &sensor_pub, &mut rng);
    let reply = sensor.answer_hello(&hello);
    let (state, flight2) = state.on_server_hello(&reply, &mut rng).unwrap();
    let mut reply = sensor.answer_finish(&flight2);
    let last = reply.len() - 1;
    reply[last] ^= 1;
    assert_eq!(
        state.on_server_finished(&reply).err(),
        Some(HandshakeError::BadRecord)
    );
}

/// The fake sensor's valid `ServerHello` and `Finished` replies for one handshake.
fn valid_replies() -> (Vec<u8>, Vec<u8>) {
    let identity = identity();
    let mut sensor = sensor(&identity, Fault::None);
    let sensor_pub = sensor.static_key.public_key();
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let (state, hello) = start(&identity, &sensor_pub, &mut rng);
    let server_hello = sensor.answer_hello(&hello);
    let (_, flight2) = state.on_server_hello(&server_hello, &mut rng).unwrap();
    (server_hello, sensor.answer_finish(&flight2))
}

proptest::proptest! {
    // Each case runs ECDH and ECDSA: fewer cases keep `cargo test` quick.
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    /// A damaged `ServerHello` flight is an error, never a panic.
    #[test]
    fn a_damaged_server_hello_never_panics(at: usize, byte: u8, cut in 0usize..2048) {
        let (hello, _) = valid_replies();
        let reply = crate::robustness_tests::mutate(&hello, at, byte, cut);
        let identity = identity();
        let sensor_pub = sensor(&identity, Fault::None).static_key.public_key();
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (state, _) = start(&identity, &sensor_pub, &mut rng);
        let _ = state.on_server_hello(&reply, &mut rng);
    }

    /// A damaged `Finished` flight is rejected (it is MAC'd), never a panic.
    #[test]
    fn a_damaged_server_finished_is_rejected(at: usize, byte: u8, cut in 0usize..512) {
        let (hello, finished) = valid_replies();
        let reply = crate::robustness_tests::mutate(&finished, at, byte, cut);
        proptest::prop_assume!(reply != finished);
        let identity = identity();
        let sensor_pub = sensor(&identity, Fault::None).static_key.public_key();
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (state, _) = start(&identity, &sensor_pub, &mut rng);
        let (state, _) = state.on_server_hello(&hello, &mut rng).unwrap();
        proptest::prop_assert!(state.on_server_finished(&reply).is_err());
    }
}
