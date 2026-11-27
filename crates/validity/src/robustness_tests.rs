//! Property tests: every parser of bytes that come from the sensor, its flash or a firmware
//! file returns an error on garbage instead of panicking. A panic on the daemon's sensor
//! thread would take fingerprint login down, so this is a robustness contract, not style.
//! Inputs are random bytes, random bytes behind an OK status (to get past the status check),
//! and single-byte mutations or truncations of a valid fixture (to reach the deep paths).

use proptest::prelude::*;

use crate::capture::{factory, timeslot};
use crate::flash::{self, pairing};
use crate::probe::{FlashInfo, FwInfo, RomInfo};
use crate::scan::{enroll, identify};
use crate::sid::Sid;
use crate::tls::keys::psk_keys;
use crate::tls::record::{self, ContentType, DirectionKeys};
use crate::{fwext, sensor};

/// Random bytes, half the time behind a `00 00` (OK) status.
pub(crate) fn reply() -> impl Strategy<Value = Vec<u8>> {
    let bytes = proptest::collection::vec(any::<u8>(), 0..600);
    prop_oneof![
        bytes.clone(),
        bytes.prop_map(|b| [&[0, 0][..], &b].concat())
    ]
}

/// `valid` with one byte replaced, then cut to at most `cut` bytes.
pub(crate) fn mutate(valid: &[u8], at: usize, byte: u8, cut: usize) -> Vec<u8> {
    let mut v = valid.to_vec();
    if !v.is_empty() {
        let i = at % v.len();
        v[i] = byte;
    }
    v.truncate(cut);
    v
}

/// The pairing flash fixture (`tools/gen_flash_fixture.py`).
fn pairing_fixture() -> Vec<u8> {
    crate::hexlit::decode(include_str!("flash/testdata/tls_flash.hex").trim())
}

proptest! {
    #[test]
    fn command_replies_never_panic(r in reply()) {
        let _ = RomInfo::parse(&r);
        let _ = FlashInfo::parse(&r);
        let _ = FwInfo::parse(&r);
        let _ = sensor::parse_reg32(&r);
        let _ = sensor::parse_identify(&r);
        let _ = flash::parse_read_reply(&r);
        let _ = flash::check_cleanup(&r);
        let _ = factory::parse(&r);
    }

    #[test]
    fn scan_payloads_never_panic(p in reply()) {
        let _ = enroll::parse_update::<()>(&p);
        let _ = identify::parse_result::<()>(&p);
        let _ = timeslot::decode(&p);
        let _ = Sid::from_bytes(&p);
    }

    #[test]
    fn firmware_files_never_panic(f in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = fwext::Image::parse(&f);
    }

    #[test]
    fn records_with_random_bodies_are_rejected(body in proptest::collection::vec(any::<u8>(), 0..300)) {
        let keys = DirectionKeys { mac_key: [1; 32], enc_key: [2; 32] };
        // Random bytes almost never carry a valid MAC, so anything but an error is a bug.
        prop_assert!(record::open(&keys, ContentType::ApplicationData, &body).is_err());
    }

}

proptest! {
    // Each case verifies ECDSA signatures: fewer cases keep `cargo test` quick.
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn a_damaged_pairing_partition_never_panics(at in any::<usize>(), byte in any::<u8>(), cut in 0usize..8192) {
        let flash = mutate(&pairing_fixture(), at, byte, cut);
        let psk = psk_keys("20L9CTO1WW", "PF0TEST1").unwrap();
        // The fixture is signed with a test firmware key, so mutations get past the signature
        // check only where they don't touch what it covers: both paths are exercised.
        let fw = *p256::ecdsa::SigningKey::from_slice(&[0x33; 32]).unwrap().verifying_key();
        let _ = pairing::parse(&flash, &psk, &fw);
    }
}
