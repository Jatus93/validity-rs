//! The TLS pairing partition (flash partition 1), as python-validity's `parse_tls_flash`:
//! blocks of `<HH id,size` + SHA-256(body) + body, until id `0xffff`.
//!
//! - block 4: the host's private key, encrypted and MAC'd with the machine-bound PSK keys;
//! - block 6: the sensor's static ECDH key, signed by the firmware's key;
//! - block 3: the host certificate; blocks 0/1/2 must be zero; others are ignored.
//!
//! Differences from python-validity: the MAC is compared in constant time; the firmware key
//! is a parameter (tests use their own; [`firmware_key`] is the real one); the public key is
//! derived from `d` rather than read from the blob (it is reportedly zero after Windows pairs).

use hmac::{Hmac, Mac};
use p256::PublicKey;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::tls::handshake::ClientIdentity;
use crate::tls::keys::PskKeys;
use crate::tls::record::cbc_decrypt;

/// Block 6 layout: a 0x90-byte key record, then `<L len`, a DER signature and zero fill.
const ECDH_KEY_LEN: usize = 0x90;
/// Firmware signing key coordinates (big-endian), from python-validity `fwpub`.
const FW_KEY_X: [u8; 32] = [
    0xf7, 0x27, 0x65, 0x3b, 0x4e, 0x16, 0xce, 0x06, 0x65, 0xa6, 0x89, 0x4d, 0x7f, 0x3a, 0x30, 0xd7,
    0xd0, 0xa0, 0xbe, 0x31, 0x0d, 0x12, 0x92, 0xa7, 0x43, 0x67, 0x1f, 0xdf, 0x69, 0xf6, 0xa8, 0xd3,
];
const FW_KEY_Y: [u8; 32] = [
    0xa8, 0x55, 0x38, 0xf8, 0xb6, 0xbe, 0xc5, 0x0d, 0x6e, 0xef, 0x8b, 0xd5, 0xf4, 0xd0, 0x7a, 0x88,
    0x62, 0x43, 0xc5, 0x8b, 0x23, 0x93, 0x94, 0x8d, 0xf7, 0x61, 0xa8, 0x47, 0x21, 0xa6, 0xca, 0x94,
];

/// What the pairing partition holds.
pub struct Pairing {
    /// The host's TLS identity.
    pub identity: ClientIdentity,
    /// The sensor's static ECDH key.
    pub sensor_key: PublicKey,
}

/// Why the pairing partition can't be used.
#[derive(Debug, PartialEq, Eq)]
pub enum PairingError {
    /// Truncated block, bad prefix, or a non-zero "empty" block.
    Malformed,
    /// A block's SHA-256 doesn't match its body.
    HashMismatch,
    /// Block 3, 4 or 6 is missing: the sensor is not paired.
    NotPaired,
    /// The private key's MAC fails: paired with another computer (or other DMI data).
    ForeignPairing,
    /// The sensor ECDH key is not signed by the firmware key, or not a valid point.
    BadSensorKey,
}

/// The firmware's public key that signs block 6, hardcoded per firmware revision in
/// Synaptics' Windows driver (python-validity `fwpub`).
///
/// # Panics
/// Never: the constant is a valid P-256 point (checked by a test).
#[must_use]
pub fn firmware_key() -> VerifyingKey {
    let point = [&[0x04][..], &FW_KEY_X, &FW_KEY_Y].concat();
    VerifyingKey::from_sec1_bytes(&point).expect("fwpub is on the curve")
}

/// Parses the pairing partition with this machine's PSK keys.
///
/// # Errors
/// [`PairingError`] when a block is malformed, missing, tampered or foreign.
pub fn parse(flash: &[u8], psk: &PskKeys, fw_key: &VerifyingKey) -> Result<Pairing, PairingError> {
    let (mut key, mut cert, mut sensor_key) = (None, None, None);
    for (id, body) in blocks(flash)? {
        match id {
            0..=2 if body.iter().any(|&b| b != 0) => return Err(PairingError::Malformed),
            3 => cert = Some(body.to_vec()),
            4 => key = Some(private_key(body, psk)?),
            6 => sensor_key = Some(sensor_ecdh_key(body, fw_key)?),
            _ => {} // 0..=2 (zero), 5 (hardcoded cert), unknown: ignored like the reference
        }
    }
    match (key, cert, sensor_key) {
        (Some(key), Some(cert), Some(sensor_key)) => Ok(Pairing {
            identity: ClientIdentity { key, cert },
            sensor_key,
        }),
        _ => Err(PairingError::NotPaired),
    }
}

/// Splits the partition into hash-checked `(id, body)` blocks, stopping at id `0xffff`.
fn blocks(mut flash: &[u8]) -> Result<Vec<(u16, &[u8])>, PairingError> {
    let mut out = Vec::new();
    while let Some(hdr) = flash.get(..4) {
        let id = u16::from_le_bytes([hdr[0], hdr[1]]);
        if id == 0xffff {
            break;
        }
        let size = usize::from(u16::from_le_bytes([hdr[2], hdr[3]]));
        let hash = flash.get(4..36).ok_or(PairingError::Malformed)?;
        let body = flash.get(36..36 + size).ok_or(PairingError::Malformed)?;
        if Sha256::digest(body).as_slice() != hash {
            return Err(PairingError::HashMismatch);
        }
        out.push((id, body));
        flash = &flash[36 + size..];
    }
    Ok(out)
}

/// Block 4: `02 || iv || AES-CBC(psk.encryption, x||y||d LE, padded) || HMAC(psk.validation)`.
/// Only `d` is used; the MAC authenticates everything, so the padding isn't interpreted.
fn private_key(body: &[u8], psk: &PskKeys) -> Result<SigningKey, PairingError> {
    let Some((&0x02, rest)) = body.split_first() else {
        return Err(PairingError::Malformed);
    };
    let split = rest.len().checked_sub(32).ok_or(PairingError::Malformed)?;
    let (sealed, tag) = rest.split_at(split);
    let mut mac = Hmac::<Sha256>::new_from_slice(&psk.validation).expect("any key length");
    mac.update(sealed);
    mac.verify_slice(tag)
        .map_err(|_| PairingError::ForeignPairing)?;
    let (iv, ciphertext) = sealed.split_at_checked(16).ok_or(PairingError::Malformed)?;
    if ciphertext.len() < 0x60 || ciphertext.len() % 16 != 0 {
        return Err(PairingError::Malformed);
    }
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    cbc_decrypt(&psk.encryption, iv, &mut plain);
    let mut d = Zeroizing::new([0; 32]);
    d.copy_from_slice(&plain[0x40..0x60]);
    d.reverse(); // stored little-endian
    SigningKey::from_slice(d.as_slice()).map_err(|_| PairingError::Malformed)
}

/// Block 6: the sensor's ECDH key (x LE at 0x08, y LE at 0x4c), signed by the firmware key.
fn sensor_ecdh_key(body: &[u8], fw_key: &VerifyingKey) -> Result<PublicKey, PairingError> {
    let (key, rest) = body
        .split_at_checked(ECDH_KEY_LEN)
        .ok_or(PairingError::Malformed)?;
    let (len, rest) = rest.split_at_checked(4).ok_or(PairingError::Malformed)?;
    let len = usize::try_from(u32::from_le_bytes(len.try_into().expect("4 bytes")))
        .map_err(|_| PairingError::Malformed)?;
    let (der, zeros) = rest.split_at_checked(len).ok_or(PairingError::Malformed)?;
    if zeros.iter().any(|&b| b != 0) {
        return Err(PairingError::Malformed);
    }
    let signature = Signature::from_der(der).map_err(|_| PairingError::BadSensorKey)?;
    fw_key
        .verify(key, &signature)
        .map_err(|_| PairingError::BadSensorKey)?;
    let mut point = vec![0x04];
    point.extend(key[0x08..0x28].iter().rev());
    point.extend(key[0x4c..0x6c].iter().rev());
    PublicKey::from_sec1_bytes(&point).map_err(|_| PairingError::BadSensorKey)
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;
    use p256::ecdsa::SigningKey;

    use super::{PairingError, firmware_key, parse};
    use crate::tls::keys::psk_keys;

    // From tools/gen_flash_fixture.py.
    const FIXTURE: &str = include_str!("testdata/tls_flash.hex");

    fn image() -> Vec<u8> {
        hex::decode(FIXTURE.trim()).unwrap()
    }

    fn test_fw_key() -> p256::ecdsa::VerifyingKey {
        *SigningKey::from_slice(&[0x33; 32]).unwrap().verifying_key()
    }

    fn psk() -> crate::tls::keys::PskKeys {
        psk_keys("20L9CTO1WW", "PF0TEST1").unwrap()
    }

    #[test]
    fn parses_the_fixture() {
        let pairing = parse(&image(), &psk(), &test_fw_key()).unwrap();
        let expected = SigningKey::from_slice(&[0x11; 32]).unwrap();
        assert_eq!(pairing.identity.key, expected);
        assert_eq!(pairing.identity.cert, (0..0xb8u8).collect::<Vec<_>>());
        let sensor = SecretKey::from_slice(&[0x22; 32]).unwrap().public_key();
        assert_eq!(pairing.sensor_key, sensor);
    }

    #[test]
    fn other_machine_is_a_foreign_pairing() {
        let other = psk_keys("20L9CTO1WW", "SOMEONE-ELSE").unwrap();
        assert_eq!(
            parse(&image(), &other, &test_fw_key()).err(),
            Some(PairingError::ForeignPairing)
        );
    }

    #[test]
    fn sensor_key_must_be_signed_by_the_firmware_key() {
        assert_eq!(
            parse(&image(), &psk(), &firmware_key()).err(),
            Some(PairingError::BadSensorKey)
        );
    }

    #[test]
    fn tampered_block_fails_its_hash() {
        let mut img = image();
        img[0x30] ^= 1; // inside block 4's stored hash
        assert_eq!(
            parse(&img, &psk(), &test_fw_key()).err(),
            Some(PairingError::HashMismatch)
        );
    }

    #[test]
    fn erased_partition_is_not_paired() {
        let img = vec![0xff; 0x1000];
        assert_eq!(
            parse(&img, &psk(), &test_fw_key()).err(),
            Some(PairingError::NotPaired)
        );
    }

    #[test]
    fn truncated_partition_is_malformed() {
        let img = image();
        assert_eq!(
            parse(&img[..0x40], &psk(), &test_fw_key()).err(),
            Some(PairingError::Malformed)
        );
    }
}
