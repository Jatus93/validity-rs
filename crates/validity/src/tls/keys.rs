//! Key derivation for the sensor's channel, as python-validity's `set_hwkey` and `make_keys`.
//!
//! - **PSK keys** bind the pairing to this machine: they come from the DMI `product_name` and
//!   `product_serial` and protect the TLS identity stored in the sensor's flash.
//! - **Session keys** come from the ECDH pre-master secret and both randoms. Unlike RFC 5246,
//!   the key-expansion seed is `client_random || server_random` (not server first); that is
//!   the sensor's protocol.
//!
//! Reading `/sys/class/dmi/id/*` is the caller's job (this module does no I/O). Unlike
//! python-validity, nobody falls back to `"VirtualBox"`/`"0"` when DMI can't be read: that
//! would silently derive the wrong keys.

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::prf::prf;
use super::record::{DirectionKeys, KEY_LEN};

/// python-validity `password_hardcoded`: the PRF secret for the PSK encryption key.
const PSK_PASSWORD: [u8; 32] = [
    0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a, 0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
    0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38, 0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33,
];
/// python-validity `gwk_sign_hardcoded`: the PRF seed for the PSK validation key.
const GWK_SIGN: [u8; 32] = [
    0x3a, 0x4c, 0x76, 0xb7, 0x6a, 0x97, 0x98, 0x1d, 0x12, 0x74, 0x24, 0x7e, 0x16, 0x66, 0x10, 0xe7,
    0x7f, 0x4d, 0x9c, 0x9d, 0x07, 0xd3, 0xc7, 0x28, 0xe5, 0x32, 0x91, 0x6b, 0xdd, 0x28, 0xb4, 0x54,
];

/// Random length in `ClientHello` / `ServerHello`.
pub const RANDOM_LEN: usize = 32;
/// TLS 1.2 master secret length.
pub const MASTER_SECRET_LEN: usize = 48;
/// python-validity derives 0x120 key-block bytes but only uses the first four keys.
const KEY_BLOCK_LEN: usize = 0x120;

/// Machine-bound keys protecting the pairing data in flash.
#[derive(ZeroizeOnDrop)]
pub struct PskKeys {
    /// AES-256 key for the stored private key blob.
    pub encryption: [u8; KEY_LEN],
    /// HMAC-SHA256 key for the stored private key blob.
    pub validation: [u8; KEY_LEN],
}

/// The session's record keys, one set per direction.
pub struct SessionKeys {
    /// Host → sensor: python-validity's `sign_key` + `encryption_key`.
    pub host_to_sensor: DirectionKeys,
    /// Sensor → host: python-validity's `validation_key` + `decryption_key`.
    pub sensor_to_host: DirectionKeys,
}

/// Why machine identity can't be turned into PSK keys.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// DMI field is not ASCII or contains NUL (the reference encodes `name\0serial\0`).
    InvalidDmiField,
}

/// Derives the PSK keys from DMI `product_name` and `product_serial` (already trimmed).
///
/// # Errors
/// [`KeyError::InvalidDmiField`] when either field is non-ASCII or contains NUL.
pub fn psk_keys(product_name: &str, product_serial: &str) -> Result<PskKeys, KeyError> {
    let valid = |f: &str| f.is_ascii() && !f.contains('\0');
    if !valid(product_name) || !valid(product_serial) {
        return Err(KeyError::InvalidDmiField);
    }
    let hw_key = Zeroizing::new(format!("{product_name}\0{product_serial}\0"));
    let seed = Zeroizing::new([b"GWK".as_slice(), hw_key.as_bytes()].concat());
    let encryption = key_at(&Zeroizing::new(prf(&PSK_PASSWORD, &seed, KEY_LEN)), 0);
    let sign_seed = [b"GWK_SIGN".as_slice(), &GWK_SIGN].concat();
    let validation = key_at(&Zeroizing::new(prf(&encryption, &sign_seed, KEY_LEN)), 0);
    Ok(PskKeys {
        encryption,
        validation,
    })
}

/// Derives the master secret from the ECDH pre-master secret and both randoms.
#[must_use]
pub fn master_secret(
    pre_master: &[u8],
    client_random: &[u8; RANDOM_LEN],
    server_random: &[u8; RANDOM_LEN],
) -> Zeroizing<[u8; MASTER_SECRET_LEN]> {
    let seed = [b"master secret".as_slice(), client_random, server_random].concat();
    let out = Zeroizing::new(prf(pre_master, &seed, MASTER_SECRET_LEN));
    let mut master = Zeroizing::new([0; MASTER_SECRET_LEN]);
    master.copy_from_slice(&out);
    master
}

/// Expands the master secret into the session's record keys.
#[must_use]
pub fn session_keys(
    master: &[u8; MASTER_SECRET_LEN],
    client_random: &[u8; RANDOM_LEN],
    server_random: &[u8; RANDOM_LEN],
) -> SessionKeys {
    let seed = [b"key expansion".as_slice(), client_random, server_random].concat();
    let block = Zeroizing::new(prf(master, &seed, KEY_BLOCK_LEN));
    SessionKeys {
        host_to_sensor: DirectionKeys {
            mac_key: key_at(&block, 0),
            enc_key: key_at(&block, 2),
        },
        sensor_to_host: DirectionKeys {
            mac_key: key_at(&block, 1),
            enc_key: key_at(&block, 3),
        },
    }
}

/// The `index`-th 32-byte key of `block`.
fn key_at(block: &[u8], index: usize) -> [u8; KEY_LEN] {
    let mut key = [0; KEY_LEN];
    key.copy_from_slice(&block[index * KEY_LEN..(index + 1) * KEY_LEN]);
    key
}

#[cfg(test)]
mod tests {
    use super::{KeyError, master_secret, psk_keys, session_keys};

    // Vectors from tools/gen_vectors.py (RFC PRF, stdlib only).
    fn randoms() -> ([u8; 32], [u8; 32]) {
        let client: [u8; 32] = core::array::from_fn(|i| 0x20 + u8::try_from(i).unwrap());
        (client, core::array::from_fn(|i| client[i] + 0x20))
    }

    #[test]
    fn psk_keys_match_independent_vectors() {
        let keys = psk_keys("20L9CTO1WW", "PF0TEST1").unwrap();
        assert_eq!(
            hex::encode(keys.encryption),
            "4296216f835ec19e20fe6aea456d10dd78ad7a24e4ac6a3e04661cc0bf9b4de7"
        );
        assert_eq!(
            hex::encode(keys.validation),
            "f06449da1eaa86da8ac9f3ee9c193510f4459a696b9e20d1abeb7c8a92be9f77"
        );
    }

    #[test]
    fn psk_keys_reject_fields_that_would_be_ambiguous_or_unencodable() {
        for (name, serial) in [("T580\0x", "1"), ("T580", "1\0"), ("ThinkPad™", "1")] {
            let result = psk_keys(name, serial).map(|_| ());
            assert_eq!(
                result,
                Err(KeyError::InvalidDmiField),
                "{name:?} {serial:?}"
            );
        }
    }

    #[test]
    fn master_secret_matches_independent_vector() {
        let (client, server) = randoms();
        let pre_master: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(
            hex::encode(*master_secret(&pre_master, &client, &server)),
            "518bc65fd30dabe86349152f98435c94d907b50c92a931c5a2f9e3a4d90f3439\
             f2726c763fb1a40aec90b8bc60173f7c"
        );
    }

    #[test]
    fn session_keys_split_the_key_block_as_the_reference() {
        let (client, server) = randoms();
        let master: [u8; 48] = hex::decode(
            "518bc65fd30dabe86349152f98435c94d907b50c92a931c5a2f9e3a4d90f3439\
             f2726c763fb1a40aec90b8bc60173f7c",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let keys = session_keys(&master, &client, &server);
        let hex_of = |k: &[u8; 32]| hex::encode(k);
        assert_eq!(
            hex_of(&keys.host_to_sensor.mac_key),
            "fff2826e4fc259e6862c6e07607af6db92e2d53fc44e7cf86d47c06a51f977bb"
        );
        assert_eq!(
            hex_of(&keys.sensor_to_host.mac_key),
            "f9b1c58cc5ca9d1d538c12a90be113a68381e69f98e509b90de0ae2c5a3719ed"
        );
        assert_eq!(
            hex_of(&keys.host_to_sensor.enc_key),
            "e11dde3e66a3b488aea2945f308d215809fc6a6a803828ff3cef07d0721274c2"
        );
        assert_eq!(
            hex_of(&keys.sensor_to_host.enc_key),
            "f1b82c46db4c61bcbad4775b56fc4db1a8bbdfe5ac266c9e0f051377d777dfde"
        );
    }
}
