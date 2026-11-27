//! Record protection for the sensor's TLS channel: MAC-then-encrypt with HMAC-SHA256 and
//! AES-256-CBC, as python-validity's `Tls.sign`/`encrypt` and `decrypt`/`validate`.
//!
//! A protected record body (what follows the 5-byte `type,3,3,len` record header) is
//!
//! ```text
//! iv || AES-256-CBC(enc_key, iv, pad(plaintext || HMAC-SHA256(mac_key, hdr || plaintext)))
//! hdr = content_type, 0x03, 0x03, len(plaintext) as u16 big-endian
//! ```
//!
//! Unlike RFC 5246 the MAC has **no sequence number**: that is the sensor's protocol, so we
//! keep it, and replay protection has to come from the command/response pattern above us.
//!
//! Deliberate differences from python-validity:
//! - the MAC is compared in constant time (`Mac::verify_slice`), not with `!=`;
//! - padding is fully verified, and padding and MAC failures return the same
//!   [`RecordError::BadRecord`] so a caller can't accidentally build a padding oracle;
//! - records too short to hold a MAC are rejected instead of being sliced blindly;
//! - the IV is a parameter (randomness is injected), not `os.urandom` inside the function.

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::padding::{BLOCK, pad, unpad};

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA256 tag length.
pub const MAC_LEN: usize = 32;
/// AES-CBC IV length.
pub const IV_LEN: usize = 16;
/// AES-256 / HMAC key length.
pub const KEY_LEN: usize = 32;
/// Largest plaintext whose protected body still fits the 16-bit record length field.
pub const MAX_PLAINTEXT: usize = 65_471;

/// Record content types the sensor uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    /// Handshake messages after `ChangeCipherSpec` (the `Finished` messages).
    Handshake = 0x16,
    /// Application data: every command and response once the channel is up.
    ApplicationData = 0x17,
}

/// The keys protecting one direction of the channel.
///
/// The host seals with (`sign_key`, `encryption_key`) and opens with (`validation_key`,
/// `decryption_key`) from the key block; splitting the key block is `tls::keys`' job.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct DirectionKeys {
    /// HMAC-SHA256 key.
    pub mac_key: [u8; KEY_LEN],
    /// AES-256 key.
    pub enc_key: [u8; KEY_LEN],
}

/// Why a record could not be sealed or opened.
#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Plaintext longer than [`MAX_PLAINTEXT`].
    TooLong,
    /// Body length is impossible for a protected record (short or not block aligned).
    Malformed,
    /// Padding or MAC check failed; deliberately not distinguished.
    BadRecord,
}

/// Protects `plaintext` as a record body of type `content_type`.
///
/// # Errors
/// [`RecordError::TooLong`] when `plaintext` exceeds [`MAX_PLAINTEXT`].
pub fn seal(
    keys: &DirectionKeys,
    content_type: ContentType,
    plaintext: &[u8],
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>, RecordError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(RecordError::TooLong);
    }
    let tag = record_mac(&keys.mac_key, content_type, plaintext).finalize();
    let mut buf = pad(&[plaintext, &tag.into_bytes()].concat());
    cbc_encrypt(&keys.enc_key, iv, &mut buf);
    Ok([iv.as_slice(), &buf].concat())
}

/// Verifies and decrypts a record body of type `content_type`, returning the plaintext.
///
/// # Errors
/// [`RecordError::Malformed`] for impossible lengths, [`RecordError::BadRecord`] when the
/// padding or MAC is wrong (including a record sealed with another content type or key).
pub fn open(
    keys: &DirectionKeys,
    content_type: ContentType,
    body: &[u8],
) -> Result<Vec<u8>, RecordError> {
    // The smallest body is the IV plus an empty plaintext's MAC padded to three blocks.
    if body.len() < IV_LEN + MAC_LEN + BLOCK || !(body.len() - IV_LEN).is_multiple_of(BLOCK) {
        return Err(RecordError::Malformed);
    }
    let (iv, ciphertext) = body.split_at(IV_LEN);
    let mut buf = ciphertext.to_vec();
    cbc_decrypt(&keys.enc_key, iv, &mut buf);
    let inner = unpad(&buf).map_err(|_| RecordError::BadRecord)?;
    let mac_start = inner
        .len()
        .checked_sub(MAC_LEN)
        .ok_or(RecordError::BadRecord)?;
    let (plaintext, tag) = inner.split_at(mac_start);
    record_mac(&keys.mac_key, content_type, plaintext)
        .verify_slice(tag) // constant time
        .map_err(|_| RecordError::BadRecord)?;
    Ok(plaintext.to_vec())
}

/// HMAC-SHA256 over the pseudo-header `type,3,3,len` and the plaintext.
fn record_mac(key: &[u8; KEY_LEN], content_type: ContentType, plaintext: &[u8]) -> HmacSha256 {
    let len = u16::try_from(plaintext.len()).expect("callers bound plaintext to MAX_PLAINTEXT");
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&[content_type as u8, 0x03, 0x03]);
    mac.update(&len.to_be_bytes());
    mac.update(plaintext);
    mac
}

/// Encrypts block-aligned `buf` in place with AES-256-CBC.
pub(crate) fn cbc_encrypt(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN], buf: &mut [u8]) {
    let len = buf.len();
    cbc::Encryptor::<Aes256>::new(key.into(), iv.into())
        .encrypt_padded_mut::<NoPadding>(buf, len)
        .expect("buffer is block aligned");
}

/// Decrypts block-aligned `buf` in place with AES-256-CBC.
pub(crate) fn cbc_decrypt(key: &[u8; KEY_LEN], iv: &[u8], buf: &mut [u8]) {
    cbc::Decryptor::<Aes256>::new(key.into(), iv.into())
        .decrypt_padded_mut::<NoPadding>(buf)
        .expect("buffer is block aligned");
}

#[cfg(test)]
mod tests {
    use super::{ContentType, DirectionKeys, IV_LEN, MAX_PLAINTEXT, RecordError, open, seal};

    // Vectors from tools/gen_record_vectors.py (stdlib hmac + `cryptography` AES).
    const MAC_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const ENC_KEY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    const IV: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

    struct Vector {
        content_type: ContentType,
        plaintext: &'static str,
        body: &'static str,
    }

    const VECTORS: &[Vector] = &[
        // app_data_empty
        Vector {
            content_type: ContentType::ApplicationData,
            plaintext: "",
            body: "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf2948e39f2dfc1842709d89f7dd045b16eed1efcf554280515bd53c922fe4def90aa5c7582529d5313a40151c26c85d63",
        },
        // handshake_45_bytes
        Vector {
            content_type: ContentType::Handshake,
            plaintext: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c",
            body: "a0a1a2a3a4a5a6a7a8a9aaabacadaeafacc0871ad671cfd1e0039038f8e5182cf82404880e219f151b8d5b6db533d65f6b4cc4753371a925da2358c0a4446dd88e8d532962c3d90b06540194cb7f4dd3941498275f1ffdae4900e986e29f4cb2",
        },
        // app_data_100_bytes
        Vector {
            content_type: ContentType::ApplicationData,
            plaintext: "00070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5",
            body: "a0a1a2a3a4a5a6a7a8a9aaabacadaeafc0bf7f7b6082f5a1d4b61c946d812100a2c3ab11e04ad7c00317dd25dc35b71b0fcad9426b6231bb6e45ef9dd0ca809f00d27ae2827c481661351cb7980f7e3153b1de802d3198244d7ea70cf316d6f7ae2b2d28f62fc1aca417f7e4cf1f0c84307489f125173f30f7dd3c0d229d65c20321d6b2972d50705ec6691ed891d4dd3c11928aa79a4b5a60dad06b455ea2bb",
        },
    ];

    fn keys() -> DirectionKeys {
        DirectionKeys {
            mac_key: hex::decode(MAC_KEY).unwrap().try_into().unwrap(),
            enc_key: hex::decode(ENC_KEY).unwrap().try_into().unwrap(),
        }
    }

    fn iv() -> [u8; IV_LEN] {
        hex::decode(IV).unwrap().try_into().unwrap()
    }

    fn sealed(content_type: ContentType, plaintext: &[u8]) -> Vec<u8> {
        seal(&keys(), content_type, plaintext, &iv()).unwrap()
    }

    #[test]
    fn seal_matches_independent_vectors() {
        for v in VECTORS {
            let plaintext = hex::decode(v.plaintext).unwrap();
            assert_eq!(hex::encode(sealed(v.content_type, &plaintext)), v.body);
        }
    }

    #[test]
    fn open_recovers_independent_vectors() {
        for v in VECTORS {
            let body = hex::decode(v.body).unwrap();
            let plaintext = open(&keys(), v.content_type, &body).unwrap();
            assert_eq!(hex::encode(plaintext), v.plaintext);
        }
    }

    #[test]
    fn rejects_any_flipped_ciphertext_bit() {
        let body = sealed(ContentType::ApplicationData, b"get flash info");
        for i in 0..body.len() {
            let mut tampered = body.clone();
            tampered[i] ^= 0x01;
            let result = open(&keys(), ContentType::ApplicationData, &tampered);
            assert_eq!(result, Err(RecordError::BadRecord), "byte {i}");
        }
    }

    #[test]
    fn rejects_the_wrong_content_type() {
        let body = sealed(ContentType::Handshake, b"finished");
        let result = open(&keys(), ContentType::ApplicationData, &body);
        assert_eq!(result, Err(RecordError::BadRecord));
    }

    #[test]
    fn rejects_the_wrong_mac_key() {
        let body = sealed(ContentType::ApplicationData, b"identify");
        let mut other = keys();
        other.mac_key[0] ^= 0x80;
        let result = open(&other, ContentType::ApplicationData, &body);
        assert_eq!(result, Err(RecordError::BadRecord));
    }

    #[test]
    fn rejects_impossible_lengths() {
        let body = sealed(ContentType::ApplicationData, b"");
        for len in [0, IV_LEN, body.len() - 16, body.len() - 1, body.len() + 1] {
            let mut short = body.clone();
            short.resize(len, 0);
            let result = open(&keys(), ContentType::ApplicationData, &short);
            assert_eq!(result, Err(RecordError::Malformed), "len {len}");
        }
    }

    #[test]
    fn rejects_a_well_formed_ciphertext_with_no_room_for_a_mac() {
        // Correctly padded and encrypted, but two blocks can't hold a MAC: rejected by length
        // before decryption. (Three or more blocks always leave >= MAC_LEN after unpadding.)
        let mut buf = super::super::padding::pad(&[0xaa; 17]);
        super::cbc_encrypt(&keys().enc_key, &iv(), &mut buf);
        let body = [iv().as_slice(), &buf].concat();
        let result = open(&keys(), ContentType::ApplicationData, &body);
        assert_eq!(result, Err(RecordError::Malformed));
    }

    #[test]
    fn plaintext_length_is_bounded_by_the_record_length_field() {
        let body = sealed(ContentType::ApplicationData, &vec![0; MAX_PLAINTEXT]);
        assert!(u16::try_from(body.len()).is_ok());
        let result = seal(
            &keys(),
            ContentType::ApplicationData,
            &vec![0; MAX_PLAINTEXT + 1],
            &iv(),
        );
        assert_eq!(result, Err(RecordError::TooLong));
    }
}
