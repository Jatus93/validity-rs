//! TLS 1.2 PRF (`P_SHA256`, RFC 5246 §5) as used by the sensor's TLS session.
//!
//! The sensor derives every key from it: the machine-bound PSK keys, the master secret
//! (`"master secret"`), the key block (`"key expansion"`) and the Finished data. As in
//! python-validity (`tls.prf`), callers pass the label already prepended to the seed.

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Expands `secret` over `seed` (label included) into `len` bytes.
#[must_use]
pub fn prf(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut a = hmac(secret, &[seed]); // A(1)
    while out.len() < len {
        out.extend_from_slice(&hmac(secret, &[&a, seed]));
        a = hmac(secret, &[&a]); // A(i + 1)
    }
    out.truncate(len);
    out
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::prf;

    /// Vectors from `tools/gen_vectors.py` (Python stdlib implementation of RFC 5246 §5).
    struct Case {
        secret: &'static str,
        seed: &'static str,
        len: usize,
        expected: &'static str,
    }

    fn check(case: &Case) {
        let out = prf(
            &hex::decode(case.secret).unwrap(),
            &hex::decode(case.seed).unwrap(),
            case.len,
        );
        assert_eq!(hex::encode(out), case.expected);
    }

    #[test]
    fn matches_published_tls12_prf_vector() {
        // Same output as the widely published TLS 1.2 P_SHA256 test vector ("test label").
        check(&Case {
            secret: "9bbe436ba940f017b17652849a71db35",
            seed: "74657374206c6162656ca0ba9f936cda311827a6f796ffd5198c",
            len: 100,
            expected: "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66",
        });
    }

    #[test]
    fn master_secret_length_is_not_a_multiple_of_the_hash() {
        check(&Case {
            secret: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            seed: "6d617374657220736563726574404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
            len: 0x30,
            expected: "00b8f04ffe7cd6d598e6634fda88e3c6e55e01d16e8d7a8c019cbadc333cca9109958c308c2cd097170a06f7cf69a581",
        });
    }

    #[test]
    fn key_block_spans_many_iterations() {
        check(&Case {
            secret: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
            seed: "6b657920657870616e73696f6e808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            len: 0x120,
            expected: "ce53aee602ad2ddd6f22949921be0e65d42644799b931950a4f433d7fd6d2fbee804f172b6b3bfeaefdca2bdfc054b819ef5c2af557f47437fc7032f4f0c7bbb1c0d2a40db7df856472f16c7ad439380887f8dfdd9795f706d7bdf0ea0e0ca12104a8505d502d38e70fca2ab31da11b5284857fc3acf729eefe3b5aadc86b996412ee6f65be279a667f5c9c297c879db75f2f4c3942c43044654e882a050efed3bf9281818aa62f15226679038a381618fe31fca9b5755611deb6c80ffdc501bd917c2272721a91a5fd2f7be690f2de7a2a43a67a97b9ebc07be547cb862df812342d5c54415369ae86fd8e41ba3b58d36ca32334cc98584734cac77a92d3e8e36c3082f0c53e50a067c54212445b3bacf062ff6c147a4ec19983783ef5878e2",
        });
    }

    #[test]
    fn single_byte_output() {
        check(&Case {
            secret: "6b",
            seed: "73",
            len: 1,
            expected: "f8",
        });
    }

    #[test]
    fn zero_length_is_empty() {
        assert_eq!(prf(b"k", b"s", 0), [] as [u8; 0]);
    }
}
