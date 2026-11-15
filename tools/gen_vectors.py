#!/usr/bin/env python3
"""Generate test vectors for crates/validity using only the Python standard library.

The sensor's TLS uses the TLS 1.2 PRF (P_SHA256, RFC 5246 section 5) with the label already
prepended to the seed, exactly as python-validity's `tls.prf(secret, label + seed, length)`.
This script is an independent implementation from the RFC, not a copy of python-validity,
so the Rust tests check against the specification rather than against the code being ported.

Run: python3 -I tools/gen_vectors.py   (prints Rust test constants)
"""
import hashlib
import hmac


def p_sha256(secret: bytes, seed: bytes, length: int) -> bytes:
    out, a = b"", seed
    while len(out) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()          # A(i) = HMAC(secret, A(i-1))
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:length]


CASES = [
    # name, secret, label+seed, length
    ("rfc_style_100", bytes.fromhex("9bbe436ba940f017b17652849a71db35"),
     b"test label" + bytes.fromhex("a0ba9f936cda311827a6f796ffd5198c"), 100),
    ("master_secret_0x30", bytes(range(0x20)), b"master secret" + bytes(range(0x40, 0x80)), 0x30),
    ("key_block_0x120", bytes(range(0x30)), b"key expansion" + bytes(range(0x80, 0xc0)), 0x120),
    ("one_byte", b"k", b"s", 1),
]

for name, secret, seed, length in CASES:
    print(f"// {name}")
    print(f'secret: "{secret.hex()}",')
    print(f'seed: "{seed.hex()}",')
    print(f"len: {length},")
    print(f'expected: "{p_sha256(secret, seed, length).hex()}",\n')

# --- tls::keys -------------------------------------------------------------------------------
# Constants from python-validity tls.py (protocol constants, not code); derivations per its
# set_hwkey/make_keys, computed here with the RFC PRF above.
PASSWORD = bytes.fromhex("717cd72d0962bc4a2846138dbb2c24192512a76407065f383846139d4bec2033")
GWK_SIGN = bytes.fromhex("3a4c76b76a97981d1274247e166610e77f4d9c9d07d3c728e532916bdd28b454")

hw_key = b"20L9CTO1WW\0PF0TEST1\0"  # sample product_name, fake serial
psk_enc = p_sha256(PASSWORD, b"GWK" + hw_key, 0x20)
print("// psk_keys(\"20L9CTO1WW\", \"PF0TEST1\")")
print(f'psk_encryption: "{psk_enc.hex()}",')
print(f'psk_validation: "{p_sha256(psk_enc, b"GWK_SIGN" + GWK_SIGN, 0x20).hex()}",\n')

pre_master, client_random, server_random = bytes(range(0x20)), bytes(range(0x20, 0x40)), bytes(range(0x40, 0x60))
master = p_sha256(pre_master, b"master secret" + client_random + server_random, 0x30)
block = p_sha256(master, b"key expansion" + client_random + server_random, 0x120)
print("// session keys: pre_master 00..1f, client_random 20..3f, server_random 40..5f")
print(f'master_secret: "{master.hex()}",')
for name, i in [("sign", 0), ("validation", 1), ("encryption", 2), ("decryption", 3)]:
    print(f'{name}_key: "{block[i * 0x20:(i + 1) * 0x20].hex()}",')
