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
