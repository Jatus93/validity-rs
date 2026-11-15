#!/usr/bin/env python3
"""Generate a TLS flash partition image (partition 1) for `flash::pairing` tests.

Layout per python-validity's `make_tls_flash` / `parse_tls_flash`, built here with stdlib
`hmac`/`hashlib` and `cryptography` (AES, ECDSA), not with python-validity's code:
blocks of `<HH id,size` + SHA-256(body) + body, ended by 0xff fill.

- block 4 (private key): 0x02 || iv || AES-CBC(psk_enc, iv, pkcs7(x||y||d, LE)) || HMAC(psk_val, iv||ct)
- block 6 (sensor ECDH key): 0x90-byte key (x LE at 0x08, y LE at 0x4c) || <L len || DER sig || zeros,
  signed with a *test* firmware key (the real one is Synaptics').
- block 3: certificate bytes.

PSK keys are the ones tools/gen_vectors.py derives for ("20L9CTO1WW", "PF0TEST1").
ECDSA signatures are randomized, so re-running gives a different but equally valid image.

Run: python3 -I tools/gen_flash_fixture.py > crates/validity/src/flash/testdata/tls_flash.hex
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PSK_ENC = bytes.fromhex("4296216f835ec19e20fe6aea456d10dd78ad7a24e4ac6a3e04661cc0bf9b4de7")
PSK_VAL = bytes.fromhex("f06449da1eaa86da8ac9f3ee9c193510f4459a696b9e20d1abeb7c8a92be9f77")
CLIENT_D = 0x1111111111111111111111111111111111111111111111111111111111111111
SENSOR_D = 0x2222222222222222222222222222222222222222222222222222222222222222
FW_D = 0x3333333333333333333333333333333333333333333333333333333333333333


def le32(n: int) -> bytes:
    return n.to_bytes(32, "little")


def block(block_id: int, body: bytes) -> bytes:
    return struct.pack("<HH", block_id, len(body)) + hashlib.sha256(body).digest() + body


def priv_block() -> bytes:
    pub = ec.derive_private_key(CLIENT_D, ec.SECP256R1()).public_key().public_numbers()
    plain = le32(pub.x) + le32(pub.y) + le32(CLIENT_D)
    plain += bytes([16]) * 16  # PKCS#7 to 112 bytes
    iv = bytes(range(0x10, 0x20))
    enc = Cipher(algorithms.AES(PSK_ENC), modes.CBC(iv)).encryptor()
    c = iv + enc.update(plain) + enc.finalize()
    return b"\x02" + c + hmac.new(PSK_VAL, c, hashlib.sha256).digest()


def ecdh_block() -> bytes:
    pub = ec.derive_private_key(SENSOR_D, ec.SECP256R1()).public_key().public_numbers()
    key = bytearray(0x90)
    key[0x08:0x28] = le32(pub.x)
    key[0x4c:0x6c] = le32(pub.y)
    fw = ec.derive_private_key(FW_D, ec.SECP256R1())
    sig = fw.sign(bytes(key), ec.ECDSA(hashes.SHA256()))
    tail = struct.pack("<L", len(sig)) + sig
    return bytes(key) + tail + bytes(0x100 - len(tail))


image = block(0, b"\0") + block(4, priv_block()) + block(3, bytes(range(0xb8)))
image += block(5, b"\x17" + bytes(0x30)) + block(6, ecdh_block())
image += b"\xff" * (0x1000 - len(image))
print(image.hex())
