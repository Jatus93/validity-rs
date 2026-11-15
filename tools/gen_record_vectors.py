#!/usr/bin/env python3
"""Generate record-layer test vectors for crates/validity (`tls::record`).

A record body, as the sensor sends it after the 5-byte `type,3,3,len` header, is

    iv || AES-256-CBC(enc_key, iv, pad(plaintext || HMAC-SHA256(mac_key, hdr || plaintext)))

where `hdr = type, 0x03, 0x03, len(plaintext) as u16 BE` (no sequence number, unlike
RFC 5246) and `pad` is TLS CBC padding (RFC 5246 section 6.2.3.2). This script builds that
from the spec with stdlib `hmac` and `cryptography`'s AES, not from python-validity's code.

Run: python3 -I tools/gen_record_vectors.py   (needs the `cryptography` package)
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def tls_pad(data: bytes) -> bytes:
    fill = 16 - len(data) % 16
    return data + bytes([fill - 1]) * fill


def seal(mac_key: bytes, enc_key: bytes, iv: bytes, content_type: int, plaintext: bytes) -> bytes:
    hdr = struct.pack(">BBBH", content_type, 3, 3, len(plaintext))
    mac = hmac.new(mac_key, hdr + plaintext, hashlib.sha256).digest()
    enc = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    return iv + enc.update(tls_pad(plaintext + mac)) + enc.finalize()


MAC_KEY = bytes(range(0x00, 0x20))
ENC_KEY = bytes(range(0x40, 0x60))
IV = bytes(range(0xa0, 0xb0))

CASES = [
    # name, content type, plaintext
    ("app_data_empty", 0x17, b""),
    ("handshake_45_bytes", 0x16, bytes(range(45))),
    ("app_data_100_bytes", 0x17, bytes(i * 7 % 256 for i in range(100))),
]

print(f'// mac_key: "{MAC_KEY.hex()}"')
print(f'// enc_key: "{ENC_KEY.hex()}"')
print(f'// iv:      "{IV.hex()}"\n')
for name, content_type, plaintext in CASES:
    print(f"// {name}")
    print(f"content_type: 0x{content_type:02x},")
    print(f'plaintext: "{plaintext.hex()}",')
    print(f'body: "{seal(MAC_KEY, ENC_KEY, IV, content_type, plaintext).hex()}",\n')
