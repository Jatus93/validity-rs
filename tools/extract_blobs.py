"""Extracts the 06cb:009a command blobs we send from the pinned python-validity reference.

Run from the repo root: python3 -I tools/extract_blobs.py
The blobs are opaque, sensor-signed byte strings; we copy them, never generate them.
"""
import pathlib
import re

SRC = pathlib.Path('reference/python-validity/validitysensor/blobs_9a.py')
OUT = pathlib.Path('crates/validity/blobs/9a')
NAMES = ['db_write_enable', 'init_hardcoded', 'init_hardcoded_clean_slate']

text = SRC.read_text()
OUT.mkdir(parents=True, exist_ok=True)
for name in NAMES:
    m = re.search(name + r" = unhex\('''(.*?)'''\)", text, re.S)
    data = bytes.fromhex(re.sub(r'\s', '', m.group(1)))
    (OUT / f'{name}.bin').write_bytes(data)
    print(name, len(data))
