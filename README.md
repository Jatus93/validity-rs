# validity-rs

A Rust driver for Synaptics/Validity **match-on-chip** fingerprint sensors, starting with
**`06cb:009a`** (ThinkPad T480/T580/X1 Carbon 6), ported from
[python-validity](https://github.com/uunicorn/python-validity). Goal: replace
python-validity + open-fprintd and work with the stock `pam_fprintd` / GNOME / `fprintd-*`.

**Status: M0.3** — the whole TLS layer without hardware: PRF, CBC padding, record protection,
key derivation and the handshake (tested against a fake sensor). No hardware access yet.

```sh
git submodule update --init      # reference/python-validity, pinned to 0.15
cargo test                       # unit tests, no sensor needed
python3 -I tools/gen_vectors.py         # regenerate the PRF and key vectors (stdlib only)
python3 -I tools/gen_record_vectors.py  # regenerate the record vectors (needs `cryptography`)
```

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how the sensor works, layers, decisions, known traps
- [docs/ROADMAP.md](docs/ROADMAP.md) — milestones M0–M7 with acceptance criteria and hardware risk
- [docs/PORTING-MAP.md](docs/PORTING-MAP.md) — which python-validity file becomes which module

The sensor firmware is Lenovo's and is never stored in this repository.
