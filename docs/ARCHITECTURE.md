# Architecture

Goal: a Rust replacement for **python-validity + open-fprintd** for Synaptics/Validity
match-on-chip sensors, first target **`06cb:009a`** (ThinkPad T480/T580/X1 Carbon 6th gen),
that plugs into the standard Linux stack (`pam_fprintd`, GNOME, `fprintd-*` CLI) unchanged.

## How the sensor works (what we have to speak)

```
host ──USB bulk/interrupt──▶ sensor (own CPU + flash, matches fingerprints on-chip)
        │
        ├─ plain commands      init, ROM/flash info, factory reset, firmware upload
        └─ TLS-like channel     everything else: calibration, capture, enroll, identify, DB
             ECDH P-256 key exchange, ECDSA P-256 client cert, TLS 1.2 PRF,
             AES-256-CBC + HMAC-SHA256 records (MAC-then-encrypt)
```

- **Pairing** happens once: the host writes a TLS identity into a flash partition, encrypted
  with keys derived from the machine's DMI `product_name` + `product_serial`. Every session
  then re-handshakes using that stored identity.
- **Firmware** (`6_07f_lenovo_mis_qm.xpfwext`) is Lenovo's and is *not* redistributable: it's
  extracted from Lenovo's Windows installer at install time, as python-validity does.
- **Templates never leave the sensor.** The host enrolls (N captures → template on flash) and
  asks "who is this?"; the sensor answers with a record id. The host maps records to users.

## Layers (one module each, bottom to top)

| Module | Responsibility | I/O | Status |
|---|---|---|---|
| `tls::prf`, `tls::padding` | key derivation, CBC padding | none | **done** (tested) |
| `tls::record` | sign/verify (HMAC) + encrypt/decrypt records | none | **done** (tested) |
| `tls::keys` | machine-bound PSK keys, master secret, key block | none | **done** (tested) |
| `tls::handshake` | ClientHello … Finished state machine (sans-IO typestate) | none | **done** (fake sensor) |
| `tls::session` | handshake over `Transport` (`44000000` prefix), then app-data commands | via `Transport` | **done** (fake sensor) |
| `transport` | `trait Transport { cmd() }` + `nusb` USB impl (`wait_int` when capture needs it) | USB | **done** (T580) |
| `command`, `probe` | reply status/LE reader, `trait Channel` (what TLS-level code talks to); read-only `01`/`3e`/`43 02` + parsers | via `Transport` | **done** (T580) |
| `flash` | `read_flash` command; pairing partition parse (PSK-decrypted key, firmware-signed sensor ECDH key, cert) | via `Transport` | pairing parse **done** (T580); `41` write / `42` signature / `1a` commit commands |
| `fwext` | parse/upload `.xpfwext` (read-only `check`, then `upload`) | via `Channel` | **done** (fake sensor); hardware run pending |
| `blobs` | opaque signed blobs copied from `blobs_9a.py` by `tools/extract_blobs.py` | none | `db_write_enable` |
| `calibration` | calibration capture + combine (see the stale-file bug below) | via TLS | |
| `sensor` | hw registers, `identify_sensor`, reboot; later capture, enroll, identify, LED | via TLS | registers/identify/reboot commands |
| `db` | on-chip storage, user/finger records, SIDs | via TLS | |
| daemon (separate crate, later) | `net.reactivated.Fprint` D-Bus API, systemd + udev | D-Bus | |

Rules that keep this testable:

- **Everything above `transport` is pure or talks only to the `Transport` trait.** Unit tests use
  a fake transport that replays recorded exchanges; only `transport`'s USB impl touches hardware.
- **Randomness is injected** (`RngCore` parameter), so a handshake can be replayed
  byte-for-byte in tests from a recorded session with known keys.
- **Crypto comes from RustCrypto** (`hmac`, `sha2`, `aes`, `cbc`, `p256`): no hand-rolled
  primitives. MAC checks are constant-time, padding is fully verified (python-validity does
  neither).
- **New crates only when a milestone needs them** (the daemon is the first expected split).

## Decisions taken

- **License: MIT**, same as python-validity, with its copyright kept in `LICENSE`.
- **Reference implementation pinned** as a git submodule (`reference/python-validity`, 0.15 /
  `a6bbc21`). Port behaviour from there; when they differ on purpose, say so in a comment.
- **USB: `nusb` 0.2** (pure Rust, blocking `transfer_blocking`) over `rusb`/libusb. Upstream
  issue #272 ties this sensor's init failures to libusb 1.0.30 timing; going libusb-free sidesteps
  that. Dropping the transport does not reset the device (python-validity's `close` does).
- **Device access** via a udev `uaccess` rule (`packaging/70-validity.rules`), not by running
  the driver as root for development.

- **Record layer (`tls::record`).** MAC-then-encrypt as the sensor requires, with **no
  sequence number in the MAC** (the sensor's protocol, unlike RFC 5246; replay protection must
  come from the strict command/response pattern above). Padding and MAC failures return one
  indistinguishable `BadRecord` error, so no layer can turn them into a padding oracle; impossible
  lengths are `Malformed`. The IV is a parameter, so callers inject randomness. Not fully
  Lucky13-constant-time: the peer is a USB device, and the error is uniform anyway.
- **Crypto crate generation:** `aes 0.8` / `cbc 0.1` / `hmac 0.12` / `sha2 0.10` (the
  `cipher 0.4`/`digest 0.10` generation). Newer majors exist; move them together, not one by one.

- **Key material is zeroized on drop** (`zeroize`): `DirectionKeys`, `PskKeys`, the master
  secret and PRF intermediates. Best effort: moved stack copies aren't covered.
- **No DMI fallback.** python-validity uses `"VirtualBox"`/`"0"` if DMI can't be read, which
  silently derives wrong keys; we fail instead. Non-ASCII or NUL-containing fields are rejected.

- **Handshake is sans-IO** (`start` → `on_server_hello` → `on_server_finished`, a typestate
  per step): it takes reply bytes and returns flights, so the USB `44000000` prefix and the
  transport stay out of it and every step is unit-testable. Kept quirks: ECDH against the
  sensor's static key, client `Finished` not hashed, ClientHello extension length 2 short,
  odd `Certificate` length fields. Deliberate fixes: fixed 32-byte coordinates in
  `ClientKeyExchange` (python-validity strips leading zeros), strict framing (no zero-padding
  of truncated headers), constant-time `Finished` compare, RFC 6979 deterministic ECDSA.
  Strict framing held on the real sensor (M2, 2026-11-15).

- **Before-TLS init is not sent.** python-validity sends `19` and the `init_hardcoded` blob
  before reading the pairing; on the T580 the plain reads, the flash read and the handshake all
  work without them (M2), so we leave them out until a step proves it needs them.
- **Firmware upload is stricter than python-validity.** A failed `db_write_enable` stops the
  upload (python-validity ignores its status), and the image size is checked against partition
  2 before anything is written. An interrupted upload is resumed by re-running it from 0: the
  sensor only reports firmware once the signature (`42`) is accepted.
- **Sessions are not freed.** python-validity reboots the sensor (`05 02 00` over TLS) on exit
  because the sensor "keeps creating new TLS sessions and eventually runs out of memory". The
  read-only checks don't reboot; if repeated runs start failing, a power cycle (or the reboot
  command, with the user's OK) clears it. The daemon (M6) will keep one session open.

## Open decisions

- **Talking to PAM/GNOME.** Option A: our daemon owns `net.reactivated.Fprint` and the stock
  `pam_fprintd.so` + `fprintd-*` clients talk to it (needs `fprintd-clients`, not the full
  `fprintd`, whose daemon claims the same bus name). Option B: a libfprint driver upstream
  instead — the "right" long-term home, but C, and libfprint has avoided this sensor family
  because of the TLS/pairing layer. Recommendation: A first, keep the protocol crate reusable.
- **Tables and blobs** (`blobs_9a.py`, `hw_tables.py`, `generated_tables.py`, ~2,300 lines of
  data): generate Rust constants with a script from the pinned reference rather than hand-copying.

## Known traps (from debugging python-validity on a T580, 2026-11)

- **Calibration is additive.** python-validity adds a new calibration onto
  `/var/run/python-validity/calib-data.bin` if the file exists; after a factory reset that
  produced a skewed calibration and verify never matched. Ours must start from zero after a
  reset, and nobody may touch the sensor while it calibrates.
- **Windows Hello / BIOS fingerprint data share the chip.** A finger also enrolled there breaks
  matching from Linux (upstream #224). Document it; consider detecting foreign records.
- **udev restarts the service** whenever the sensor re-enumerates (which its own shutdown
  causes), so tools that need exclusive access must stop and mask it first.
- **Init after a failed firmware upload** left the sensor answering `get_flash_info` with
  `0401` / short replies / timeouts (upstream #272, PR #290). Our init must be resumable.
