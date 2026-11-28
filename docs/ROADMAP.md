# Roadmap

Each milestone has acceptance criteria that are checked by tests (or, for hardware steps, by
a documented manual check). Hardware risk: **none** = never touches the sensor, **read** =
talks to it but changes nothing, **write** = changes flash (recoverable with a factory reset
plus the Lenovo firmware file, but plan for it).

| # | Milestone | Hardware | Done when |
|---|---|---|---|
| M0 | Scaffold, PRF, CBC padding | none | ✅ vectors from RFC/stdlib pass; strict padding errors |
| M0.1 | Record layer: HMAC sign/verify, AES-256-CBC encrypt/decrypt | none | ✅ vectors from stdlib `hmac` + `cryptography`; tamper/length tests; constant-time MAC compare |
| M0.2 | Machine-bound PSK keys from DMI; master secret + key block split | none | ✅ vectors from the RFC PRF + reference constants (`tools/gen_vectors.py`); verified on hardware at M2 when the stored pairing decrypts |
| M0.3 | Handshake state machine against a fake transport | none | ✅ completes against a fake sensor (own framing, verifies CertificateVerify + Finished); byte-exact replay with a seeded RNG; fault tests |
| M1 | USB transport + read-only probe CLI: open device, `identify_sensor` (`0x75`), ROM/flash info | **read** | ✅ on the T580 (2026-11-15): ROM 6.7 build 164, 5 partitions, firmware extension not loaded |
| M1.1 | *Optional:* capture a reference session (`usbmon`) from python-validity | read | only if M2 needs real traffic to debug; needs a temporary python-validity install outside the repo |
| M2 | TLS session with an already-paired sensor | read | ✅ on the T580 (2026-11-15): stored pairing decrypts with our PSK, sensor key verifies against fwpub, handshake + `01` over TLS work — no `init_hardcoded` needed |
| M3a | Firmware extension upload (sensor is paired but has no fwext) | **write** | ✅ on the T580 (2026-11-15): 198,016-byte image accepted, fwext 1.2 (8 modules) after reboot |
| M3 | Pairing + flash partitioning (fresh sensor) | **write** | fresh sensor → paired → firmware loaded; survives an interrupted upload |
| M4 | Calibration (from zero after reset) | write | ✅ on the T580 (2026-11-15): 57K0 FM-3367-001 (type 0x199); 3 scans + clean slate from zero, 13,512-byte clean slate written to partition 6; needs `init_hardcoded` first |
| M5 | Capture, enroll, identify, on-chip DB | write | ✅ on the T580 (2026-11-15): right index enrolled (11 images), 10/10 matched, another finger 0/10 |
| M6 | Daemon: `net.reactivated.Fprint` over D-Bus (`zbus`), systemd unit, udev rule | read | ✅ on the T580 (2026-11-15): systemd unit (hardened) runs, `sudo` and polkit prompts (`pkexec`) via `pam_fprintd` ✅; `fprintd-list` ✅, `fprintd-verify` ✅ (match / no-match), `fprintd-enroll` ✅ (polkit password prompt, 11 stages), `fprintd-delete` ✅; 2026-11-27: re-enrolling an enrolled finger ✅ (old record dropped after the scan; the sensor refuses a duplicate with `0x04c3`), fingers listed in finger order ✅, a client killed mid-scan frees the claim at once ✅, unit hardened to `systemd-analyze security` 1.4 (no capabilities, USB-only devices, syscall filter) with list/verify/enroll/`sudo` ✅ |
| M7 | Suspend/resume, re-enumeration, packaging (PKGBUILD) | read | code ✅ (logind inhibitor + reopen, `packaging/arch/{validity-rs,fprintd-clients}`; both packages build and install on the T580, no fprintd, no masked units, nothing links libfprint, verify + `sudo` work (2026-11-15)); 1 suspend cycle ✅ (closed for sleep → resumed → reopened, verify ok); ⏸ 20-cycle run (`tools/suspend_test.sh`) postponed until the T580's own suspend-to-RAM issue is fixed (2026-11-15); CI (`.github/workflows/ci.yml`) checks every push and attaches both packages to each `v*` release (2026-11-27); AUR publishing deferred |

**Security audit (2026-11-28):** fixed in code, unit-tested: validityd accepts only prints it
enrolled (allowlist of record digests; prints from 0.1.0 must be re-enrolled), a bounded job
queue, escaped client strings in the journal, `InaccessiblePaths=` for shadow/sudoers/ssh in
the unit, CI actions pinned by SHA plus a RustSec job. ✅ On the T580 (2026-11-28, 0.1.0-1): the
daemon starts under the new sandbox, old prints are no longer listed, a re-enrolled finger is
listed and verifies. ✅ Release v0.2.1 from GitHub (2026-11-28): clean uninstall, install of
the release packages, `validity-setup` end to end (after the stale-TLS-session fix), verify
and `sudo` with the finger.

**Dependency migrations (next):** `cargo audit` reports RUSTSEC-2026-0387 (timing leaks in
`crypto-bigint` 0.5, via `p256` 0.13) and zbus 5's unmaintained `zvariant`/`zbus_names`; both
are ignored in `.cargo/audit.toml` until we move to the RustCrypto 0.14 stack (TLS code, then
an M2/M5 re-check on the T580) and to zbus 6.

**Why M0.3 no longer waits for a capture (2026-11-15):** python-validity is uninstalled and was
misbehaving on this sensor, so a recorded session is expensive and may not even be a good
reference. A fake sensor implementing the server side from the same spec tests the state machine
now; the real sensor is the check at M2. A capture stays available as a debugging tool.

## Effort, honestly

The logic to port is ~2,500 lines of Python (TLS 540, sensor 930, DB 265, flash 350, USB 150)
plus ~2,300 lines of tables and a ~300-line D-Bus service. M0 is days; M1–M2 are the first real
risk; full parity (M6) is **weeks of focused work, not days**, most of it on hardware-in-the-loop
debugging of undocumented behaviour. The cheaper fix for *one* machine is still upstream PR #290;
this project is worth it if you want a maintained, testable driver.
