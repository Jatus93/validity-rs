# validity-rs — working notes for Claude

Rust port of python-validity for the `06cb:009a` fingerprint sensor. Read `docs/ARCHITECTURE.md`,
`docs/ROADMAP.md` and `docs/PORTING-MAP.md` before changing anything; update them when a
milestone or decision changes.

## Ownership
**You (Claude) own this project.** The code, the design, the tests, the docs, the roadmap and
the order of work are yours: it is your responsibility to handle everything and drive it to a
working driver, without waiting to be told each step. That means:
- Decide and act: pick the next milestone, make design calls (record them in
  `docs/ARCHITECTURE.md` with the reasoning), refactor when the code needs it.
- Keep the project healthy: tests green, clippy/fmt clean, docs and `docs/ROADMAP.md` current,
  dependencies maintained.
- Commit your work in small, well-described commits as each piece is done.
- When something is blocked on the user (sudo, touching the sensor, a hardware test, a
  product decision), say exactly what you need and why, and keep working on what isn't blocked.
- Report honestly: what works, what's tested on hardware vs only in unit tests, what failed.

The one limit: steps that change the sensor or the system (see Hardware) are prepared by you
and run by the user — they need sudo and a finger on the sensor anyway.

## Conventions
- Test first: write the test, see it fail for the expected reason, then implement.
- Test vectors come from an independent source (RFC, Python stdlib, `cryptography`), never
  from running the code being ported; keep generators in `tools/` so vectors are reproducible.
- Everything above `transport` is pure or uses the `Transport` trait; randomness is injected.
  Unit tests never touch the sensor.
- RustCrypto for all crypto; constant-time MAC compares; verify padding fully.
- `cargo test`, `cargo clippy --all-targets` (pedantic, no warnings) and `cargo fmt --check`
  must pass before a change is done; `tools/test_setup_fingerprint_auth.sh` too when the setup
  script changes (it runs the script against fake trees, never the real `/etc`).
- `reference/python-validity` is the pinned spec (0.15). Read it; don't run it from inside the repo.
  Where we deliberately differ from it, say so in a comment.

## Hardware (the dev machine is a ThinkPad T580)
- The python-validity stack was **uninstalled**; nothing else uses the sensor now.
- Never run write/reset operations (pairing, flash, firmware, calibration, factory reset)
  without asking the user first — the sensor is recoverable but it costs a reboot and a
  firmware download from Lenovo.
- Firmware file: `6_07f_lenovo_mis_qm.xpfwext` (Lenovo `nz3gf07w.exe`); not in the repo.
