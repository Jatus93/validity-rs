# validity-rs

A Rust driver for Synaptics/Validity **match-on-chip** fingerprint sensors, starting with
**`06cb:009a`** (ThinkPad T480/T580/X1 Carbon 6), ported from
[python-validity](https://github.com/uunicorn/python-validity). Goal: replace
python-validity + open-fprintd and work with the stock `pam_fprintd` / GNOME / `fprintd-*`.

**Status: M2** — on the T580 the probe works and the TLS channel opens with the existing
pairing. Firmware extension uploaded (M3a). Calibrated from zero (M4). Enroll and identify work on the T580 (M5). `validityd` (M6) serves `fprintd-*`, polkit and `sudo` via `pam_fprintd` on the T580. Next: suspend/resume and packaging (M7).

```sh
git submodule update --init      # reference/python-validity, pinned to 0.15
cargo test                       # unit tests, no sensor needed
python3 -I tools/gen_vectors.py         # regenerate the PRF and key vectors (stdlib only)
python3 -I tools/gen_record_vectors.py  # regenerate the record vectors (needs `cryptography`)
```

Read-only probe (sends only ROM/flash/firmware info queries; never writes or resets):

```sh
sudo install -m644 packaging/70-validity.rules /etc/udev/rules.d/   # once, or use sudo below
sudo udevadm control --reload && sudo udevadm trigger --attr-match=idVendor=06cb
cargo run --bin validity-probe
sudo ./target/debug/validity-tls-check   # M2: pairing + TLS handshake (root: DMI serial)
```

Firmware extension (M3a). The dry run is read-only; `--write` writes flash partition 2 and
reboots the sensor:

```sh
tools/fetch_firmware.sh                  # Lenovo nz3gf07w.exe → ~/.local/share/validity-rs (needs innoextract)
sudo ./target/debug/validity-fwext ~/.local/share/validity-rs/6_07f_lenovo_mis_qm.xpfwext
sudo ./target/debug/validity-fwext --write ~/.local/share/validity-rs/6_07f_lenovo_mis_qm.xpfwext
```

Calibration (M4). Both first commands are read-only; `--write` scans (keep fingers off), then
writes flash partition 6 and `/var/lib/validity-rs/calib-data.bin`:

```sh
sudo ./target/debug/validity-sensor-info
sudo ./target/debug/validity-calibrate
sudo ./target/debug/validity-calibrate --write
```

Fingerprints (M5). `validity-db` and `validity-verify` don't change the database; enroll and
`--delete` do:

```sh
sudo ./target/debug/validity-db                       # list storage, users, fingers
sudo ./target/debug/validity-enroll right-index-finger
sudo ./target/debug/validity-verify 10
sudo ./target/debug/validity-db --delete RECORD
```

Daemon (M6): `validityd` serves fprintd's D-Bus API, so `pam_fprintd`, `fprintd-*` and GNOME
use the sensor. It needs the `fprintd` package for those clients and the polkit policy, with
fprintd's own daemon masked:

```sh
sudo pacman -S fprintd && sudo systemctl mask fprintd.service
cargo build --release
sudo install -m755 target/release/validityd /usr/local/bin/
sudo install -m644 packaging/validityd-dbus.conf /etc/dbus-1/system.d/validityd.conf
sudo install -m644 packaging/validityd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now validityd
fprintd-list "$USER" && fprintd-verify
```

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how the sensor works, layers, decisions, known traps
- [docs/ROADMAP.md](docs/ROADMAP.md) — milestones M0–M7 with acceptance criteria and hardware risk
- [docs/PORTING-MAP.md](docs/PORTING-MAP.md) — which python-validity file becomes which module

The sensor firmware is Lenovo's and is never stored in this repository.
