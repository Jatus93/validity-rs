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

Install (once the AUR packages are published, see `packaging/aur/README.md`):

```sh
paru -S validity-rs   # pulls in fprintd-clients
validity-setup        # guided: firmware, calibration, enrollment, sudo and lock screen
```

Daemon (M6/M7): `validityd` serves fprintd's D-Bus API, so `pam_fprintd`, `fprintd-*` and GNOME
use the sensor. Install it as two packages: `fprintd-clients` (fprintd's PAM module, clients and
polkit actions, without its daemon or libfprint) and `validity-rs` (daemon, tools, unit, D-Bus
files):

```sh
gpg --recv-keys D4C501DA48EB797A081750939449C2F50996635F   # fprintd maintainer, once
(cd packaging/arch/fprintd-clients && makepkg -sri)  # replaces the fprintd package
(cd packaging/arch/validity-rs && makepkg -si)
sudo systemctl enable --now validityd
fprintd-list "$USER" && fprintd-verify
# fingerprint for sudo: first auth line of /etc/pam.d/sudo
#   auth      sufficient  pam_fprintd.so
```

All of the following is automated, idempotently, by `tools/setup_fingerprint_auth.sh`
(`--check` reports, `--undo` removes what it added). It refuses to run without
`pam_fprintd.so`, and replaces each PAM file atomically, so an interrupted run can't leave a
broken `sudo` stack.

Fingerprint in GNOME: the lock screen uses GDM's `gdm-fingerprint` PAM service, which already
uses `pam_fprintd`; it only needs your `org.gnome.login-screen enable-fingerprint-authentication`
setting on:

```sh
gsettings set org.gnome.login-screen enable-fingerprint-authentication true
```

The GDM login screen itself can't use it on GNOME 51: its rewritten login code
(`authServicesLegacy.js`) connects to the fingerprint reader only when re-authenticating an open
session (lock screen). GNOME 50 (`gdm/util.js`) also offered it at the initial login; no driver
or configuration change brings that back.

Admin prompts (polkit dialogs, `pkexec`): an `/etc/pam.d/polkit-1` that tries the finger first
(it shadows the packaged `/usr/lib/pam.d/polkit-1`; delete it to undo):

```
#%PAM-1.0
auth       sufficient   pam_fprintd.so
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    include      system-auth
```

A fingerprint login does not unlock the GNOME keyring (that needs the password), so GNOME asks
for the password the first time something uses the keyring. Remote logins are unaffected:
`pam_fprintd` skips sessions with a remote host.

The udev rule in `packaging/70-validity.rules` is for development only (running the CLI tools
without sudo); it isn't packaged, since raw USB access would bypass the daemon.

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how the sensor works, layers, decisions, known traps
- [docs/ROADMAP.md](docs/ROADMAP.md) — milestones M0–M7 with acceptance criteria and hardware risk
- [docs/PORTING-MAP.md](docs/PORTING-MAP.md) — which python-validity file becomes which module

The sensor firmware is Lenovo's and is never stored in this repository.
