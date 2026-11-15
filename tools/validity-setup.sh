#!/bin/bash
# validity-setup: guided first-time setup for a 06cb:009a sensor with validity-rs.
#   1. firmware extension (downloads Lenovo's driver package, uploads to the sensor)
#   2. pairing + TLS check
#   3. calibration (from zero)
#   4. validityd service
#   5. finger enrollment
#   6. fingerprint for sudo, admin prompts and the lock screen
# Each step checks the current state first and only asks when something is missing; every
# write to the sensor or the system needs a "y". Run as your normal user; it uses sudo.
set -euo pipefail

FW_NAME=6_07f_lenovo_mis_qm.xpfwext
FW_DIR=${XDG_DATA_HOME:-$HOME/.local/share}/validity-rs
HERE=$(dirname "$(readlink -f "$0")")

say() { printf '%s\n' "$*"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
ask() {
  local answer
  read -r -p "$1 [y/N] " answer || true
  [[ $answer == [yYsS]* ]]
}

# An installed command, or the same tool in a source checkout (tools/ or target/release/).
tool() {
  local name=$1 repo=${2:-}
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
  elif [[ -n $repo && -x $HERE/$repo ]]; then
    printf '%s\n' "$HERE/$repo"
  elif [[ -x $HERE/../target/release/$name ]]; then
    printf '%s\n' "$HERE/../target/release/$name"
  else
    die "$name not found (install the validity-rs package)"
  fi
}

PROBE=$(tool validity-probe)
TLS_CHECK=$(tool validity-tls-check)
FWEXT=$(tool validity-fwext)
CALIBRATE=$(tool validity-calibrate)
FETCH=$(tool validity-fetch-firmware fetch_firmware.sh)
PAM_SETUP=$(tool validity-pam-setup setup_fingerprint_auth.sh)

[[ $EUID -ne 0 ]] || die "run as your normal user (enrollment and the lock screen are per user); it uses sudo itself"
sudo -v

# The CLI tools and the daemon can't hold the sensor at the same time.
daemon_was_active=0
if systemctl is-active --quiet validityd; then
  daemon_was_active=1
  sudo systemctl stop validityd
fi
restore_daemon() { ((daemon_was_active)) && sudo systemctl start validityd || true; }
trap restore_daemon EXIT

step "1/6 Firmware"
probe=$(sudo "$PROBE") || die "the sensor did not answer: $probe"
if grep -q "Firmware extension: not loaded" <<<"$probe"; then
  say "No firmware extension on the sensor; it is needed for scanning."
  fw=$FW_DIR/$FW_NAME
  if [[ ! -f $fw ]]; then
    ask "Download Lenovo's driver package (nz3gf07w.exe, checksum-verified) and extract $FW_NAME to $FW_DIR?" ||
      die "the firmware is required"
    "$FETCH" "$FW_DIR"
  fi
  sudo "$FWEXT" "$fw"
  ask "Upload it to the sensor? (writes flash partition 2, then reboots the sensor)" || die "the firmware is required"
  sudo "$FWEXT" --write "$fw"
  say "Waiting for the sensor to come back..."
  sleep 8
  probe=$(sudo "$PROBE") || die "the sensor did not come back: $probe"
  grep -q "Firmware extension: not loaded" <<<"$probe" && die "the sensor still reports no firmware"
fi
grep "Firmware extension:" <<<"$probe"

step "2/6 Pairing and encrypted channel"
if ! out=$(sudo "$TLS_CHECK" 2>&1); then
  say "$out"
  grep -q "NotPaired" <<<"$out" &&
    die "the sensor is not paired; pairing a factory-fresh sensor is not supported by validity-rs yet"
  die "the encrypted channel could not be opened"
fi
grep -E "pairing: ok|TLS handshake: ok" <<<"$out"

step "3/6 Calibration"
out=$(sudo "$CALIBRATE") || die "$out"
if grep -q "partition 6: valid clean slate" <<<"$out" && grep -q "host calibration file: matches flash" <<<"$out"; then
  say "Calibrated."
else
  grep -E "partition 6|host calibration file" <<<"$out"
  ask "Calibrate now? Keep your fingers OFF the sensor. (writes flash partition 6)" || die "calibration is required"
  sudo "$CALIBRATE" --write
fi

step "4/6 Fingerprint daemon"
sudo systemctl enable --now validityd
daemon_was_active=0 # running from now on; nothing to restore
systemctl is-active validityd

step "5/6 Fingers"
if enrolled=$(fprintd-list "$USER" 2>/dev/null) && grep -q ' - #' <<<"$enrolled"; then
  grep ' - #' <<<"$enrolled"
  ask "Enroll another finger?" && enroll=1 || enroll=0
else
  say "No fingers enrolled for $USER."
  enroll=1
fi
if ((enroll)); then
  read -r -p "Which finger? [right-index-finger] " finger || true
  finger=${finger:-right-index-finger}
  say "Touch the sensor repeatedly until it says enroll-completed (polkit asks for your password first)."
  fprintd-enroll -f "$finger"
fi

step "6/6 Login integration"
if ask "Use the fingerprint for sudo, admin prompts and the lock screen? (edits /etc/pam.d/sudo and /etc/pam.d/polkit-1; password always works as a fallback)"; then
  "$PAM_SETUP"
else
  say "Skipped; run validity-pam-setup later to enable it."
fi

step "Done"
say "Try it: fprintd-verify, or sudo -k && sudo true"
