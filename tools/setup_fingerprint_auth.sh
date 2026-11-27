#!/bin/bash
# Turns on fingerprint authentication with validityd, idempotently:
#   - sudo:            `auth sufficient pam_fprintd.so` first in /etc/pam.d/sudo
#   - admin prompts:   /etc/pam.d/polkit-1 trying the finger first (shadows /usr/lib/pam.d/polkit-1)
#   - lock screen:     your own org.gnome.login-screen setting
# Not the GDM login screen: GNOME >= 51 only offers the fingerprint when re-authenticating an
# open session (authServicesLegacy.js: `_connectFingerprintManager` returns unless reauthOnly);
# GNOME 50 still offered it at login. Earlier versions of this script set up GDM
# dconf files for it; a normal run now removes them.
# Run as your normal user; it uses sudo for the system files. Safe to run again: it only writes
# what differs. Everything it adds carries a "validity-rs" marker, and --undo removes exactly that.
#
#   tools/setup_fingerprint_auth.sh            set everything up
#   tools/setup_fingerprint_auth.sh --check    report what is set, change nothing
#   tools/setup_fingerprint_auth.sh --undo     remove what this script added
#
# Testing: ROOT=/some/dir runs against a fake tree without sudo, gsettings or dconf update.
set -euo pipefail

MARK="# validity-rs: fingerprint via validityd (tools/setup_fingerprint_auth.sh)"
ROOT=${ROOT:-}
SUDO=sudo
[[ -n $ROOT ]] && SUDO=

SUDO_PAM=$ROOT/etc/pam.d/sudo
POLKIT_PAM=$ROOT/etc/pam.d/polkit-1
PAM_MODULE=$ROOT/usr/lib/security/pam_fprintd.so
GDM_PROFILE=$ROOT/etc/dconf/profile/gdm
GDM_DB=$ROOT/etc/dconf/db/gdm.d/90-fingerprint
GDM_LOCK=$ROOT/etc/dconf/db/gdm.d/locks/90-fingerprint
KEY=org.gnome.login-screen

POLKIT_CONTENT="#%PAM-1.0
$MARK
auth       sufficient   pam_fprintd.so
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    include      system-auth"
PROFILE_CONTENT="$MARK
user-db:user
system-db:gdm
file-db:/usr/share/gdm/greeter-dconf-defaults"
DB_CONTENT="$MARK
[org/gnome/login-screen]
enable-fingerprint-authentication=true"
LOCK_CONTENT="$MARK
/org/gnome/login-screen/enable-fingerprint-authentication"

say() { printf '%-14s %s\n' "$1" "$2"; }

# Replaces $1 with stdin, mode 644, atomically: a temp file in the same directory renamed
# over it, so an interrupted run never leaves a half-written PAM file (a broken sudo stack
# locks you out of sudo). Exits rather than install empty content.
replace() {
  local path=$1 dir tmp
  dir=$(dirname "$path")
  $SUDO mkdir -p "$dir"
  tmp=$($SUDO mktemp "$dir/.validity-rs.XXXXXX")
  if $SUDO tee "$tmp" >/dev/null && $SUDO test -s "$tmp" && $SUDO chmod 644 "$tmp"; then
    $SUDO mv -f "$tmp" "$path"
  else
    $SUDO rm -f "$tmp"
    echo "could not write $path; left it unchanged" >&2
    exit 1
  fi
}

# Writes $2 to $1 unless it already has exactly that content. Returns 0 if it wrote.
put() {
  local path=$1 content=$2
  if [[ -f $path ]] && [[ "$(cat "$path")" == "$content" ]]; then
    return 1
  fi
  if [[ -f $path ]] && ! grep -qF "$MARK" "$path"; then
    $SUDO cp -a "$path" "$path.before-validity-rs" # keep someone else's file
  fi
  printf '%s\n' "$content" | replace "$path"
}

# Removes $1 if this script created it (has the marker); restores a saved original.
unput() {
  local path=$1
  [[ -f $path ]] && grep -qF "$MARK" "$path" || return 1
  if [[ -f $path.before-validity-rs ]]; then
    $SUDO mv -f "$path.before-validity-rs" "$path" # one rename: no moment without the file
  else
    $SUDO rm -f "$path"
  fi
}

sudo_has_finger() { [[ -f $SUDO_PAM ]] && grep -qE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_fprintd\.so' "$SUDO_PAM"; }

setup_sudo() {
  if sudo_has_finger; then say sudo "already uses the fingerprint"; return; fi
  [[ -f $SUDO_PAM ]] || { say sudo "no $SUDO_PAM, skipped"; return; }
  # Insert the marker and the line right after the #%PAM-1.0 header (or at the top).
  awk -v mark="$MARK" '
    !done && NR == 1 && /^#%PAM/ { print; print mark; print "auth      sufficient  pam_fprintd.so"; done = 1; next }
    !done { print mark; print "auth      sufficient  pam_fprintd.so"; done = 1 }
    { print }' "$SUDO_PAM" | replace "$SUDO_PAM"
  say sudo "fingerprint first, password fallback"
}

undo_sudo() {
  grep -qF "$MARK" "$SUDO_PAM" 2>/dev/null || { say sudo "nothing of ours"; return; }
  # Drop the marker line and the pam_fprintd line right after it.
  awk -v mark="$MARK" '$0 == mark { skip = 1; next } skip && /pam_fprintd\.so/ { skip = 0; next } { skip = 0; print }' \
    "$SUDO_PAM" | replace "$SUDO_PAM"
  say sudo "restored (password only, unless you added pam_fprintd yourself)"
}

gdm_undo() {
  local changed=0
  unput "$GDM_PROFILE" && changed=1
  unput "$GDM_DB" && changed=1
  unput "$GDM_LOCK" && changed=1
  if ((changed)); then
    [[ -z $ROOT ]] && $SUDO dconf update
    say "login screen" "removed our GDM dconf files (unused by GNOME >= 51)"
  else
    say "login screen" "password; GNOME >= 51 offers the finger only to unlock"
  fi
}

lock_screen() {
  local want=$1
  [[ -n $ROOT ]] && { say "lock screen" "skipped (ROOT set)"; return; }
  if [[ "$(gsettings get $KEY enable-fingerprint-authentication)" == "$want" ]]; then
    say "lock screen" "already $want"
  else
    gsettings set $KEY enable-fingerprint-authentication "$want"
    say "lock screen" "set to $want"
  fi
}

check() {
  local s
  sudo_has_finger && s="fingerprint first" || s="password only"
  say sudo "$s"
  grep -qF "$MARK" "$POLKIT_PAM" 2>/dev/null && s="fingerprint first" || s="not set by us"
  say "admin prompts" "$s"
  [[ -f $GDM_DB ]] && s="stale GDM files (run the script to remove)" || s="password (GNOME offers the finger only to unlock)"
  say "login screen" "$s"
  if [[ -z $ROOT ]]; then
    say "lock screen" "$(gsettings get $KEY enable-fingerprint-authentication)"
    say validityd "$(systemctl is-active validityd 2>/dev/null || true)"
  fi
}

main() {
  if [[ $EUID -eq 0 && -z $ROOT ]]; then
    echo "run as your normal user (the lock-screen setting is per user); it uses sudo itself" >&2
    exit 1
  fi
  case ${1:-} in
    --check) check ;;
    --undo)
      undo_sudo
      unput "$POLKIT_PAM" && say "admin prompts" "restored" || say "admin prompts" "nothing of ours"
      gdm_undo
      lock_screen false
      ;;
    "")
      if [[ ! -f $PAM_MODULE ]]; then
        # Never point sudo at a module that is not installed.
        echo "no $PAM_MODULE: install fprintd-clients (packaging/arch/fprintd-clients) first" >&2
        exit 1
      fi
      if [[ -z $ROOT ]] && ! systemctl is-active --quiet validityd; then
        echo "validityd is not running: sudo systemctl enable --now validityd" >&2
        exit 1
      fi
      [[ -n $SUDO ]] && sudo -v
      setup_sudo
      put "$POLKIT_PAM" "$POLKIT_CONTENT" && say "admin prompts" "fingerprint first, password fallback" ||
        say "admin prompts" "already use the fingerprint"
      gdm_undo # GNOME >= 51 ignores it at initial login; remove what older runs added
      lock_screen true
      ;;
    *) sed -n '2,15p' "$0" >&2; exit 2 ;;
  esac
}

main "$@"
