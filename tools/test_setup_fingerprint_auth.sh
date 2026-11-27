#!/bin/bash
# Tests tools/setup_fingerprint_auth.sh against fake trees (its ROOT= mode): no sudo, and the
# real /etc is never touched. Run: tools/test_setup_fingerprint_auth.sh
set -euo pipefail

SCRIPT=$(dirname "$(realpath "$0")")/setup_fingerprint_auth.sh
FAILS=0
TREES=()
trap 'rm -rf "${TREES[@]}"' EXIT

# The stock Arch /etc/pam.d/sudo.
STOCK_SUDO='#%PAM-1.0
auth		include		system-auth
account		include		system-auth
session		include		system-auth'

fail() { echo "FAIL: $1" >&2; FAILS=$((FAILS + 1)); }

# A fake root with stock sudo PAM and, unless $1 is "no-module", pam_fprintd.so installed.
tree() {
  local root
  root=$(mktemp -d)
  TREES+=("$root")
  mkdir -p "$root/etc/pam.d" "$root/usr/lib/security"
  printf '%s\n' "$STOCK_SUDO" >"$root/etc/pam.d/sudo"
  [[ ${1:-} == no-module ]] || : >"$root/usr/lib/security/pam_fprintd.so"
  echo "$root"
}

run() { local root=$1; shift; ROOT=$root "$SCRIPT" "$@" >/dev/null 2>&1; }

# No mktemp leftovers next to the files we replace.
no_temp_files() { [[ -z $(find "$1/etc" -name '.validity-rs.*') ]] || fail "$2: temp file left"; }

test_setup_puts_the_finger_first_and_is_idempotent() {
  local root sudo
  root=$(tree)
  sudo=$root/etc/pam.d/sudo
  run "$root" || fail "setup exited non-zero"
  [[ $(sed -n 3p "$sudo") == *pam_fprintd.so ]] || fail "pam_fprintd not right after the header"
  [[ $(sed -n 1p "$sudo") == '#%PAM-1.0' ]] || fail "header moved"
  grep -q 'pam_fprintd.so' "$root/etc/pam.d/polkit-1" || fail "polkit-1 not written"
  local before
  before=$(cat "$sudo" "$root/etc/pam.d/polkit-1")
  run "$root" || fail "second setup exited non-zero"
  [[ $(cat "$sudo" "$root/etc/pam.d/polkit-1") == "$before" ]] || fail "second run changed files"
  no_temp_files "$root" setup
}

test_files_are_replaced_by_rename_not_rewritten_in_place() {
  local root inode
  root=$(tree)
  inode=$(stat -c %i "$root/etc/pam.d/sudo")
  run "$root"
  [[ $(stat -c %i "$root/etc/pam.d/sudo") != "$inode" ]] || fail "sudo rewritten in place"
  [[ $(stat -c %a "$root/etc/pam.d/sudo") == 644 ]] || fail "sudo mode not 644"
  [[ $(stat -c %a "$root/etc/pam.d/polkit-1") == 644 ]] || fail "polkit-1 mode not 644"
}

test_undo_restores_the_original_files() {
  local root
  root=$(tree)
  printf 'theirs\n' >"$root/etc/pam.d/polkit-1"
  run "$root"
  run "$root" --undo || fail "undo exited non-zero"
  [[ $(cat "$root/etc/pam.d/sudo") == "$STOCK_SUDO" ]] || fail "sudo not restored exactly"
  [[ $(cat "$root/etc/pam.d/polkit-1") == theirs ]] || fail "their polkit-1 not restored"
  [[ ! -e $root/etc/pam.d/polkit-1.before-validity-rs ]] || fail "backup left behind"
  no_temp_files "$root" undo
}

test_undo_removes_a_polkit_file_we_created() {
  local root
  root=$(tree)
  run "$root"
  run "$root" --undo
  [[ ! -e $root/etc/pam.d/polkit-1 ]] || fail "our polkit-1 not removed"
}

test_setup_refuses_without_pam_fprintd() {
  local root
  root=$(tree no-module)
  if run "$root"; then fail "setup succeeded without pam_fprintd.so"; fi
  [[ $(cat "$root/etc/pam.d/sudo") == "$STOCK_SUDO" ]] || fail "sudo changed without the module"
  [[ ! -e $root/etc/pam.d/polkit-1 ]] || fail "polkit-1 written without the module"
}

for t in $(declare -F | awk '$3 ~ /^test_/ { print $3 }'); do
  before=$FAILS
  "$t"
  ((FAILS == before)) && echo "ok   $t" || echo "FAIL $t"
done
((FAILS == 0)) || { echo "$FAILS failure(s)" >&2; exit 1; }
