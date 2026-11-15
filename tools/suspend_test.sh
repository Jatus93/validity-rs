#!/bin/sh
# M7 acceptance: N suspend/resume cycles (default 20) through logind, checking after each
# wake that validityd reopens the sensor (fprintd-list forces a reopen + TLS handshake; no
# finger needed). Run as your user; it asks for sudo once for the RTC wake alarm.
# Usage: tools/suspend_test.sh [CYCLES] [SECONDS_ASLEEP]
set -eu
cycles=${1:-20}
asleep=${2:-15}
user=$(id -un)
sudo -v
i=1
while [ "$i" -le "$cycles" ]; do
  # Arm the RTC alarm, then suspend via logind so validityd sees PrepareForSleep.
  sudo rtcwake -m no -s "$asleep" >/dev/null
  systemctl suspend
  sleep $((asleep + 8)) # back from sleep and settled
  if fprintd-list "$user" >/dev/null 2>&1; then
    echo "cycle $i/$cycles: ok"
  else
    echo "cycle $i/$cycles: FAILED (fprintd-list)" >&2
    journalctl -u validityd -b --no-pager | tail -15 >&2
    exit 1
  fi
  i=$((i + 1))
done
echo "$cycles cycles ok; now touch-test once: fprintd-verify"
