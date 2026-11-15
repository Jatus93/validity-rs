#!/bin/sh
# Downloads Lenovo's driver package and extracts the 06cb:009a firmware extension, the way
# python-validity's validity-sensors-firmware does. The file stays OUTSIDE the repo.
# Usage: tools/fetch_firmware.sh [DIR]   (default: ~/.local/share/validity-rs)   needs innoextract
set -eu
URL=https://download.lenovo.com/pccbbs/mobiles/nz3gf07w.exe
SHA512=a4a4e6058b1ea8ab721953d2cfd775a1e7bc589863d160e5ebbb90344858f147d695103677a8df0b2de0c95345df108bda97196245b067f45630038fb7c807cd
NAME=6_07f_lenovo_mis_qm.xpfwext
DIR=${1:-"$HOME/.local/share/validity-rs"}
command -v innoextract >/dev/null || { echo "install innoextract (pacman -S innoextract)" >&2; exit 1; }
mkdir -p "$DIR"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
curl -fL -A 'Mozilla/5.0 (X11; Linux)' -o "$TMP/fw.exe" "$URL"
echo "$SHA512  $TMP/fw.exe" | sha512sum -c -
innoextract --silent --output-dir "$TMP/out" --include "$NAME" "$TMP/fw.exe"
find "$TMP/out" -name "$NAME" -exec install -m644 {} "$DIR/$NAME" \;
test -f "$DIR/$NAME"
echo "$DIR/$NAME"
