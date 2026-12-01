#!/usr/bin/env bash
# SecScanner PYTHON REPAIR (offline). Re-installs the scanner's own Python 3.12 + Semgrep in <install>/python.
# Use it when `semgrep --version` fails with errors like "No module named 'linecache'".
#
#   bash repair_python.sh                               (install in ~/.local/share/secscanner)
#   bash repair_python.sh /root/.local/share/secscanner (or the .../app folder)
#
# Only <install>/python is replaced (old one kept as python.old-<date>); code, config, DB and reports are untouched.
# If anything fails, the old Python is put back.
set -euo pipefail

DEST="${1:-${SECSCANNER_HOME:-$HOME/.local/share/secscanner}}"
DEST="${DEST%/}"
[ "$(basename "$DEST")" = "app" ] && DEST="$(dirname "$DEST")"
die() { echo "ERROR: $*" >&2; exit 1; }

echo "=============================================="
echo " SecScanner Python + Semgrep repair (offline)"
echo "=============================================="
[ "$(uname -m)" = "x86_64" ] || die "only x86_64 is supported"
[ -f "$DEST/app/main.py" ] || die "no scanner in $DEST (expected $DEST/app/main.py)"
DEST="$(cd "$DEST" && pwd)"
FREE_MB=$(df -Pm "$DEST" | awk 'NR==2 {print $4}')
[ "${FREE_MB:-0}" -ge 1500 ] || die "need about 1.5 GB free in $DEST (free: ${FREE_MB} MB)"

echo "[1/4] Unpacking"
TMP="$DEST/.repair_tmp"
rm -rf "$TMP"; mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT
LINE=$(awk '/^__PAYLOAD_BELOW__$/ {print NR + 1; exit 0}' "$0")
tail -n +"$LINE" "$0" | tar --no-same-owner -xzf - -C "$TMP"

echo "[2/4] Installing fresh Python 3.12 in $DEST/python"
OLD=""
if [ -e "$DEST/python" ]; then
    OLD="$DEST/python.old-$(date +%Y%m%d-%H%M%S)"
    mv "$DEST/python" "$OLD"
fi
mv "$TMP/python" "$DEST/python"
restore() {
    rm -rf "$DEST/python"
    if [ -n "$OLD" ] && [ -e "$OLD" ]; then mv "$OLD" "$DEST/python"; fi
    die "$1 - the old Python was put back, nothing changed"
}

echo "[3/4] Installing Semgrep and packages (offline wheels)"
"$DEST/python/bin/python3" -m pip install -q --no-index --find-links "$TMP/wheels" \
    --disable-pip-version-check --no-warn-script-location --root-user-action=ignore -r "$TMP/requirements.txt" || restore "pip install failed"

echo "[4/4] Checking"
"$DEST/python/bin/python3" -c "import linecache, logging, traceback, inspect, sqlite3, yaml, psutil" \
    || restore "the new Python does not work"
V="$("$DEST/python/bin/semgrep" --version 2>&1 | tail -1)" || restore "semgrep does not start: $V"
echo "  semgrep $V  ($DEST/python/bin/semgrep)"

# the `semgrep` command on PATH (e.g. /usr/local/bin/semgrep) must work too - the scanner calls that one
ON_PATH="$(command -v semgrep || true)"
if [ -n "$ON_PATH" ] && ! "$ON_PATH" --version >/dev/null 2>&1; then
    if [ -w "$(dirname "$ON_PATH")" ]; then
        mv "$ON_PATH" "$ON_PATH.broken-$(date +%Y%m%d-%H%M%S)"
        ln -s "$DEST/python/bin/semgrep" "$ON_PATH"
        echo "  $ON_PATH was broken - now points to the repaired semgrep (old file kept as $ON_PATH.broken-*)"
    else
        echo "  WARNING: $ON_PATH still fails and cannot be changed by this user - run as root, or put"
        echo "           $DEST/python/bin first in PATH"
    fi
elif [ -z "$ON_PATH" ]; then
    echo "  NOTE: no 'semgrep' command on PATH - add it with:  export PATH=\"$DEST/python/bin:\$PATH\""
fi
ON_PATH="$(command -v semgrep || true)"
[ -n "$ON_PATH" ] && echo "  'semgrep' command: $ON_PATH -> $("$ON_PATH" --version 2>&1 | tail -1)"

echo
echo "REPAIR DONE."
[ -n "$OLD" ] && echo "Old Python kept in $OLD - delete it when the scanner works:  rm -rf \"$OLD\""
exit 0
__PAYLOAD_BELOW__
