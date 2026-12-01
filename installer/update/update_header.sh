#!/usr/bin/env bash
# SecScanner OFFLINE UPDATE for Linux (no internet, no sudo needed).
#
#   cd <your scanner folder>          (the folder with main.py, e.g. ~/.local/share/secscanner/app)
#   bash /path/to/update_secscanner.sh
#
# or give the folder:  bash update_secscanner.sh /path/to/scanner
# and the Python that runs the scanner:  bash update_secscanner.sh /path/to/scanner /usr/bin/python3
#
# Adds: IBM ACE rules (.esql .msgflow .subflow .policyxml .txt), Java http:// rule, .jar scanning
# (library CVEs + decompiled own code), Dockerfile LOW findings, faster Semgrep, fresh vulnerability DB.
# Backs up first and runs a self-test; if anything fails, everything is restored automatically.
# Then the web portal is set up: first admin (asked once), service started on https://<server>:8443,
# and MobSF is installed in Docker (Docker itself too, from static binaries, if it is not installed yet).
# Your config.yaml, database, cache and reports are kept.
set -euo pipefail

START="${1:-$PWD}"
PY_ARG="${2:-${SECSCANNER_PYTHON:-}}"
die() { echo "ERROR: $*" >&2; exit 1; }

echo "=============================================="
echo " SecScanner offline update"
echo "=============================================="
[ "$(uname -m)" = "x86_64" ] || die "only x86_64 is supported"

APP=""
for c in "$START" "$START/app"; do
    if [ -f "$c/main.py" ] && [ -d "$c/engines" ]; then APP="$(cd "$c" && pwd)"; break; fi
done
[ -n "$APP" ] || die "no scanner found in $START - cd into the scanner folder (the one with main.py) and run again"

# The Python must have a complete standard library + PyYAML, and (best) must run the current scanner.
py_ok()  { [ -n "$1" ] && [ -x "$1" ] && "$1" -c "import linecache, logging, traceback, sqlite3, json, yaml" >/dev/null 2>&1; }
py_runs() { py_ok "$1" && (cd "$APP" && "$1" main.py --help >/dev/null 2>&1); }
PY=""
if [ -n "$PY_ARG" ]; then
    PY_ARG="$(command -v "$PY_ARG" || echo "$PY_ARG")"
    py_ok "$PY_ARG" || die "Python $PY_ARG cannot be used (needs a full standard library and PyYAML)"
    PY="$PY_ARG"
else
    CANDS=("$APP/../python/bin/python3" "$(command -v python3 || true)" /usr/bin/python3 /usr/local/bin/python3
           "$APP/venv/bin/python" "$APP/.venv/bin/python")
    for c in "${CANDS[@]}"; do py_runs "$c" && { PY="$c"; break; }; done
    if [ -z "$PY" ]; then
        for c in "${CANDS[@]}"; do py_ok "$c" && { PY="$c"; break; }; done
    fi
    [ -n "$PY" ] || die "no working Python with PyYAML found - run again with the Python you use for the scanner:
       bash $0 $APP /usr/bin/python3"
fi
PY="$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY")"
echo "Python used: $PY"

FREE_MB=$(df -Pm "$APP" | awk 'NR==2 {print $4}')
[ "${FREE_MB:-0}" -ge 20000 ] || die "need about 20 GB free next to $APP (free: ${FREE_MB} MB)"

echo "[1/5] Unpacking (3-6 minutes)"
TMP="$APP/.update_tmp"
rm -rf "$TMP"; mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT
LINE=$(awk '/^__PAYLOAD_BELOW__$/ {print NR + 1; exit 0}' "$0")
tail -n +"$LINE" "$0" | tar --no-same-owner -xzf - -C "$TMP"

set +e
"$PY" "$TMP/apply_update.py" --app "$APP" --payload "$TMP" --python "$PY"
RC=$?
set -e

# ── web portal: first admin + service (re)start. Skip with SECSCANNER_NO_PORTAL=1 ──
if [ $RC -eq 0 ] && [ "${SECSCANNER_NO_PORTAL:-0}" != "1" ] && [ -f "$APP/webapp/server.py" ]; then
    echo
    echo "=============================================="
    echo " Web portal - Bank AL Habib Source Code Review Tool"
    echo "=============================================="
    "$PY" "$APP/webapp/server.py" ensure-admin || echo "WARNING: portal admin could not be created"
    if [ "${SECSCANNER_NO_SERVICE:-0}" != "1" ] && [ "$(id -u)" = "0" ] && command -v systemctl >/dev/null 2>&1 \
            && [ -d /run/systemd/system ]; then
        bash "$APP/webapp/install_service.sh" "$APP" "$PY" \
            || echo "WARNING: portal service did not start - see: journalctl -u secscanner-web -n 50"
    else
        echo "Start the portal with:  $PY $APP/webapp/server.py serve      (then open https://<server-ip>:8443)"
        echo "As root it can run as a service:  bash $APP/webapp/install_service.sh $APP $PY"
    fi
fi
# ── MobSF (Docker, local only) for .apk / .ipa scans. Skip with SECSCANNER_NO_MOBSF=1 ──
if [ $RC -eq 0 ] && [ "${SECSCANNER_NO_MOBSF:-0}" != "1" ] && [ -f "$TMP/mobsf/install_mobsf.sh" ]; then
    echo
    echo "=============================================="
    echo " MobSF (mobile app second opinion, offline Docker)"
    echo "=============================================="
    bash "$TMP/mobsf/install_mobsf.sh" "$APP" "$TMP/mobsf" \
        || echo "WARNING: MobSF was not set up - the scanner works without it (mobile scans just miss its second opinion)"
fi
exit $RC
__PAYLOAD_BELOW__
