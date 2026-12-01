#!/usr/bin/env bash
# SecScanner offline installer for Linux x86_64 (Ubuntu 22.04 or newer). No internet and no sudo needed.
#
#   bash setup_linux.sh                 install to ~/.local/share/secscanner, command: secscanner
#   bash setup_linux.sh /opt/secscanner install somewhere else
#
# Running it again upgrades in place and keeps your config.yaml, database, cache and reports.
set -euo pipefail

DEST="${1:-${SECSCANNER_HOME:-$HOME/.local/share/secscanner}}"
BIN_DIR="${SECSCANNER_BIN:-$HOME/.local/bin}"

die() { echo "ERROR: $*" >&2; exit 1; }
step() { echo "[$1/6] $2"; }

echo "=============================================="
echo " SecScanner offline installer (Linux)"
echo " Install to: $DEST"
echo "=============================================="

[ "$(uname -m)" = "x86_64" ] || die "only x86_64 (64-bit Intel/AMD) is supported"
GLIBC="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
if [ -n "$GLIBC" ]; then
    printf '%s\n%s\n' "2.34" "$GLIBC" | sort -V -C || die "glibc $GLIBC is too old (Semgrep needs 2.34+, e.g. Ubuntu 22.04 or newer)"
fi
mkdir -p "$DEST" "$BIN_DIR"
FREE_MB=$(df -Pm "$DEST" | awk 'NR==2 {print $4}')
[ "${FREE_MB:-0}" -ge 4000 ] || die "need about 4 GB free in $DEST (free: ${FREE_MB} MB)"

step 1 "Unpacking (about 1 minute)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/secscanner-setup.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
LINE=$(awk '/^__PAYLOAD_BELOW__$/ {print NR + 1; exit 0}' "$0")
tail -n +"$LINE" "$0" | tar --no-same-owner -xzf - -C "$TMP"

step 2 "Python 3.12 and security tools"
rm -rf "$DEST/python" "$DEST/bin"
mv "$TMP/python" "$DEST/python"
mv "$TMP/bin" "$DEST/bin"

step 3 "Python packages (offline wheels)"
"$DEST/python/bin/python3" -m pip install -q --no-index --find-links "$TMP/wheels" \
    --disable-pip-version-check --no-warn-script-location -r "$TMP/app/requirements.txt"

step 4 "Trivy vulnerability DB"
rm -rf "$DEST/trivy-cache"
mv "$TMP/trivy-cache" "$DEST/trivy-cache"

step 5 "Scanner files"
mkdir -p "$DEST/app"
if [ -f "$DEST/app/config.yaml" ] && ! cmp -s "$DEST/app/config.yaml" "$TMP/app/config.yaml"; then
    cp "$TMP/app/config.yaml" "$DEST/app/config.yaml.new"
    rm "$TMP/app/config.yaml"
    KEPT_CONFIG=1
fi
cp -a "$TMP/app/." "$DEST/app/"           # .scanner_data, .scanner_cache and reports are not in the package

step 6 "Command 'secscanner'"
cat > "$BIN_DIR/secscanner" <<EOF
#!/usr/bin/env bash
# SecScanner launcher (offline install in $DEST)
export PATH="$DEST/bin:$DEST/python/bin:\$PATH"
export TRIVY_CACHE_DIR="$DEST/trivy-cache"
exec "$DEST/python/bin/python3" "$DEST/app/main.py" "\$@"
EOF
chmod 755 "$BIN_DIR/secscanner"

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) if ! grep -qs "# secscanner PATH" "$HOME/.bashrc"; then
           printf '\nexport PATH="%s:$PATH"   # secscanner PATH\n' "$BIN_DIR" >> "$HOME/.bashrc"
       fi
       NEW_SHELL=1 ;;
esac

echo
"$BIN_DIR/secscanner" tools || true          # FAIL lines for Ollama are expected when no AI is installed
echo
echo "Installed. Scanner files: $DEST/app   (reports go to $DEST/app/reports)"
[ -n "${KEPT_CONFIG:-}" ] && echo "Your config.yaml was kept; the new default is in $DEST/app/config.yaml.new"
[ -n "${NEW_SHELL:-}" ] && echo "Open a NEW terminal (or run: source ~/.bashrc) so the 'secscanner' command is found."
echo "Try:  secscanner scan /path/to/project --no-ai"
exit 0
__PAYLOAD_BELOW__
