#!/usr/bin/env bash
# Builds the two offline installers (run on Linux x86_64 WITH internet):
#   dist/setup_linux.sh               one file:  bash setup_linux.sh
#   dist/SecScanner-Windows.zip       unzip, double-click setup.bat
#
# Each one contains: a portable Python 3.12, every pip wheel, semgrep/trivy/gitleaks/hadolint,
# the Trivy vulnerability DB + Dockerfile checks, and the scanner itself. The target needs no internet.
# Downloads are cached in build/installer/downloads, so a rebuild only refreshes the Trivy DB.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HERE="$ROOT/installer"
BUILD="$ROOT/build/installer"
DL="$BUILD/downloads"
DIST="$ROOT/dist"

PBS_TAG="${PBS_TAG:-20261026}"        # github.com/astral-sh/python-build-standalone release
PY_FULL="${PY_FULL:-3.12.16}"
TRIVY_VER="${TRIVY_VER:-0.76.2}"; export TRIVY_VER
GITLEAKS_VER="${GITLEAKS_VER:-8.30.1}"
HADOLINT_VER="${HADOLINT_VER:-2.15.1}"
CFR_VER="0.152"; CFR_SHA1="48ef4892cfe8feffddbbd0ff077735140557db74"     # Java decompiler (MIT), Maven Central
JRE_MAJOR="${JRE_MAJOR:-21}"                                               # Eclipse Temurin JRE for the decompiler

log() { printf '\n==> %s\n' "$*"; }
fetch() {  # fetch <url> <file>: download once, reuse afterwards
    [ -s "$2" ] && return 0
    echo "    downloading $(basename "$2")"
    curl -fL --retry 3 --progress-bar -o "$2.part" "$1" && mv "$2.part" "$2"
}

rm -rf "$BUILD/stage"
mkdir -p "$DL" "$DIST" "$BUILD/stage"

# ── 1. downloads ────────────────────────────────────────────────────────────
log "Downloading Python, tools"
PBS="https://github.com/astral-sh/python-build-standalone/releases/download/$PBS_TAG"
fetch "$PBS/cpython-$PY_FULL%2B$PBS_TAG-x86_64-unknown-linux-gnu-install_only.tar.gz" "$DL/python-linux.tar.gz"
fetch "$PBS/cpython-$PY_FULL%2B$PBS_TAG-x86_64-pc-windows-msvc-install_only.tar.gz"   "$DL/python-windows.tar.gz"
GH=https://github.com
fetch "$GH/aquasecurity/trivy/releases/download/v$TRIVY_VER/trivy_${TRIVY_VER}_Linux-64bit.tar.gz"   "$DL/trivy-$TRIVY_VER-linux.tar.gz"
fetch "$GH/aquasecurity/trivy/releases/download/v$TRIVY_VER/trivy_${TRIVY_VER}_windows-64bit.zip"    "$DL/trivy-$TRIVY_VER-windows.zip"
fetch "$GH/gitleaks/gitleaks/releases/download/v$GITLEAKS_VER/gitleaks_${GITLEAKS_VER}_linux_x64.tar.gz" "$DL/gitleaks-linux.tar.gz"
fetch "$GH/gitleaks/gitleaks/releases/download/v$GITLEAKS_VER/gitleaks_${GITLEAKS_VER}_windows_x64.zip"  "$DL/gitleaks-windows.zip"
fetch "$GH/hadolint/hadolint/releases/download/v$HADOLINT_VER/hadolint-linux-x86_64"        "$DL/hadolint-linux"
fetch "$GH/hadolint/hadolint/releases/download/v$HADOLINT_VER/hadolint-windows-x86_64.exe"  "$DL/hadolint-windows.exe"

log "Downloading the jar decompiler (CFR $CFR_VER) and the Java runtime (Temurin $JRE_MAJOR JRE)"
fetch "https://repo1.maven.org/maven2/org/benf/cfr/$CFR_VER/cfr-$CFR_VER.jar" "$DL/cfr.jar"
echo "$CFR_SHA1  $DL/cfr.jar" | sha1sum -c --quiet || { echo "ERROR: cfr.jar checksum mismatch"; rm -f "$DL/cfr.jar"; exit 1; }
# 7-Zip (Ubuntu package 26.00): opens .rar / .7z / .zip archives given to the scanner. Linux only.
SEVENZIP_DEB="7zip_26.00+dfsg-1_amd64.deb"; SEVENZIP_SHA256="97dc6694bd7919e163a600dff8a5d7f72d892934f97cb0d7deba285abff779ce"
fetch "http://archive.ubuntu.com/ubuntu/pool/universe/7/7zip/$SEVENZIP_DEB" "$DL/7zip.deb"
echo "$SEVENZIP_SHA256  $DL/7zip.deb" | sha256sum -c --quiet || { echo "ERROR: 7zip.deb checksum mismatch"; rm -f "$DL/7zip.deb"; exit 1; }
# Vineflower (Apache-2.0): second Java decompiler, used when CFR fails on a jar. Optional: build goes on without it.
fetch "https://github.com/Vineflower/vineflower/releases/download/1.12.0/vineflower-1.12.0.jar" "$DL/vineflower.jar" \
    || echo "    WARNING: Vineflower not downloaded - CFR alone is used for Java"
# jadx 1.5.6 (Apache-2.0, Android dex -> Java) + apktool 3.0.3 (Apache-2.0, manifest / resources): .apk scanning
fetch "https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip" "$DL/jadx-1.5.6.zip"
echo "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974  $DL/jadx-1.5.6.zip" | sha256sum -c --quiet \
    || { echo "ERROR: jadx checksum mismatch"; rm -f "$DL/jadx-1.5.6.zip"; exit 1; }
fetch "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar" "$DL/apktool_3.0.3.jar"
echo "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423  $DL/apktool_3.0.3.jar" | sha256sum -c --quiet \
    || { echo "ERROR: apktool checksum mismatch"; rm -f "$DL/apktool_3.0.3.jar"; exit 1; }
# Mobile deep analysis (Linux update package): Ghidra 12.2 + JDK 25 (native code), Android SDK command-line tools 22
# + platform 36 (Android Lint), Docker 29.9.2 static + MobSF v4.6.4 image (exported from the build host's Docker).
chk() { echo "$1  $2" | sha256sum -c --quiet || { echo "ERROR: $(basename "$2") checksum mismatch"; rm -f "$2"; exit 1; }; }
fetch "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip" "$DL/ghidra_12.2.zip"
chk 2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 "$DL/ghidra_12.2.zip"
fetch "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz" "$DL/jdk25-linux.tar.gz"
chk 760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0 "$DL/jdk25-linux.tar.gz"
fetch "https://dl.google.com/android/repository/commandlinetools-linux-15859902_latest.zip" "$DL/cmdline-tools-22.zip"
chk 4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583 "$DL/cmdline-tools-22.zip"
fetch "https://dl.google.com/android/repository/platform-36_r02.zip" "$DL/platform-36_r02.zip"
chk 37607369a28c5b640b3a7998868d45898ebcb777565a0e85f9acf36f29631d2e "$DL/platform-36_r02.zip"
fetch "https://download.docker.com/linux/static/stable/x86_64/docker-29.9.2.tgz" "$DL/docker-29.9.2.tgz"
chk 9ac225999fd5e863f7694c728ef23d480616b1e5639328fa309befd4243d69eb "$DL/docker-29.9.2.tgz"
MOBSF_IMAGE="opensecurity/mobile-security-framework-mobsf:v4.6.4"
MOBSF_ID="sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c"
if [ ! -s "$DL/mobsf-v4.6.4.tar.gz" ]; then
    docker image inspect "$MOBSF_IMAGE" >/dev/null 2>&1 || docker pull "$MOBSF_IMAGE"
    [ "$(docker image inspect "$MOBSF_IMAGE" --format '{{.Id}}')" = "$MOBSF_ID" ] || { echo "ERROR: MobSF image id mismatch"; exit 1; }
    docker save "$MOBSF_IMAGE" | gzip -6 > "$DL/mobsf-v4.6.4.tar.gz.part" && mv "$DL/mobsf-v4.6.4.tar.gz.part" "$DL/mobsf-v4.6.4.tar.gz"
fi
# TruffleHog 3.100.1 (AGPL-3.0, run offline with --no-verification): secret detection
fetch "https://github.com/trufflesecurity/trufflehog/releases/download/v3.100.1/trufflehog_3.100.1_linux_amd64.tar.gz" "$DL/trufflehog_3.100.1_linux_amd64.tar.gz"
echo "b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69  $DL/trufflehog_3.100.1_linux_amd64.tar.gz" | sha256sum -c --quiet \
    || { echo "ERROR: trufflehog checksum mismatch"; rm -f "$DL/trufflehog_3.100.1_linux_amd64.tar.gz"; exit 1; }
# SpotBugs 4.10.5 + FindSecBugs 1.14.0: Java bytecode security scanner (LGPL / Apache-2.0). Pinned jars, checked.
SB="$DL/spotbugs"; mkdir -p "$SB"
while read -r sum name url; do
    case "$sum" in ""|\#*) continue ;; esac
    fetch "$url" "$SB/$name"
    echo "$sum  $SB/$name" | sha256sum -c --quiet || { echo "ERROR: $name checksum mismatch"; rm -f "$SB/$name"; exit 1; }
done < "$HERE/spotbugs_maven.txt"
# ShellCheck 0.11.0 (GPL-3.0): static Linux binary for the shell script checks
fetch "https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz" "$DL/shellcheck-linux.tar.xz"
echo "8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198  $DL/shellcheck-linux.tar.xz" | sha256sum -c --quiet \
    || { echo "ERROR: shellcheck checksum mismatch"; rm -f "$DL/shellcheck-linux.tar.xz"; exit 1; }
# ILSpy command line 11.2 (MIT): .NET decompiler, self-contained (no .NET runtime needed). Linux + Windows.
ILSPY_VER="11.2.0.10050"
fetch "https://api.nuget.org/v3-flatcontainer/ilspycmd.linux-x64/$ILSPY_VER/ilspycmd.linux-x64.$ILSPY_VER.nupkg" "$DL/ilspy-linux.nupkg"
fetch "https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/$ILSPY_VER/ilspycmd.win-x64.$ILSPY_VER.nupkg" "$DL/ilspy-windows.nupkg"
printf '%s  %s\n' 5be3af86839e93075d103e5b4fec73a637b8d70e49c97eaf043ebe55b7c7800d "$DL/ilspy-linux.nupkg" \
                  b67478eb22fedff149c37e7dd4512d716c5e1dbe7425a591ae8cf8eb773da158 "$DL/ilspy-windows.nupkg" \
    | sha256sum -c --quiet || { echo "ERROR: ILSpy package checksum mismatch"; rm -f "$DL"/ilspy-*.nupkg; exit 1; }
for os in linux windows; do
    ext=tar.gz; [ $os = windows ] && ext=zip
    if [ ! -s "$DL/jre-$os.$ext" ]; then
        meta="$(curl -fsSL "https://api.adoptium.net/v3/assets/latest/$JRE_MAJOR/hotspot?architecture=x64&image_type=jre&os=$os&vendor=eclipse")"
        url="$(echo "$meta" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["binary"]["package"]["link"])')"
        sum="$(echo "$meta" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["binary"]["package"]["checksum"])')"
        fetch "$url" "$DL/jre-$os.$ext"
        echo "$sum  $DL/jre-$os.$ext" | sha256sum -c --quiet || { echo "ERROR: JRE checksum mismatch"; rm -f "$DL/jre-$os.$ext"; exit 1; }
    fi
done
# self-test library jar with known CVEs (Trivy Java DB check in the update package)
fetch "https://repo1.maven.org/maven2/com/fasterxml/jackson/core/jackson-databind/2.15.2/jackson-databind-2.15.2.jar" \
      "$DL/jackson-databind-2.15.2.jar"

# the Linux Python builds the wheel bundles (no dependency on the build machine's Python)
mkdir -p "$BUILD/pybuild"
[ -x "$BUILD/pybuild/python/bin/python3" ] || tar -xzf "$DL/python-linux.tar.gz" -C "$BUILD/pybuild"
PY="$BUILD/pybuild/python/bin/python3"

log "Downloading pip wheels (Python 3.12, Linux + Windows)"
LINUX_TAGS=""
for t in manylinux_2_35_x86_64 manylinux_2_34_x86_64 manylinux_2_31_x86_64 manylinux_2_28_x86_64 \
         manylinux_2_17_x86_64 manylinux2014_x86_64 manylinux2010_x86_64 manylinux_2_12_x86_64 linux_x86_64; do
    LINUX_TAGS="$LINUX_TAGS --platform $t"
done
# downloaded into a new folder; on a network problem the wheels of the last good build are reused
REQ_SUM="$(sha256sum "$ROOT/requirements.txt" | cut -c1-16)"
for plat in linux windows; do
    rm -rf "$BUILD/wheels-$plat.new"
    if [ $plat = linux ]; then PLAT_ARGS="$LINUX_TAGS"; else PLAT_ARGS="--platform win_amd64"; fi
    if "$PY" -m pip download -q --disable-pip-version-check --timeout 60 --retries 3 -r "$ROOT/requirements.txt" \
           -d "$BUILD/wheels-$plat.new" --only-binary=:all: --implementation cp --python-version 3.12 $PLAT_ARGS; then
        rm -rf "$BUILD/wheels-$plat"; mv "$BUILD/wheels-$plat.new" "$BUILD/wheels-$plat"
        echo "$REQ_SUM" > "$BUILD/wheels-$plat/.requirements"
    elif [ "$(cat "$BUILD/wheels-$plat/.requirements" 2>/dev/null)" = "$REQ_SUM" ]; then
        echo "    pip download failed ($plat) - reusing the wheels of the last build (same requirements.txt)"
        rm -rf "$BUILD/wheels-$plat.new"
    else
        echo "ERROR: pip download failed ($plat) and there are no wheels from an earlier build"; exit 1
    fi
done
# pip on Linux skips Windows-only dependencies (pywin32 ...): add them until none is missing
for _ in 1 2 3 4 5; do
    EXTRA="$("$PY" "$HERE/win_extra_deps.py" "$BUILD/wheels-windows")"
    [ -z "$EXTRA" ] && break
    echo "    Windows-only: $(echo $EXTRA)"
    "$PY" -m pip download -q --disable-pip-version-check $EXTRA -d "$BUILD/wheels-windows" \
        --only-binary=:all: --implementation cp --python-version 3.12 --platform win_amd64
done
[ -z "$("$PY" "$HERE/win_extra_deps.py" "$BUILD/wheels-windows")" ] || { echo "ERROR: Windows wheels incomplete"; exit 1; }

# ── 2. Trivy DB + Dockerfile checks (shared by both platforms) ──────────────
log "Downloading the Trivy vulnerability DB and Dockerfile checks"
TCACHE="$DL/trivy-cache"          # kept between builds: re-downloaded only when older than 20 hours
mkdir -p "$BUILD/tools" "$TCACHE"
tar -xzf "$DL/trivy-$TRIVY_VER-linux.tar.gz" -C "$BUILD/tools" trivy
if [ -s "$TCACHE/db/trivy.db" ] && [ -s "$TCACHE/java-db/trivy-java.db" ] && \
   [ -n "$(find "$TCACHE/db/metadata.json" -mmin -1200 2>/dev/null)" ]; then
    echo "    Trivy DBs downloaded less than 20 hours ago - reused"
    DB_FRESH=1
fi
if [ -n "${DB_FRESH:-}" ]; then :
elif ! "$BUILD/tools/trivy" image --download-db-only --cache-dir "$TCACHE" --quiet; then
    if [ -s "$TCACHE/db/trivy.db" ]; then
        echo "    download failed - reusing the DB of the last build ($(grep -o '"UpdatedAt":"[^"]*' "$TCACHE/db/metadata.json" | cut -d'"' -f4))"
    else
        echo "    download failed - using the DB from ~/.cache/trivy"
        cp -a "$HOME/.cache/trivy/db" "$TCACHE/" || { echo "ERROR: no Trivy DB"; exit 1; }
    fi
fi
mkdir -p "$BUILD/dfprobe" && printf 'FROM alpine:3.20\nUSER nobody\n' > "$BUILD/dfprobe/Dockerfile"
"$BUILD/tools/trivy" config --cache-dir "$TCACHE" --quiet "$BUILD/dfprobe" >/dev/null 2>&1 || true
[ -d "$TCACHE/policy" ] || { [ -d "$HOME/.cache/trivy/policy" ] && cp -a "$HOME/.cache/trivy/policy" "$TCACHE/"; } || true
log "Downloading the Trivy Java DB (identifies libraries inside .jar files, ~1.5 GB)"
if [ -n "${DB_FRESH:-}" ]; then :
elif ! "$BUILD/tools/trivy" image --download-java-db-only --cache-dir "$TCACHE" --quiet; then
    if [ -s "$TCACHE/java-db/trivy-java.db" ]; then
        echo "    download failed - reusing the Java DB of the last build"
    else
        echo "    download failed - using the Java DB from ~/.cache/trivy"
        cp -a "$HOME/.cache/trivy/java-db" "$TCACHE/" || { echo "ERROR: no Trivy Java DB"; exit 1; }
    fi
fi
[ -s "$TCACHE/java-db/trivy-java.db" ] || { echo "ERROR: no Trivy Java DB"; exit 1; }
rm -rf "$TCACHE/fanal"          # scan cache, not needed
[ -s "$TCACHE/db/trivy.db" ] || { echo "ERROR: no Trivy DB"; exit 1; }

# ── 3. the scanner itself ───────────────────────────────────────────────────
log "Copying the scanner"
APP="$BUILD/stage/app"
mkdir -p "$APP"
tar -C "$ROOT" -cf - \
    --exclude=./.git --exclude=./reports --exclude=./.scanner_cache --exclude=./.scanner_data \
    --exclude=./build --exclude=./dist --exclude=./installer --exclude='__pycache__' --exclude='*.pyc' \
    --exclude='*.db' --exclude='*.db-*' --exclude='*.log' --exclude='*.save' --exclude=./sysinfo.txt \
    --exclude=./sca_reports --exclude=./tools --exclude=./.update_backups --exclude=./.update_tmp \
    --exclude=./update_selftest.log --exclude=./config.yaml.new . | tar -C "$APP" -xf -
mkdir -p "$APP/tools" && cp "$DL/cfr.jar" "$APP/tools/cfr.jar"
mkdir -p "$APP/tools/7z" "$BUILD/7zx"
dpkg-deb -x "$DL/7zip.deb" "$BUILD/7zx" && cp "$BUILD/7zx/usr/lib/7zip/7z" "$BUILD/7zx/usr/lib/7zip/7z.so" "$APP/tools/7z/"
[ -s "$DL/vineflower.jar" ] && cp "$DL/vineflower.jar" "$APP/tools/vineflower.jar"
mkdir -p "$APP/tools/spotbugs/lib" && cp "$DL/spotbugs/"*.jar "$APP/tools/spotbugs/lib/"
mkdir -p "$APP/tools/jadx" && unzip -o -q -j "$DL/jadx-1.5.6.zip" "lib/jadx-1.5.6-all.jar" -d "$APP/tools/jadx"
cp "$DL/apktool_3.0.3.jar" "$APP/tools/apktool.jar"
# dnfile + pefile (pure Python) inside the app: .NET analysis works with whatever Python runs the scanner
mkdir -p "$APP/tools/pylib"
# + Bandit (Python SAST) and gixy-ng (nginx) with their pure-Python dependencies: run with the scanner's Python
for pkg in dnfile pefile bandit stevedore rich markdown_it_py mdurl pygments gixy_ng ngxparse configargparse jinja2 markupsafe; do
    for w in "$BUILD/wheels-linux"/${pkg}-*.whl; do [ -f "$w" ] && unzip -o -q "$w" -d "$APP/tools/pylib"; done
done
# ShellCheck 0.11 (static binary): shell script checks
mkdir -p "$APP/tools/bin"
tar -xJf "$DL/shellcheck-linux.tar.xz" -C "$BUILD" && cp "$BUILD/shellcheck-v0.11.0/shellcheck" "$APP/tools/bin/shellcheck" \
    && chmod 755 "$APP/tools/bin/shellcheck"
mkdir -p "$APP/tools/ilspy"
unzip -o -q -j "$DL/ilspy-linux.nupkg" "tools/any/linux-x64/ilspycmd" -d "$APP/tools/ilspy" && chmod 755 "$APP/tools/ilspy/ilspycmd"
unzip -o -q -j "$DL/ilspy-windows.nupkg" "tools/any/win-x64/ilspycmd.exe" -d "$APP/tools/ilspy"
# offline: always scan with the bundled DB, never try to download a newer one
sed -i '/^trivy:/a\  skip_db_update: true       # offline install: use the bundled DB (refresh: installer/README.md)' "$APP/config.yaml"
date -u +%Y-%m-%d > "$APP/BUNDLE_DATE"

# ── 4. Linux: one self-extracting setup_linux.sh ────────────────────────────
log "Building dist/setup_linux.sh"
L="$BUILD/stage/linux"
mkdir -p "$L/bin" "$L/wheels"
tar -xzf "$DL/python-linux.tar.gz" -C "$L"
tar -xzf "$DL/trivy-$TRIVY_VER-linux.tar.gz" -C "$L/bin" trivy
tar -xzf "$DL/gitleaks-linux.tar.gz" -C "$L/bin" gitleaks
tar -xzf "$DL/trufflehog_3.100.1_linux_amd64.tar.gz" -C "$L/bin" trufflehog
install -m 755 "$DL/hadolint-linux" "$L/bin/hadolint"
cp "$BUILD/wheels-linux/"* "$L/wheels/"
cp -a "$APP" "$L/" && cp -al "$TCACHE" "$L/"
mkdir -p "$L/app/tools/jre" && tar -xzf "$DL/jre-linux.tar.gz" -C "$L/app/tools/jre" --strip-components=1
COMPRESS="gzip -6"; command -v pigz >/dev/null && COMPRESS="pigz -6"
{ cat "$HERE/linux/setup_header.sh"; tar -C "$L" -cf - . | $COMPRESS; } > "$DIST/setup_linux.sh"
chmod 755 "$DIST/setup_linux.sh"

# ── 5. Windows: zip with setup.bat ──────────────────────────────────────────
log "Building dist/SecScanner-Windows.zip"
W="$BUILD/stage/windows/SecScanner-Setup"
mkdir -p "$W/payload/bin" "$W/payload/wheels"
tar -xzf "$DL/python-windows.tar.gz" -C "$W/payload"
"$PY" - "$DL" "$W/payload/bin" <<'PYEOF'
import sys, zipfile, pathlib
dl, out = map(pathlib.Path, sys.argv[1:])
for z, name in (("trivy-" + __import__("os").environ["TRIVY_VER"] + "-windows.zip", "trivy.exe"), ("gitleaks-windows.zip", "gitleaks.exe")):
    with zipfile.ZipFile(dl / z) as zf:
        (out / name).write_bytes(zf.read(name))
PYEOF
cp "$DL/hadolint-windows.exe" "$W/payload/bin/hadolint.exe"
cp "$BUILD/wheels-windows/"* "$W/payload/wheels/"
cp -a "$APP" "$W/payload/" && cp -al "$TCACHE" "$W/payload/"
"$PY" - "$DL/jre-windows.zip" "$W/payload/app/tools/jre" <<'PYEOF'
import sys, zipfile, pathlib
src, dst = sys.argv[1], pathlib.Path(sys.argv[2])
with zipfile.ZipFile(src) as zf:
    for info in zf.infolist():
        parts = pathlib.PurePosixPath(info.filename).parts[1:]          # strip the top folder (jdk-21...-jre)
        if not parts or info.is_dir():
            continue
        out = dst.joinpath(*parts)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(zf.read(info))
PYEOF
cp "$HERE/windows/install.ps1" "$W/payload/"
sed 's/$/\r/' "$HERE/windows/setup.bat" > "$W/setup.bat"          # cmd.exe wants CRLF
rm -f "$DIST/SecScanner-Windows.zip"
"$PY" - "$BUILD/stage/windows" "$DIST/SecScanner-Windows.zip" <<'PYEOF'
import os, sys, zipfile
src, dst = sys.argv[1:]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for root, _dirs, files in os.walk(src):
        for f in files:
            p = os.path.join(root, f)
            zf.write(p, os.path.relpath(p, src))
PYEOF

# ── 6. Linux UPDATE package for an existing installation ───────────────────
log "Building dist/update_secscanner.sh"
U="$BUILD/stage/update"
mkdir -p "$U/selftest"
cp -a "$APP" "$U/" && cp -al "$TCACHE" "$U/"
mkdir -p "$U/app/tools/jre" && tar -xzf "$DL/jre-linux.tar.gz" -C "$U/app/tools/jre" --strip-components=1
mkdir -p "$U/app/tools/bin"                 # trivy, gitleaks, hadolint: found first by main.py
tar -xzf "$DL/trivy-$TRIVY_VER-linux.tar.gz" -C "$U/app/tools/bin" trivy
tar -xzf "$DL/gitleaks-linux.tar.gz" -C "$U/app/tools/bin" gitleaks
tar -xzf "$DL/trufflehog_3.100.1_linux_amd64.tar.gz" -C "$U/app/tools/bin" trufflehog
install -m 755 "$DL/hadolint-linux" "$U/app/tools/bin/hadolint"
add_mobile_tools() {   # <app dir>: Ghidra + JDK 25 + Android SDK (Linux)
    local A="$1"
    mkdir -p "$A/tools/jdk" "$A/tools/android-sdk/cmdline-tools" "$A/tools/android-sdk/platforms"
    tar -xzf "$DL/jdk25-linux.tar.gz" -C "$A/tools/jdk" --strip-components=1
    unzip -q -o "$DL/ghidra_12.2.zip" -d "$A/tools/" && rm -rf "$A/tools/ghidra" && mv "$A/tools/ghidra_12.2_PUBLIC" "$A/tools/ghidra"
    rm -rf "$A/tools/ghidra/docs" "$A/tools/ghidra/Extensions/Eclipse"         # manuals / IDE plug-ins: not needed headless
    unzip -q -o "$DL/cmdline-tools-22.zip" -d "$A/tools/android-sdk/cmdline-tools/"
    rm -rf "$A/tools/android-sdk/cmdline-tools/latest" && mv "$A/tools/android-sdk/cmdline-tools/cmdline-tools" "$A/tools/android-sdk/cmdline-tools/latest"
    unzip -q -o "$DL/platform-36_r02.zip" -d "$A/tools/android-sdk/platforms/"
    for d in "$A"/tools/android-sdk/platforms/android-*; do [ "$(basename "$d")" = android-36 ] || mv "$d" "$A/tools/android-sdk/platforms/android-36"; done
}
add_mobile_tools "$U/app"
mkdir -p "$U/mobsf" && cp "$DL/docker-29.9.2.tgz" "$DL/mobsf-v4.6.4.tar.gz" "$HERE/mobsf/install_mobsf.sh" "$U/mobsf/"
cp -a "$HERE/selftest/project" "$U/selftest/"
cp "$DL/jackson-databind-2.15.2.jar" "$U/selftest/project/lib/"
cp "$HERE/update/apply_update.py" "$U/"
{ cat "$HERE/update/update_header.sh"; tar -C "$U" -cf - . | $COMPRESS; } > "$DIST/update_secscanner.sh"
chmod 755 "$DIST/update_secscanner.sh"

# ── 7. Linux: repair_python.sh (fresh Python + Semgrep when the installed Python is broken) ─────
log "Building dist/repair_python.sh"
cp "$ROOT/requirements.txt" "$L/requirements.txt"
{ cat "$HERE/repair/repair_header.sh"; tar -C "$L" -cf - python wheels requirements.txt | $COMPRESS; } > "$DIST/repair_python.sh"
rm -f "$L/requirements.txt"
chmod 755 "$DIST/repair_python.sh"

log "Done"
ls -lh "$DIST/setup_linux.sh" "$DIST/SecScanner-Windows.zip" "$DIST/update_secscanner.sh"
echo "Trivy DB date: $(grep -o '"UpdatedAt":"[^"]*' "$TCACHE/db/metadata.json" | cut -d'"' -f4)"
