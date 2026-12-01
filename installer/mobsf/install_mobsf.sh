#!/usr/bin/env bash
# Installs MobSF (Mobile Security Framework) OFFLINE for the scanner: Docker (static binaries, only if Docker is not
# installed yet) + the MobSF image + a container "secscanner-mobsf" that listens on 127.0.0.1 only.
#   bash install_mobsf.sh <scanner app folder> <folder with docker-*.tgz and mobsf-*.tar.gz>
# Run as root. Safe to run again (keeps the API key and MobSF data).
set -euo pipefail
APP="${1:?scanner app folder}"
SRC="${2:?folder with the docker / mobsf files}"
BASE="$(cd "$APP/.." && pwd)/mobsf"            # e.g. /root/.local/share/secscanner/mobsf
IMAGE="opensecurity/mobile-security-framework-mobsf:v4.6.4"
NAME="secscanner-mobsf"
say() { echo "  MobSF: $*"; }
alive() {   # MobSF API answers (curl if present, else Python)
    if command -v curl >/dev/null 2>&1; then
        curl -sf -o /dev/null --noproxy '*' -H "X-Mobsf-Api-Key: $(cat "$BASE/api_key")" "http://127.0.0.1:$PORT/api/v1/scans"
    else
        python3 - "$PORT" "$(cat "$BASE/api_key")" <<'PY'
import sys, urllib.request
r = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/api/v1/scans", headers={"X-Mobsf-Api-Key": sys.argv[2]})
urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r, timeout=10)
PY
    fi
}

[ "$(id -u)" = "0" ] || { say "not root - skipped. As root run: bash $0 $APP $SRC"; exit 0; }
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || HAVE_SYSTEMD=0

# ── 1. Docker ─────────────────────────────────────────────────────────────
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    if ! command -v dockerd >/dev/null 2>&1; then
        say "installing Docker (static binaries, offline) into /usr/local/bin"
        T="$(mktemp -d)"; tar -xzf "$SRC"/docker-*.tgz -C "$T"
        install -m 755 "$T"/docker/* /usr/local/bin/
        rm -rf "$T"
    fi
    DOCKERD="$(command -v dockerd)"
    EXTRA=""
    if ! command -v iptables >/dev/null 2>&1; then
        EXTRA="--iptables=false --ip6tables=false"     # no firewall tools: ports still work through docker-proxy
        say "iptables not found - Docker runs without firewall rules (MobSF needs no network anyway)"
    fi
    if [ "${HAVE_SYSTEMD:-1}" = "1" ] && [ ! -f /etc/systemd/system/docker.service ] && [ ! -f /lib/systemd/system/docker.service ]; then
        getent group docker >/dev/null || groupadd -r docker 2>/dev/null || true
        cat > /etc/systemd/system/docker.service <<UNIT
[Unit]
Description=Docker (installed offline by the SecScanner update for MobSF)
After=network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=$DOCKERD --host=unix:///var/run/docker.sock $EXTRA
ExecReload=/bin/kill -s HUP \$MAINPID
Restart=always
RestartSec=5
LimitNOFILE=1048576
Delegate=yes
KillMode=process

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload
        systemctl enable docker >/dev/null 2>&1 || true
    fi
    if [ "${HAVE_SYSTEMD:-1}" = "1" ]; then
        systemctl restart docker
    else
        nohup "$DOCKERD" $EXTRA > /var/log/dockerd.log 2>&1 &
    fi
    for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
    docker info >/dev/null 2>&1 || { say "ERROR: Docker did not start (journalctl -u docker -n 50)"; exit 1; }
fi
say "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) is running"

# ── 2. image ──────────────────────────────────────────────────────────────
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    say "loading the MobSF image (2-5 minutes)"
    gunzip -c "$SRC"/mobsf-*.tar.gz | docker load >/dev/null
fi
docker image inspect "$IMAGE" >/dev/null 2>&1 || { say "ERROR: image $IMAGE not loaded"; exit 1; }

# ── 3. API key, data folder, port ─────────────────────────────────────────
mkdir -p "$BASE/data"
chown 9901:9901 "$BASE/data" 2>/dev/null || chmod 777 "$BASE/data"        # user "mobsf" inside the image
if [ ! -s "$BASE/api_key" ]; then
    head -c 48 /dev/urandom | sha256sum | cut -c1-64 > "$BASE/api_key"
    chmod 600 "$BASE/api_key"
fi
PORT="${MOBSF_PORT:-8000}"
if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then docker rm -f "$NAME" >/dev/null; fi
if command -v ss >/dev/null 2>&1 && ss -ltn | grep -q "127.0.0.1:$PORT \|0.0.0.0:$PORT \|\*:$PORT \|\[::\]:$PORT "; then
    for p in 8765 8770 8775 18000; do ss -ltn | grep -q ":$p " || { PORT=$p; break; }; done
    say "port 8000 is in use - MobSF uses port $PORT"
fi
echo "http://127.0.0.1:$PORT" > "$BASE/url"

# ── 4. container (local only, restarts with the server) ───────────────────
docker run -d --name "$NAME" --restart unless-stopped -p "127.0.0.1:$PORT:8000" \
    -v "$BASE/data:/home/mobsf/.MobSF" \
    -e MOBSF_API_KEY="$(cat "$BASE/api_key")" -e MOBSF_DOMAIN_MALWARE_SCAN=0 \
    -e MOBSF_ASYNC_ANALYSIS_TIMEOUT=1800 -e MOBSF_JADX_TIMEOUT=1800 -e MOBSF_SAST_TIMEOUT=1800 \
    "$IMAGE" >/dev/null
for i in $(seq 1 90); do alive >/dev/null 2>&1 && break; sleep 2; done
if alive >/dev/null 2>&1; then
    say "running on http://127.0.0.1:$PORT (container $NAME, API key in $BASE/api_key)"
else
    say "ERROR: MobSF did not answer - see: docker logs $NAME"; exit 1
fi
