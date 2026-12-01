#!/usr/bin/env bash
# Run ONCE as root on the server: the portal starts by itself after a reboot and restarts if it crashes.
#   bash <scanner folder>/webapp/install_service.sh [scanner folder] [python3]
# Default: /root/.local/share/secscanner/app  and  /usr/bin/python3
# Port 8443 (https). Change PORT below if the port is used by something else.
set -euo pipefail
APP="${1:-/root/.local/share/secscanner/app}"
PY="${2:-/usr/bin/python3}"
PORT="${PORT:-8443}"
[ "$(id -u)" = "0" ] || { echo "run as root (sudo bash ...)"; exit 1; }
[ -f "$APP/webapp/server.py" ] || { echo "no portal in $APP/webapp - update the scanner first"; exit 1; }
"$PY" "$APP/webapp/server.py" --help >/dev/null || { echo "$PY cannot run the portal"; exit 1; }
cat > /etc/systemd/system/secscanner-web.service <<UNIT
[Unit]
Description=SecScanner security portal
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$APP
Environment=SECSCANNER_WEB_DATA=$APP/webdata
ExecStart=$PY $APP/webapp/server.py serve --host 0.0.0.0 --port $PORT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable secscanner-web >/dev/null
systemctl restart secscanner-web
sleep 3
if systemctl is-active --quiet secscanner-web; then
  echo "Portal is running:  https://$(hostname -I | awk '{print $1}'):$PORT"
  echo "Check:  systemctl status secscanner-web      Log:  journalctl -u secscanner-web -n 50"
else
  echo "Portal did not start. Look at:  journalctl -u secscanner-web -n 50"; exit 1
fi
