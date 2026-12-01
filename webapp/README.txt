Source Code Review Tool (web portal)
====================================================

What it is
  A web page for the team: upload a folder, .zip, .rar, .7z, .jar or a single file, the scan runs on this
  server, then you choose which problems go into the report and download it (HTML, CSV, text).
  No internet is needed. Only Python (already on the server) and the bundled scanner are used.

Roles
  admin     users, all scans, delete scans, activity log
  security  all scans, decides what goes into the report, activity log
  developer uploads and scans, sees own scans, downloads reports

First time (on the server, in the scanner folder)
  python3 webapp/server.py init                 creates the first admin (you type the password)
  bash webapp/install_service.sh                starts the portal as a service (as root) - https://<server>:8443

Laptop (testing)
  http://localhost:8600                         started with ~/.7zdl/start_web.sh (http, local only)

Day to day
  python3 webapp/server.py serve                run in the foreground (testing)
  python3 webapp/server.py passwd <user>        new password for a user
  systemctl status secscanner-web               service status (after install_service.sh)

Where data is
  <scanner folder>/webdata/   webapp.db (users, scans, selections), uploads/, scans/, tls/, cache/
  Kept when the scanner is updated (the update package never touches webdata).

Settings (environment variables, optional)
  SECSCANNER_WEB_MAX_MB=4096        biggest upload in MB
  SECSCANNER_WEB_KEEP_DAYS=30       uploads are deleted after this many days (scan results are kept)
  SECSCANNER_WEB_SCAN_TIMEOUT=14400 seconds before a scan is stopped
  SECSCANNER_WEB_DATA=/path         data folder

Security notes
  - Passwords are stored as PBKDF2-SHA256 (200,000 rounds). 5 wrong logins block that user for 15 minutes.
  - Sessions last 8 hours, cookies are HttpOnly and SameSite=Strict, every change needs a security token.
  - Uploaded files are never run; they are only read by the scanner. Paths are checked (no ../ tricks).
  - The certificate is self-signed unless you put a real one in webdata/tls/cert.pem and key.pem.
    Browsers will show a warning for a self-signed certificate: install it on the users' machines once.
  - The portal runs with the same rights as the scanner user. For a shared server, run it from a dedicated
    user and a folder outside /root (ask the admin before changing the install path).
