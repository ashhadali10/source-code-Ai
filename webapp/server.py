#!/usr/bin/env python3
"""SecScanner web portal: upload a folder / zip / rar / jar, scan it, choose what goes into the report, download.

Only the Python standard library is used (plus the scanner itself), so it runs on an offline server with
nothing to install.

  python3 webapp/server.py init                 create the first admin user (asked interactively)
  python3 webapp/server.py serve                start the portal  (https://<server>:8443)
  python3 webapp/server.py serve --http         plain http (only inside a trusted network)
  python3 webapp/server.py passwd <user>        set a new password for a user

Roles
  admin     everything: users, all scans, delete scans, activity log
  security  all scans, decides what is kept in the report (triage), activity log
  developer uploads and scans, sees own scans, downloads reports

Data lives in <scanner>/webdata/ (database, uploads, scan results, TLS certificate).
"""

import argparse
import csv
import getpass
import hashlib
import hmac
import http.server
import html
import io
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Dict, Optional

WEBAPP = Path(__file__).resolve().parent
APP = WEBAPP.parent                                   # the scanner folder (main.py lives here)
DATA = Path(os.environ.get("SECSCANNER_WEB_DATA", APP / "webdata"))
STATIC = WEBAPP / "static"
ROLES = ("admin", "security", "developer")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
STATUSES = ("OPEN", "FIXED", "FALSE_POSITIVE", "ACCEPTED_RISK")
SESSION_HOURS = 8
SCAN_TIMEOUT_S = int(os.environ.get("SECSCANNER_WEB_SCAN_TIMEOUT", 4 * 3600))
MAX_UPLOAD_MB = int(os.environ.get("SECSCANNER_WEB_MAX_MB", 4096))
UPLOAD_KEEP_DAYS = int(os.environ.get("SECSCANNER_WEB_KEEP_DAYS", 30))
ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".tgz", ".tar.gz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz",
                ".jar", ".war", ".ear", ".bar", ".apk", ".aab", ".xapk", ".apks", ".ipa")
DOWNLOADABLE = {
    "SUMMARY.txt": "text/plain; charset=utf-8",
    "index.html": "text/html; charset=utf-8",
    "sca_report.html": "text/html; charset=utf-8",
    "dashboard_upload.json": "application/json",
    "findings.csv": "text/csv; charset=utf-8",
    "sca_report.csv": "text/csv; charset=utf-8",
}
log = logging.getLogger("secscanner-web")


class Http(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


OUTDATED = "OUTDATED-COMPONENT"


def lib_kind(vulns) -> str:
    return "outdated" if vulns and all(v == OUTDATED for v in vulns) else "cve"


def vuln_label(v) -> str:
    return "outdated (no CVE yet)" if v == OUTDATED else str(v)


MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def date_label(dt=None) -> str:
    """11-Oct-2026 style, in the server's local time."""
    d = (dt or datetime.now().astimezone())
    return f"{d.day:02d}-{MONTHS[d.month - 1]}-{d.year}"


def date_from_iso(text) -> str:
    try:
        return date_label(datetime.fromisoformat(str(text)).astimezone())
    except (TypeError, ValueError):
        return date_label()


def file_label(text) -> str:
    """Project name as a file name: spaces and dashes kept, unsafe characters replaced."""
    cleaned = re.sub(r"[^A-Za-z0-9 ._()-]+", "-", str(text or "")).strip(" .-")[:80]
    return cleaned or "report"


def safe_name(text: str, default: str = "file") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(text or "")).strip("._-")
    return cleaned[:80] or default


# ───────────────────────────── database ─────────────────────────────

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
    role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL,
    target TEXT, files INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, upload_id TEXT, target TEXT NOT NULL,
    status TEXT NOT NULL, created TEXT NOT NULL, started TEXT, finished TEXT, error TEXT,
    report_dir TEXT, counts TEXT);
CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT NOT NULL, fid TEXT NOT NULL, severity TEXT, title TEXT, file TEXT, line INTEGER,
    rule TEXT, engine TEXT, cwe TEXT, data TEXT, PRIMARY KEY (scan_id, fid));
CREATE TABLE IF NOT EXISTS libraries (
    scan_id TEXT NOT NULL, fid TEXT NOT NULL, name TEXT, version TEXT, worst TEXT, recommended TEXT,
    vulns TEXT, manifests TEXT, PRIMARY KEY (scan_id, fid));
CREATE TABLE IF NOT EXISTS triage (
    scan_id TEXT NOT NULL, fid TEXT NOT NULL, include INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'OPEN', note TEXT NOT NULL DEFAULT '', by TEXT, at TEXT,
    PRIMARY KEY (scan_id, fid));
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, username TEXT, action TEXT NOT NULL, detail TEXT);
"""


def db_path() -> Path:
    return DATA / "webapp.db"


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path()), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


def q(sql: str, args=(), one=False):
    conn = connect()
    try:
        cur = conn.execute(sql, args)
        rows = cur.fetchall()
        conn.commit()
        if one:
            return rows[0] if rows else None
        return rows
    finally:
        conn.close()


def run_sql(sql: str, args=()) -> None:
    conn = connect()
    try:
        conn.execute(sql, args)
        conn.commit()
    finally:
        conn.close()


def audit(username: str, action: str, detail: str = "") -> None:
    run_sql("INSERT INTO audit (at, username, action, detail) VALUES (?, ?, ?, ?)",
            (iso(now_utc()), username or "-", action, detail[:500]))


# ───────────────────────────── passwords and sessions ─────────────────────────────

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 200_000)
    return "pbkdf2$200000$" + salt.hex() + "$" + digest.hex()


def check_password(pw: str, stored: str) -> bool:
    try:
        _, iters, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except ValueError:
        return False


def valid_password(pw: str) -> str:
    if len(pw) < 10:
        return "password must be at least 10 characters"
    if pw.lower() == pw or pw.upper() == pw:
        return "use both upper case and lower case letters"
    if not re.search(r"\d", pw):
        return "use at least one digit"
    return ""


_failures: dict = {}                                 # (ip, user) -> [count, first_time, locked_until]
_fail_lock = threading.Lock()


def login_blocked(key) -> str:
    with _fail_lock:
        rec = _failures.get(key)
        if rec and rec[2] and time.time() < rec[2]:
            return f"too many failed attempts - try again in {int((rec[2] - time.time()) // 60) + 1} minute(s)"
    return ""


def login_failed(key) -> None:
    with _fail_lock:
        rec = _failures.get(key)
        if not rec or time.time() - rec[1] > 900:
            rec = [0, time.time(), 0]
        rec[0] += 1
        if rec[0] >= 5:
            rec[2] = time.time() + 900
            rec[0], rec[1] = 0, time.time()
        _failures[key] = rec


def login_ok(key) -> None:
    with _fail_lock:
        _failures.pop(key, None)


# ───────────────────────────── HTTP plumbing ─────────────────────────────

ROUTES = []


def route(method: str, pattern: str):
    rx = re.compile("^" + re.sub(r"<(\w+)>", r"(?P<\1>[^/]+)", pattern) + "$")

    def deco(fn):
        ROUTES.append((method, rx, fn))
        return fn
    return deco


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SecScanner"
    tls = False

    def log_message(self, fmt, *args):                 # quiet: the audit log is the record that matters
        log.debug("%s - %s", self.address_string(), fmt % args)

    # ── helpers
    def _headers_common(self, ctype: str, extra=None):
        self.send_header("Content-Type", ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)

    def send_json(self, obj, code: int = 200) -> None:
        body = json.dumps(obj, default=str).encode("utf-8")
        self.send_response(code)
        self._headers_common("application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, data: bytes, ctype: str, filename: str = "", inline: bool = False, code: int = 200):
        self.send_response(code)
        extra = {}
        if filename:
            extra["Content-Disposition"] = f'{"inline" if inline else "attachment"}; filename="{file_label(filename)}"'
        if ctype.startswith("text/html"):
            extra["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                "script-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self._headers_common(ctype, extra)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def json_body(self, limit: int = 1_000_000) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise Http(413, "request too large")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise Http(400, "invalid JSON")
        if not isinstance(data, dict):
            raise Http(400, "expected a JSON object")
        return data

    def current(self, roles=None, csrf: bool = False):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookie["sid"].value if "sid" in cookie else ""
        if not token:
            raise Http(401, "please log in")
        row = q("SELECT s.csrf, s.expires, u.id, u.username, u.role, u.active FROM sessions s "
                "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
                (hashlib.sha256(token.encode()).hexdigest(),), one=True)
        if not row or row["expires"] < iso(now_utc()) or not row["active"]:
            raise Http(401, "session expired - please log in again")
        if csrf and not hmac.compare_digest(self.headers.get("X-CSRF", ""), row["csrf"]):
            raise Http(403, "security token missing - reload the page")
        if roles and row["role"] not in roles:
            raise Http(403, "your role is not allowed to do this")
        return {"id": row["id"], "username": row["username"], "role": row["role"], "csrf": row["csrf"]}

    def dispatch(self, method: str):
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        query = urllib.parse.parse_qs(parts.query)
        found_path = False
        for m, rx, fn in ROUTES:
            mo = rx.match(path)
            if not mo:
                continue
            found_path = True
            if m != method:
                continue
            try:
                fn(self, query, **mo.groupdict())
            except Http as e:
                self.send_json({"error": e.msg}, e.code)
            except Exception:
                log.exception("request failed: %s %s", method, path)
                self.send_json({"error": "internal error - see the server log"}, 500)
            return
        self.send_json({"error": "not found" if not found_path else "method not allowed"},
                       404 if not found_path else 405)

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PUT(self):
        self.dispatch("PUT")

    def do_DELETE(self):
        self.dispatch("DELETE")

    def do_PATCH(self):
        self.dispatch("PATCH")


# ───────────────────────────── pages ─────────────────────────────

@route("GET", "/")
def page_index(h, q_, **_):
    data = (STATIC / "index.html").read_bytes()
    h.send_bytes(data, "text/html; charset=utf-8")


@route("GET", "/static/<name>")
def static_file(h, q_, name):
    p = STATIC / name
    if not p.is_file() or name.startswith("."):
        raise Http(404, "not found")
    ctype = {".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".png": "image/png",
             ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml", ".ico": "image/x-icon"
             }.get(p.suffix.lower(), "application/octet-stream")
    h.send_bytes(p.read_bytes(), ctype)


# ───────────────────────────── account ─────────────────────────────

@route("GET", "/api/me")
def api_me(h, q_):
    try:
        user = h.current()
        h.send_json({"user": {k: user[k] for k in ("id", "username", "role")}, "csrf": user["csrf"]})
    except Http:
        h.send_json({"user": None})


@route("POST", "/api/login")
def api_login(h, q_):
    body = h.json_body()
    username = str(body.get("username", "")).strip()[:64]
    key = (h.client_address[0], username)
    wait = login_blocked(key)
    if wait:
        raise Http(429, wait)
    row = q("SELECT * FROM users WHERE username = ?", (username,), one=True)
    if not row or not row["active"] or not check_password(str(body.get("password", "")), row["pw_hash"]):
        login_failed(key)
        audit(username, "login_failed", h.client_address[0])
        raise Http(401, "wrong username or password")
    login_ok(key)
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    expires = iso(now_utc() + timedelta(hours=SESSION_HOURS))
    run_sql("DELETE FROM sessions WHERE expires < ?", (iso(now_utc()),))
    run_sql("INSERT INTO sessions (token_hash, user_id, csrf, expires) VALUES (?, ?, ?, ?)",
            (hashlib.sha256(token.encode()).hexdigest(), row["id"], csrf, expires))
    audit(username, "login", h.client_address[0])
    secure = "; Secure" if h.tls else ""
    body_bytes = json.dumps({"user": {"id": row["id"], "username": username, "role": row["role"]},
                             "csrf": csrf}).encode()
    h.send_response(200)
    h._headers_common("application/json; charset=utf-8",
                      {"Set-Cookie": f"sid={token}; Path=/; HttpOnly; SameSite=Strict; "
                                     f"Max-Age={SESSION_HOURS * 3600}{secure}"})
    h.send_header("Content-Length", str(len(body_bytes)))
    h.end_headers()
    h.wfile.write(body_bytes)


@route("POST", "/api/logout")
def api_logout(h, q_):
    try:
        user = h.current()
    except Http:
        user = None
    cookie = SimpleCookie(h.headers.get("Cookie", ""))
    if "sid" in cookie:
        run_sql("DELETE FROM sessions WHERE token_hash = ?",
                (hashlib.sha256(cookie["sid"].value.encode()).hexdigest(),))
    if user:
        audit(user["username"], "logout")
    h.send_response(200)
    h._headers_common("application/json", {"Set-Cookie": "sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"})
    h.send_header("Content-Length", "2")
    h.end_headers()
    h.wfile.write(b"{}")


# ───────────────────────────── users (admin) ─────────────────────────────

@route("GET", "/api/users")
def api_users(h, q_):
    h.current(roles=("admin",))
    rows = q("SELECT id, username, role, active, created FROM users ORDER BY username")
    h.send_json({"users": [dict(r) for r in rows]})


@route("POST", "/api/users")
def api_user_create(h, q_):
    me = h.current(roles=("admin",), csrf=True)
    body = h.json_body()
    username = str(body.get("username", "")).strip()
    role = str(body.get("role", "developer"))
    pw = str(body.get("password", ""))
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", username):
        raise Http(400, "username: 3-40 letters, digits, dot, dash or underscore")
    if role not in ROLES:
        raise Http(400, "role must be admin, security or developer")
    problem = valid_password(pw)
    if problem:
        raise Http(400, problem)
    try:
        run_sql("INSERT INTO users (username, pw_hash, role, active, created) VALUES (?, ?, ?, 1, ?)",
                (username, hash_password(pw), role, iso(now_utc())))
    except sqlite3.IntegrityError:
        raise Http(409, "that username already exists")
    audit(me["username"], "user_created", f"{username} ({role})")
    h.send_json({"ok": True})


@route("PATCH", "/api/users/<uid>")
def api_user_update(h, q_, uid):
    me = h.current(roles=("admin",), csrf=True)
    body = h.json_body()
    row = q("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    if not row:
        raise Http(404, "user not found")
    if "role" in body:
        if body["role"] not in ROLES:
            raise Http(400, "bad role")
        if row["username"] == me["username"] and body["role"] != "admin":
            raise Http(400, "you cannot remove your own admin role")
        run_sql("UPDATE users SET role = ? WHERE id = ?", (body["role"], uid))
        audit(me["username"], "user_role", f"{row['username']} -> {body['role']}")
    if "active" in body:
        active = 1 if body["active"] else 0
        if row["username"] == me["username"] and not active:
            raise Http(400, "you cannot deactivate yourself")
        run_sql("UPDATE users SET active = ? WHERE id = ?", (active, uid))
        if not active:
            run_sql("DELETE FROM sessions WHERE user_id = ?", (uid,))
        audit(me["username"], "user_active", f"{row['username']} -> {bool(active)}")
    if body.get("password"):
        problem = valid_password(str(body["password"]))
        if problem:
            raise Http(400, problem)
        run_sql("UPDATE users SET pw_hash = ? WHERE id = ?", (hash_password(str(body["password"])), uid))
        run_sql("DELETE FROM sessions WHERE user_id = ?", (uid,))
        audit(me["username"], "password_reset", row["username"])
    h.send_json({"ok": True})


@route("GET", "/api/audit")
def api_audit(h, q_):
    h.current(roles=("admin", "security"))
    rows = q("SELECT at, username, action, detail FROM audit ORDER BY id DESC LIMIT 300")
    h.send_json({"events": [dict(r) for r in rows]})


# ───────────────────────────── uploads ─────────────────────────────

def clean_rel_path(rel: str) -> str:
    parts = [p for p in re.split(r"[\\/]+", rel) if p not in ("", ".")]
    if not parts or len(parts) > 30 or any(p == ".." or "\x00" in p or ":" in p for p in parts):
        raise Http(400, "file path is not allowed")
    return "/".join(parts)


@route("POST", "/api/uploads")
def api_upload_new(h, q_):
    me = h.current(csrf=True)
    body = h.json_body()
    uid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)
    name = str(body.get("name") or "upload").strip()[:120] or "upload"
    (DATA / "uploads" / uid / "tree").mkdir(parents=True, exist_ok=True)
    run_sql("INSERT INTO uploads (id, user_id, name, status, created) VALUES (?, ?, ?, 'OPEN', ?)",
            (uid, me["id"], name, iso(now_utc())))
    h.send_json({"id": uid})


def _own_upload(h, uid, me):
    row = q("SELECT * FROM uploads WHERE id = ?", (uid,), one=True)
    if not row or (row["user_id"] != me["id"] and me["role"] != "admin"):
        raise Http(404, "upload not found")
    return row


@route("PUT", "/api/uploads/<uid>/file")
def api_upload_file(h, q_, uid):
    me = h.current(csrf=True)
    row = _own_upload(h, uid, me)
    if row["status"] != "OPEN":
        raise Http(409, "this upload is already finished")
    rel = clean_rel_path((q_.get("path") or [""])[0])
    n = int(h.headers.get("Content-Length") or 0)
    if n < 0:
        raise Http(400, "Content-Length required")
    if row["bytes"] + n > MAX_UPLOAD_MB * 1024 * 1024:
        h.rfile.read(min(n, 65536))
        raise Http(413, f"upload is larger than {MAX_UPLOAD_MB} MB")
    dest = DATA / "uploads" / uid / "tree" / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    tree = (DATA / "uploads" / uid / "tree").resolve()
    if not str(dest.resolve()).startswith(str(tree) + os.sep):
        raise Http(400, "file path is not allowed")
    remaining = n
    with open(dest, "wb") as f:
        while remaining > 0:
            chunk = h.rfile.read(min(remaining, 1 << 20))
            if not chunk:
                break
            f.write(chunk)
            remaining -= len(chunk)
    if remaining:
        raise Http(400, "upload was cut short")
    run_sql("UPDATE uploads SET bytes = bytes + ?, files = files + 1 WHERE id = ?", (n, uid))
    h.send_json({"ok": True, "path": rel, "bytes": n})


@route("POST", "/api/uploads/<uid>/batch")
def api_upload_batch(h, q_, uid):
    """Many small files in one request (a folder with thousands of files would otherwise need thousands of
    requests, each with its own TLS handshake). Body: for every file one JSON line {"p": path, "n": bytes}
    followed by exactly n bytes of file content."""
    me = h.current(csrf=True)
    row = _own_upload(h, uid, me)
    if row["status"] != "OPEN":
        raise Http(409, "this upload is already finished")
    total = int(h.headers.get("Content-Length") or 0)
    if total <= 0:
        raise Http(400, "Content-Length required")
    if row["bytes"] + total > MAX_UPLOAD_MB * 1024 * 1024:
        raise Http(413, f"upload is larger than {MAX_UPLOAD_MB} MB")
    tree = (DATA / "uploads" / uid / "tree").resolve()
    left, files, size = total, 0, 0
    while left > 0:
        line = h.rfile.readline(min(left, 8192) + 1)
        left -= len(line)
        if not line.endswith(b"\n"):
            raise Http(400, "upload batch is damaged")
        try:
            meta = json.loads(line)
            rel, n = clean_rel_path(str(meta["p"])), int(meta["n"])
        except (ValueError, KeyError, TypeError):
            raise Http(400, "upload batch is damaged")
        if n < 0 or n > left:
            raise Http(400, "upload was cut short")
        dest = tree / rel
        if not str(dest.resolve()).startswith(str(tree) + os.sep):
            raise Http(400, "file path is not allowed")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as f:
            remaining = n
            while remaining > 0:
                chunk = h.rfile.read(min(remaining, 1 << 20))
                if not chunk:
                    raise Http(400, "upload was cut short")
                f.write(chunk)
                remaining -= len(chunk)
        left -= n
        files += 1
        size += n
    run_sql("UPDATE uploads SET bytes = bytes + ?, files = files + ? WHERE id = ?", (size, files, uid))
    h.send_json({"ok": True, "files": files, "bytes": size})


@route("POST", "/api/uploads/<uid>/finish")
def api_upload_finish(h, q_, uid):
    me = h.current(csrf=True)
    row = _own_upload(h, uid, me)
    tree = DATA / "uploads" / uid / "tree"
    top = sorted(tree.iterdir()) if tree.is_dir() else []
    if not top:
        raise Http(400, "nothing was uploaded")
    if len(top) == 1 and top[0].is_file() and top[0].name.lower().endswith(ARCHIVE_EXTS):
        target = top[0]                                    # one archive / jar: scan it as it is
    else:
        # a folder (or several files): the folder is named after the project, so reports show that name
        named = DATA / "uploads" / uid / safe_name(row["name"], "project")
        if named.exists():
            named = DATA / "uploads" / uid / (safe_name(row["name"], "project") + "_2")
        tree.rename(named)
        (DATA / "uploads" / uid / "tree").mkdir(exist_ok=True)
        target = named
    run_sql("UPDATE uploads SET status = 'READY', target = ? WHERE id = ?", (str(target), uid))
    audit(me["username"], "upload_finished", f"{row['name']} ({row['files']} files, {row['bytes'] // 1024} KB)")
    h.send_json({"ok": True, "target": target.name})


# ───────────────────────────── scans ─────────────────────────────

def _scan_row_json(r) -> dict:
    counts = json.loads(r["counts"]) if r["counts"] else {}
    return {"id": r["id"], "name": r["name"], "status": r["status"], "created": r["created"],
            "started": r["started"], "finished": r["finished"], "error": r["error"], "owner": r["owner"],
            "counts": counts}


def _own_scan(h, sid, me, roles_all=("admin", "security")):
    row = q("SELECT s.*, u.username AS owner FROM scans s JOIN users u ON u.id = s.user_id WHERE s.id = ?",
            (sid,), one=True)
    if not row:
        raise Http(404, "scan not found")
    if row["user_id"] != me["id"] and me["role"] not in roles_all:
        raise Http(403, "this scan belongs to another user")
    return row


@route("GET", "/api/scans")
def api_scans(h, q_):
    me = h.current()
    if me["role"] in ("admin", "security"):
        rows = q("SELECT s.*, u.username AS owner FROM scans s JOIN users u ON u.id = s.user_id "
                 "ORDER BY s.created DESC LIMIT 300")
    else:
        rows = q("SELECT s.*, u.username AS owner FROM scans s JOIN users u ON u.id = s.user_id "
                 "WHERE s.user_id = ? ORDER BY s.created DESC LIMIT 300", (me["id"],))
    h.send_json({"scans": [_scan_row_json(r) for r in rows], "role": me["role"], "username": me["username"]})


@route("POST", "/api/scans")
def api_scan_new(h, q_):
    me = h.current(csrf=True)
    body = h.json_body()
    up = q("SELECT * FROM uploads WHERE id = ?", (str(body.get("upload_id", "")),), one=True)
    if not up or up["status"] != "READY" or (up["user_id"] != me["id"] and me["role"] != "admin"):
        raise Http(400, "upload not found or not finished")
    if q("SELECT COUNT(*) AS n FROM scans WHERE user_id = ? AND status IN ('QUEUED','RUNNING')",
         (me["id"],), one=True)["n"] >= 5:
        raise Http(429, "you already have 5 scans waiting - wait for them to finish")
    sid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    name = str(body.get("name") or up["name"]).strip()[:120] or up["name"]
    run_sql("INSERT INTO scans (id, user_id, name, upload_id, target, status, created) "
            "VALUES (?, ?, ?, ?, ?, 'QUEUED', ?)", (sid, me["id"], name, up["id"], up["target"], iso(now_utc())))
    ids = [t.upper() for t in re.split(r"[\s,;]+", str(body.get("revalidate") or "")) if t.strip()]
    ids = [t if t.startswith("FIND-") else "FIND-" + t for t in ids]
    ids = [t.split("#")[0] for t in ids if re.fullmatch(r"FIND-[0-9A-F]{6,16}(#\d+)?", t)][:500]
    sevs = [str(x).upper() for x in (body.get("severities") or []) if str(x).upper() in SEVERITIES]
    if ids or sevs:
        sdir = DATA / "scans" / sid
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "request.json").write_text(json.dumps({"revalidate": ids, "severities": sevs}), encoding="utf-8")
        (sdir / "report_meta.json").write_text(json.dumps({"title": "Code Security Report", "project": name,
                                                          "revalidation": True}), encoding="utf-8")
    audit(me["username"], "scan_queued", f"{name} ({sid})" + (f" revalidation: {len(ids)} id(s)" if ids else "")
          + (f" severities {','.join(sevs)}" if sevs and not ids else ""))
    h.send_json({"id": sid})


@route("GET", "/api/scans/<sid>")
def api_scan_detail(h, q_, sid):
    me = h.current()
    row = _own_scan(h, sid, me)
    findings = q("SELECT f.fid, f.severity, f.title, f.file, f.line, f.rule, f.engine, f.cwe, f.data, "
                 "t.include, t.status, t.note FROM findings f LEFT JOIN triage t "
                 "ON t.scan_id = f.scan_id AND t.fid = f.fid WHERE f.scan_id = ? "
                 "ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 "
                 "WHEN 'LOW' THEN 3 ELSE 4 END, f.file, f.line", (sid,))
    libs = q("SELECT l.fid, l.name, l.version, l.worst, l.recommended, l.vulns, l.manifests, "
             "t.include, t.status, t.note FROM libraries l LEFT JOIN triage t "
             "ON t.scan_id = l.scan_id AND t.fid = l.fid WHERE l.scan_id = ? ORDER BY l.name", (sid,))
    fdict = []
    for r in findings:
        data = json.loads(r["data"] or "{}")
        fdict.append({"fid": r["fid"], "severity": r["severity"], "title": r["title"], "file": r["file"],
                      "line": r["line"], "rule": r["rule"], "engine": r["engine"], "cwe": r["cwe"],
                      "description": (data.get("description") or data.get("impact") or "")[:400],
                      "include": 1 if r["include"] is None else r["include"],
                      "status": r["status"] or "OPEN", "note": r["note"] or ""})
    ldict = []
    for r in libs:
        vulns = json.loads(r["vulns"] or "[]")
        ldict.append({"fid": r["fid"], "name": r["name"], "version": r["version"], "worst": r["worst"],
                      "recommended": r["recommended"], "vulns": [vuln_label(v) for v in vulns],
                      "kind": lib_kind(vulns),
                      "manifests": json.loads(r["manifests"] or "[]"),
                      "include": 1 if r["include"] is None else r["include"],
                      "status": r["status"] or "OPEN", "note": r["note"] or ""})
    log_text = ""
    log_file = DATA / "scans" / sid / "scan.log"
    if log_file.is_file():
        text = log_file.read_text(encoding="utf-8", errors="replace")
        log_text = "\n".join(text.splitlines()[-60:])
    h.send_json({"scan": _scan_row_json(row), "findings": fdict, "libraries": ldict,
                 "can_triage": me["role"] in ("admin", "security"), "log_tail": log_text,
                 "statuses": STATUSES, "report_meta": report_meta(sid, row),
                 "request": _scan_request(sid), "revalidation": _revalidation_result(row)})


def _revalidation_result(row):
    try:
        if row["report_dir"]:
            return json.loads((Path(row["report_dir"]) / "revalidation.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, IndexError):
        pass
    return None


def _meta_file(sid: str) -> Path:
    return DATA / "scans" / sid / "report_meta.json"


def report_meta(sid: str, row) -> dict:
    """Heading / project name / Revalidation shown in the downloaded reports (set by the security team)."""
    meta = {"title": "Code Security Report", "project": row["name"], "revalidation": False}
    try:
        saved = json.loads(_meta_file(sid).read_text(encoding="utf-8"))
        meta.update({k: saved[k] for k in meta if k in saved})
    except (OSError, ValueError):
        pass
    return meta


@route("PUT", "/api/scans/<sid>/report-meta")
def api_report_meta(h, q_, sid):
    me = h.current(roles=("admin", "security"), csrf=True)
    _own_scan(h, sid, me)
    body = h.json_body()
    meta = {"title": str(body.get("title") or "").strip()[:150] or "Code Security Report",
            "project": str(body.get("project") or "").strip()[:150],
            "revalidation": bool(body.get("revalidation"))}
    _meta_file(sid).parent.mkdir(parents=True, exist_ok=True)
    _meta_file(sid).write_text(json.dumps(meta), encoding="utf-8")
    audit(me["username"], "report_settings_saved", f"{sid}: {meta['title']} / {meta['project']}"
          + (" / revalidation" if meta["revalidation"] else ""))
    h.send_json({"ok": True, "report_meta": meta})


def _report_name(sid: str, row, suffix: str = "") -> str:
    m = report_meta(sid, row)
    return f"{file_label(m['project'] or row['name'])}{'_Revalidation' if m['revalidation'] else ''}{suffix}_{date_label()}.html"


@route("PUT", "/api/scans/<sid>/triage")
def api_triage(h, q_, sid):
    me = h.current(roles=("admin", "security"), csrf=True)
    _own_scan(h, sid, me)
    body = h.json_body(limit=5_000_000)
    items = body.get("items") or []
    if not isinstance(items, list) or len(items) > 50000:
        raise Http(400, "bad list of items")
    conn = connect()
    try:
        for it in items:
            fid = str(it.get("fid", ""))[:200]
            status = str(it.get("status", "OPEN"))
            if not fid or status not in STATUSES:
                continue
            include = 1 if it.get("include", 1) else 0
            note = str(it.get("note", ""))[:500]
            conn.execute("INSERT INTO triage (scan_id, fid, include, status, note, by, at) VALUES (?,?,?,?,?,?,?) "
                         "ON CONFLICT(scan_id, fid) DO UPDATE SET include=excluded.include, status=excluded.status, "
                         "note=excluded.note, by=excluded.by, at=excluded.at",
                         (sid, fid, include, status, note, me["username"], iso(now_utc())))
        conn.commit()
    finally:
        conn.close()
    audit(me["username"], "triage_saved", f"{sid}: {len(items)} item(s)")
    h.send_json({"ok": True, "saved": len(items)})


@route("DELETE", "/api/scans/<sid>")
def api_scan_delete(h, q_, sid):
    me = h.current(csrf=True)
    row = _own_scan(h, sid, me, roles_all=("admin",))
    if row["status"] in ("QUEUED", "RUNNING"):
        raise Http(409, "this scan is still running")
    shutil.rmtree(DATA / "scans" / sid, ignore_errors=True)
    run_sql("DELETE FROM triage WHERE scan_id = ?", (sid,))
    run_sql("DELETE FROM libraries WHERE scan_id = ?", (sid,))
    run_sql("DELETE FROM findings WHERE scan_id = ?", (sid,))
    run_sql("DELETE FROM scans WHERE id = ?", (sid,))
    audit(me["username"], "scan_deleted", sid)
    h.send_json({"ok": True})


def _report_dir(sid: str) -> Path:
    row = q("SELECT report_dir FROM scans WHERE id = ?", (sid,), one=True)
    if not row or not row["report_dir"]:
        raise Http(404, "the report is not ready yet")
    return Path(row["report_dir"])


@route("GET", "/api/scans/<sid>/file/<name>")
def api_scan_file(h, q_, sid, name):
    me = h.current()
    _own_scan(h, sid, me)
    if name not in DOWNLOADABLE:
        raise Http(404, "not a report file")
    p = _report_dir(sid) / name
    if not p.is_file():
        raise Http(404, "this report was not created for the scan")
    scan = q("SELECT name FROM scans WHERE id = ?", (sid,), one=True)
    audit(me["username"], "download", f"{sid}/{name}")
    inline = name.endswith(".html") and (q_.get("view") or ["0"])[0] == "1"
    h.send_bytes(p.read_bytes(), DOWNLOADABLE[name], filename=f"{scan['name']}_{name}", inline=inline)


@route("GET", "/api/scans/<sid>/log")
def api_scan_log(h, q_, sid):
    me = h.current()
    _own_scan(h, sid, me)
    p = DATA / "scans" / sid / "scan.log"
    h.send_bytes(p.read_bytes() if p.is_file() else b"(no log yet)", "text/plain; charset=utf-8")


def _included(sid: str):
    findings = q("SELECT f.*, t.include, t.status, t.note FROM findings f LEFT JOIN triage t "
                 "ON t.scan_id = f.scan_id AND t.fid = f.fid WHERE f.scan_id = ? ORDER BY f.file, f.line",
                 (sid,))
    libs = q("SELECT l.*, t.include, t.status, t.note FROM libraries l LEFT JOIN triage t "
             "ON t.scan_id = l.scan_id AND t.fid = l.fid WHERE l.scan_id = ? ORDER BY l.name", (sid,))
    fi = [dict(r) for r in findings if (r["include"] is None or r["include"])]
    li = [dict(r) for r in libs if (r["include"] is None or r["include"])]
    return fi, li


_DATA_RE = re.compile(r'(<script type="application/json" id="report-data">)(.*?)(</script>)', re.S)


def _excluded(sid: str) -> set:
    return {r["fid"] for r in q("SELECT fid FROM triage WHERE scan_id = ? AND include = 0", (sid,))}


def _embed(data) -> str:
    text = json.dumps(data, ensure_ascii=False, default=str)
    return (text.replace("</", "<\\/").replace("<!--", "<\\!--")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def build_code_report(sid: str, row) -> str:
    """The scanner's full code report (code snippet, impact, fix, CVSS ...) with the problems the security team
    unticked removed. Falls back to the short report when the scanner report is missing."""
    path = _report_dir(sid) / "index.html"
    if not path.is_file():
        fi, li = _included(sid)
        return build_report_html(row["name"], row["owner"], row["id"], row["finished"], fi, li)
    text = path.read_text(encoding="utf-8", errors="replace")
    m = _DATA_RE.search(text)
    if not m:
        return text
    data = json.loads(m.group(2).replace("<\\!--", "<!--"))
    gone = _excluded(sid)
    seen: Dict[str, int] = {}
    kept = []
    for f in data.get("findings") or []:
        base = str(f.get("id") or f.get("finding_id") or "")
        n = seen.get(base, 0)
        seen[base] = n + 1
        fid = base if n == 0 else f"{base}#{n}"
        if fid not in gone:
            kept.append(f)
    status = {r["fid"]: r["status"] for r in q("SELECT fid, status FROM triage WHERE scan_id = ?", (sid,))}
    seen2: Dict[str, int] = {}
    for f in kept:                                   # the status chosen on the portal is shown in the report
        base = str(f.get("id") or f.get("finding_id") or "")
        n = seen2.get(base, 0)
        seen2[base] = n + 1
        st = status.get(base if n == 0 else f"{base}#{n}")
        if st in STATUSES:
            f["status"] = st
    rm = report_meta(sid, row)
    meta = data.get("meta") or {}
    meta["project"] = rm["project"] or row["name"]
    meta["title"], meta["revalidation"] = rm["title"], rm["revalidation"]
    meta["sca_link"] = ""                            # the libraries report is a separate download
    if gone:
        meta["note"] = f"{len(data.get('findings') or []) - len(kept)} finding(s) removed by the security team"
    data["findings"], data["meta"] = kept, meta
    page = text[:m.start(2)] + _embed(data) + text[m.end(2):]
    return re.sub(r"<title>[^<]*</title>", "<title>" + ("Revalidation - " if rm["revalidation"] else "") +
                  html.escape(str(rm["title"])) + " - " + html.escape(str(meta["project"])) + "</title>", page, count=1)


def build_libraries_report(sid: str, row) -> Optional[str]:
    """The scanner's dependency (SCA) report, without the libraries the security team unticked."""
    src = _report_dir(sid) / "sca_findings.json"
    if not src.is_file():
        return None
    if str(APP) not in sys.path:
        sys.path.insert(0, str(APP))
    from sca_reporter import build_html as sca_build_html
    data = json.loads(src.read_text(encoding="utf-8"))
    gone = _excluded(sid)
    pkgs = [p for p in data.get("packages") or [] if f"lib:{p.get('name')}@{p.get('version')}" not in gone]
    counts = {"packages": len(pkgs), "vulns": sum(len(p.get("vulns") or []) for p in pkgs), "CRITICAL": 0, "HIGH": 0,
              "MEDIUM": 0, "LOW": 0, "fixable": sum(1 for p in pkgs if p.get("recommended"))}
    for p in pkgs:
        for v in p.get("vulns") or []:
            if v.get("severity") in counts:
                counts[v["severity"]] += 1
    meta = {"coverage": data.get("coverage") or [], "warnings": data.get("warnings") or []}
    rm = report_meta(sid, row)
    return sca_build_html(pkgs, (rm["project"] or row["name"]) + (" (Revalidation)" if rm["revalidation"] else ""), counts, meta)


@route("GET", "/api/scans/<sid>/report.html")
def api_report_html(h, q_, sid):
    """Code report for the developer: full scanner format, only the problems the security team kept."""
    me = h.current()
    row = _own_scan(h, sid, me)
    page = build_code_report(sid, row)
    audit(me["username"], "report_downloaded", sid)
    h.send_bytes(page.encode("utf-8"), "text/html; charset=utf-8", filename=_report_name(sid, row))


@route("GET", "/api/scans/<sid>/libraries.html")
def api_libraries_html(h, q_, sid):
    me = h.current()
    row = _own_scan(h, sid, me)
    page = build_libraries_report(sid, row)
    if page is None:
        raise Http(404, "no libraries report for this scan")
    audit(me["username"], "libraries_report_downloaded", sid)
    h.send_bytes(page.encode("utf-8"), "text/html; charset=utf-8", filename=_report_name(sid, row, "_LIBRARIES"))


@route("GET", "/api/scans/<sid>/saved/<kind>")
def api_saved_report(h, q_, sid, kind):
    """The scanner's own reports, kept for every scan: kind = code (source code) or sca (libraries)."""
    me = h.current(roles=("admin", "security"))
    row = _own_scan(h, sid, me)
    if kind not in ("code", "sca"):
        raise Http(404, "unknown report")
    p = _report_dir(sid) / ("index.html" if kind == "code" else "sca_report.html")
    if not p.is_file():
        raise Http(404, "this report was not created for the scan")
    audit(me["username"], "saved_report", f"{sid} {kind}")
    label = f"{file_label(row['name'])}_{kind.upper()}_{date_from_iso(row['finished'] or row['created'])}.html"
    inline = (q_.get("view") or ["0"])[0] == "1"
    h.send_bytes(p.read_bytes(), "text/html; charset=utf-8", filename=label, inline=inline)


def _reports_rows():
    scans = q("SELECT s.id, s.name, s.status, s.created, s.finished, s.report_dir, u.username AS owner "
              "FROM scans s JOIN users u ON u.id = s.user_id WHERE s.status = 'DONE' "
              "ORDER BY s.created DESC LIMIT 500")
    code_all = {r["scan_id"]: r["n"] for r in q("SELECT scan_id, COUNT(*) AS n FROM findings GROUP BY scan_id")}
    code_in = {r["scan_id"]: r["n"] for r in q(
        "SELECT f.scan_id, COUNT(*) AS n FROM findings f LEFT JOIN triage t "
        "ON t.scan_id = f.scan_id AND t.fid = f.fid WHERE t.include IS NULL OR t.include = 1 GROUP BY f.scan_id")}
    sev_all = {}
    for r in q("SELECT scan_id, severity, COUNT(*) AS n FROM findings GROUP BY scan_id, severity"):
        sev_all.setdefault(r["scan_id"], {})[r["severity"]] = r["n"]
    libs = {}
    for r in q("SELECT l.scan_id, l.vulns, t.include FROM libraries l LEFT JOIN triage t "
               "ON t.scan_id = l.scan_id AND t.fid = l.fid"):
        vulns = [v for v in json.loads(r["vulns"] or "[]") if v != OUTDATED]
        entry = libs.setdefault(r["scan_id"], {"vulnerable": 0, "cves": 0, "outdated": 0, "cves_in": 0})
        kind = lib_kind(json.loads(r["vulns"] or "[]"))
        if kind == "outdated":
            entry["outdated"] += 1
        else:
            entry["vulnerable"] += 1
            entry["cves"] += len(vulns)
            if r["include"] is None or r["include"]:
                entry["cves_in"] += len(vulns)
    out = []
    for r in scans:
        sid = r["id"]
        rdir = Path(r["report_dir"] or "")
        lib = libs.get(sid, {"vulnerable": 0, "cves": 0, "outdated": 0, "cves_in": 0})
        out.append({"id": sid, "name": r["name"], "owner": r["owner"], "date": date_from_iso(r["finished"] or r["created"]),
                    "code_found": code_all.get(sid, 0), "code_in_report": code_in.get(sid, 0),
                    "by_severity": sev_all.get(sid, {}), "vulnerable_libraries": lib["vulnerable"],
                    "cves_found": lib["cves"], "cves_in_report": lib["cves_in"], "outdated_libraries": lib["outdated"],
                    "has_code_report": (rdir / "index.html").is_file(),
                    "has_sca_report": (rdir / "sca_report.html").is_file()})
    return out


@route("GET", "/api/reports")
def api_reports(h, q_):
    me = h.current(roles=("admin", "security"))
    rows = _reports_rows()
    totals = {"scans": len(rows), "code_found": sum(r["code_found"] for r in rows),
              "code_in_report": sum(r["code_in_report"] for r in rows),
              "vulnerable_libraries": sum(r["vulnerable_libraries"] for r in rows),
              "cves_found": sum(r["cves_found"] for r in rows),
              "cves_in_report": sum(r["cves_in_report"] for r in rows),
              "outdated_libraries": sum(r["outdated_libraries"] for r in rows),
              "by_severity": {s: sum(r["by_severity"].get(s, 0) for r in rows) for s in SEVERITIES}}
    h.send_json({"totals": totals, "scans": rows, "username": me["username"]})


@route("GET", "/api/reports/merged.html")
def api_reports_merged(h, q_):
    me = h.current(roles=("admin", "security"))
    groups = []
    for r in _reports_rows():
        fi, _ = _included(r["id"])
        if fi:
            groups.append({"name": r["name"], "owner": r["owner"], "date": r["date"], "findings": fi})
    page = build_merged_html(groups, date_label())
    audit(me["username"], "merged_code_report", f"{len(groups)} project(s)")
    h.send_bytes(page.encode("utf-8"), "text/html; charset=utf-8", filename=f"All_code_reports_{date_label()}.html")


def build_merged_html(groups, today: str) -> str:
    esc = html.escape
    total = sum(len(g["findings"]) for g in groups)
    sev = {s: 0 for s in SEVERITIES}
    for g in groups:
        for f in g["findings"]:
            k = str(f["severity"]).upper()
            sev[k] = sev.get(k, 0) + 1
    cards = "".join(f"<div class='card'><b>{sev[s]}</b><span class='sev {s}'>{s.title()}</span></div>" for s in SEVERITIES)
    sections = []
    for g in groups:
        rows = "".join(
            f"<tr><td><span class='sev {esc(str(f['severity']))}'>{esc(str(f['severity']))}</span></td>"
            f"<td>{esc(str(f['title'] or f['rule']))}</td><td class='loc'>{esc(str(f['file']))}:{esc(str(f['line'] or ''))}</td>"
            f"<td>{esc(str(f['cwe'] or ''))}</td><td>{esc(str(f['status'] or 'OPEN'))}</td></tr>" for f in g["findings"])
        sections.append(f"<h2>{esc(g['name'])} <span class='muted'>scanned {esc(g['date'])} by {esc(g['owner'])}"
                        f" &middot; {len(g['findings'])} problem(s)</span></h2>"
                        f"<table><thead><tr><th>Severity</th><th>Problem</th><th>Where</th><th>CWE</th><th>Status</th>"
                        f"</tr></thead><tbody>{rows}</tbody></table>")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>All code security reports - {esc(today)}</title>
<style>{REPORT_CSS}</style></head><body>
<div class="bar"><span>&middot; Source Code Review Tool</span></div>
<h1>All code security reports</h1>
<div class="meta">Created {esc(today)} &middot; {len(groups)} project(s) &middot; {total} problem(s), only the problems
kept by the security team are listed</div>
<div class="cards">{cards}</div>
{''.join(sections) or '<p>No problems kept in any report yet.</p>'}
</body></html>"""


# ───────────────────────────── report building ─────────────────────────────

REPORT_CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1f2937;background:#fff}
h1{font-size:22px;margin:0 0 4px}.meta{color:#6b7280;font-size:13px;margin-bottom:18px}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}.card{border:1px solid #e5e7eb;border-radius:10px;padding:10px 16px;min-width:90px;text-align:center}
.card b{display:block;font-size:22px}table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th,td{border-bottom:1px solid #e5e7eb;padding:7px 8px;text-align:left;vertical-align:top}th{background:#f9fafb}
.loc{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.sev{display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:12px;font-weight:600}
.CRITICAL{background:#b91c1c}.HIGH{background:#ea580c}.MEDIUM{background:#ca8a04}.LOW{background:#2563eb}.INFO{background:#6b7280}
h2{font-size:17px;margin:26px 0 4px}.muted{color:#6b7280;font-size:12px;font-weight:400}.note{color:#6b7280;font-size:12px}
.bar{background:linear-gradient(90deg,#0c5a36,#15804f 60%,#00a25b);color:#fff;padding:10px 16px;margin:-24px -24px 18px;border-bottom:4px solid #fbaf40;font-weight:700}
.bar span{font-weight:400;opacity:.9}h1{color:#15804f}
@media print{body{margin:10mm}}
"""


def build_report_html(name, owner, sid, finished, findings, libs) -> str:
    esc = html.escape
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[str(f["severity"]).upper()] = counts.get(str(f["severity"]).upper(), 0) + 1
    rows = []
    for f in findings:
        rows.append(f"<tr><td><span class='sev {esc(str(f['severity']))}'>{esc(str(f['severity']))}</span></td>"
                    f"<td>{esc(str(f['title'] or f['rule']))}</td>"
                    f"<td class='loc'>{esc(str(f['file']))}:{esc(str(f['line'] or ''))}</td>"
                    f"<td>{esc(str(f['cwe'] or ''))}</td><td>{esc(str(f['status'] or 'OPEN'))}</td>"
                    f"<td>{esc(str(f['note'] or ''))}</td></tr>")
    lib_rows = []
    for lib in libs:
        vulns = json.loads(lib["vulns"] or "[]")
        if lib_kind(vulns) == "outdated":
            known = "outdated - no known CVE, but far behind the latest release"
        else:
            known = f"{len(vulns)}: " + ", ".join(v for v in vulns[:6] if v != OUTDATED)
        lib_rows.append(f"<tr><td>{esc(str(lib['name']))} {esc(str(lib['version']))}</td>"
                        f"<td><span class='sev {esc(str(lib['worst']))}'>{esc(str(lib['worst']))}</span></td>"
                        f"<td>{esc(str(lib['recommended'] or 'no fixed version yet'))}</td>"
                        f"<td>{esc(known)}</td>"
                        f"<td>{esc(str(lib['status'] or 'OPEN'))}</td></tr>")
    cards = "".join(f"<div class='card'><b>{counts[s]}</b><span class='sev {s}'>{s.title()}</span></div>"
                    for s in SEVERITIES)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report - {esc(name)}</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1f2937;background:#fff}}
h1{{font-size:22px;margin:0 0 4px}} .meta{{color:#6b7280;font-size:13px;margin-bottom:18px}}
.cards{{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}} .card{{border:1px solid #e5e7eb;border-radius:10px;padding:10px 16px;min-width:90px;text-align:center}}
.card b{{display:block;font-size:22px}} table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}}
th,td{{border-bottom:1px solid #e5e7eb;padding:7px 8px;text-align:left;vertical-align:top}} th{{background:#f9fafb}}
.loc{{font-family:Consolas,monospace;font-size:12px;word-break:break-all}}
.sev{{display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:12px;font-weight:600}}
.CRITICAL{{background:#b91c1c}} .HIGH{{background:#ea580c}} .MEDIUM{{background:#ca8a04}} .LOW{{background:#2563eb}} .INFO{{background:#6b7280}}
h2{{font-size:17px;margin:26px 0 4px}} .note{{color:#6b7280;font-size:12px}}
@media print {{ body{{margin:10mm}} }}
.bar{{background:linear-gradient(90deg,#0c5a36,#15804f 60%,#00a25b);color:#fff;padding:10px 16px;margin:-24px -24px 18px;border-bottom:4px solid #fbaf40;font-weight:700}}
.bar span{{font-weight:400;opacity:.9}} h1{{color:#15804f}}
</style></head><body>
<div class="bar"><span>&middot; Source Code Review Tool</span></div>
<h1>Security report: {esc(name)}</h1>
<div class="meta">Scan {esc(sid)} &middot; by {esc(owner)} &middot; finished {esc(str(finished or ''))} &middot;
only the findings chosen for this report are listed</div>
<div class="cards">{cards}<div class="card"><b>{len(libs)}</b><span>Libraries with CVE</span></div></div>
<h2>Code problems ({len(findings)})</h2>
<table><thead><tr><th>Severity</th><th>Problem</th><th>Where</th><th>CWE</th><th>Status</th><th>Note</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=6>None selected.</td></tr>'}</tbody></table>
<h2>Vulnerable libraries ({len(libs)})</h2>
<table><thead><tr><th>Library</th><th>Worst</th><th>Upgrade to</th><th>Known CVEs</th><th>Status</th></tr></thead>
<tbody>{''.join(lib_rows) or '<tr><td colspan=5>None selected.</td></tr>'}</tbody></table>
<p class="note">Information Security &middot; Source Code Review Tool. Status and notes are set by the security team.</p>
</body></html>"""


# ───────────────────────────── scan worker ─────────────────────────────

def _scan_config(sdir: Path, reports: Path) -> Path:
    import yaml
    cfg = yaml.safe_load((APP / "config.yaml").read_text(encoding="utf-8")) or {}
    cfg.setdefault("database", {})["path"] = str(DATA / "scanner.db")
    cfg.setdefault("reporting", {})["output_dir"] = str(reports)
    cfg.setdefault("cache", {})["dir"] = str(DATA / "cache")
    cfg.setdefault("llm", {})["cache_file"] = str(DATA / "cache" / "llm_cache.json")
    cfg.setdefault("ai_mode", {})["finding_reviewer"] = False
    t = cfg.setdefault("trivy", {})
    t["skip_db_update"] = True                       # offline server: never try to download a database
    t["sbom_output_dir"] = str(reports / "sbom")
    if isinstance(t.get("sbom"), dict):
        t["sbom"]["output_dir"] = str(reports / "sbom")
    out = sdir / "config.yaml"
    out.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return out


def _fid_list(findings):
    seen = {}
    for idx, f in enumerate(findings):
        base = str(f.get("finding_id") or f"{f.get('file')}:{f.get('line')}:{f.get('rule_id')}:{idx}")
        n = seen.get(base, 0)
        seen[base] = n + 1
        yield (base if n == 0 else f"{base}#{n}"), f


def _ingest(sid: str, rdir: Path) -> dict:
    data = json.loads((rdir / "dashboard_upload.json").read_text(encoding="utf-8"))
    findings = data.get("findings") or []
    rows, counts = [], {s: 0 for s in SEVERITIES}
    fixed = []
    for fid, f in _fid_list(findings):
        sev = str(f.get("severity") or "MEDIUM").upper()
        sev = sev if sev in SEVERITIES else "MEDIUM"
        if str(f.get("status") or "").upper() == "FIXED":
            fixed.append(fid)                       # revalidation: no longer found
        else:
            counts[sev] += 1
        rows.append((sid, fid, sev, str(f.get("title") or f.get("rule_id") or ""), str(f.get("file") or ""),
                     int(f.get("line") or 0), str(f.get("rule_id") or ""), str(f.get("engine") or ""),
                     str(f.get("cwe") or ""), json.dumps({k: f.get(k) for k in ("description", "impact",
                                                                             "remediation", "references")},
                                                         default=str)[:20000]))
    libs = []
    sca_path = rdir / "sca_findings.json"
    if sca_path.is_file():
        for p in json.loads(sca_path.read_text(encoding="utf-8")).get("packages", []):
            if not p.get("vulns"):
                continue
            fid = f"lib:{p.get('name')}@{p.get('version')}"
            libs.append((sid, fid, str(p.get("name")), str(p.get("version")), str(p.get("worst") or ""),
                         str(p.get("recommended") or ""), json.dumps([v.get("id") for v in p["vulns"]]),
                         json.dumps(p.get("manifests") or [])))
    conn = connect()
    try:
        conn.executemany("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        conn.executemany("INSERT OR REPLACE INTO triage (scan_id, fid, include, status, note, by, at) "
                         "VALUES (?, ?, 1, 'FIXED', 'revalidation: not found any more', 'scanner', ?)",
                         [(sid, fid, iso(now_utc())) for fid in fixed])
        conn.executemany("INSERT OR REPLACE INTO libraries VALUES (?,?,?,?,?,?,?,?)", libs)
        conn.commit()
    finally:
        conn.close()
    return {"code": len(rows) - len(fixed), "fixed": len(fixed), "libs": len(libs), "by_severity": counts}


def _scan_request(sid: str) -> dict:
    try:
        return json.loads((DATA / "scans" / sid / "request.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def run_one(row) -> None:
    sid = row["id"]
    sdir = DATA / "scans" / sid
    reports = sdir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    run_sql("UPDATE scans SET status = 'RUNNING', started = ? WHERE id = ?", (iso(now_utc()), sid))
    log.info("scan %s started: %s", sid, row["target"])
    try:
        cfg = _scan_config(sdir, reports)
        cmd = [sys.executable, str(APP / "main.py"), "--config", str(cfg), "scan", row["target"], "--no-ai"]
        req = _scan_request(sid)
        if req.get("revalidate"):
            cmd += ["--revalidate", ",".join(req["revalidate"])]
        elif req.get("severities"):
            cmd += ["--severity", ",".join(req["severities"])]
        with open(sdir / "scan.log", "w", encoding="utf-8") as lf:
            rc = subprocess.run(cmd, cwd=str(APP), stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                timeout=SCAN_TIMEOUT_S).returncode
        dirs = sorted(reports.glob("SCAN_*"))
        if not dirs or rc not in (0, 1):
            tail = "\n".join((sdir / "scan.log").read_text(encoding="utf-8", errors="replace").splitlines()[-8:])
            raise RuntimeError(f"the scanner stopped with exit code {rc}. Last lines: {tail[-600:]}")
        rdir = dirs[-1]
        counts = _ingest(sid, rdir)
        run_sql("UPDATE scans SET status = 'DONE', finished = ?, report_dir = ?, counts = ? WHERE id = ?",
                (iso(now_utc()), str(rdir), json.dumps(counts), sid))
        log.info("scan %s done: %s", sid, counts)
    except subprocess.TimeoutExpired:
        run_sql("UPDATE scans SET status = 'FAILED', finished = ?, error = ? WHERE id = ?",
                (iso(now_utc()), f"took longer than {SCAN_TIMEOUT_S // 60} minutes and was stopped", sid))
    except Exception as e:
        log.exception("scan %s failed", sid)
        run_sql("UPDATE scans SET status = 'FAILED', finished = ?, error = ? WHERE id = ?",
                (iso(now_utc()), str(e)[:900], sid))


def worker_loop() -> None:
    last_cleanup = 0.0
    while True:
        try:
            row = q("SELECT * FROM scans WHERE status = 'QUEUED' ORDER BY created LIMIT 1", one=True)
            if row:
                run_one(row)
            else:
                time.sleep(2)
            if time.time() - last_cleanup > 3600:
                last_cleanup = time.time()
                cleanup_uploads()
        except Exception:
            log.exception("worker error")
            time.sleep(5)


def cleanup_uploads() -> None:
    limit = now_utc() - timedelta(days=UPLOAD_KEEP_DAYS)
    for r in q("SELECT id, created FROM uploads WHERE created < ?", (iso(limit),)):
        shutil.rmtree(DATA / "uploads" / r["id"], ignore_errors=True)
        run_sql("DELETE FROM uploads WHERE id = ?", (r["id"],))


def recover_interrupted() -> None:
    run_sql("UPDATE scans SET status = 'FAILED', finished = ?, error = ? WHERE status IN ('QUEUED','RUNNING') "
            "AND id IN (SELECT id FROM scans WHERE status = 'RUNNING')",
            (iso(now_utc()), "the server restarted while this scan was running - please scan again"))


# ───────────────────────────── TLS and start-up ─────────────────────────────

def ensure_tls() -> tuple:
    tls_dir = DATA / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    cert, key = tls_dir / "cert.pem", tls_dir / "key.pem"
    if cert.is_file() and key.is_file():
        return str(cert), str(key)
    if not shutil.which("openssl"):
        raise SystemExit("openssl is not installed - run with --http, or put a certificate in "
                         f"{tls_dir}/cert.pem and key.pem")
    host = os.uname().nodename if hasattr(os, "uname") else "secscanner"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
                        "-subj", f"/CN={host}", "-keyout", str(key), "-out", str(cert)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("could not create the certificate: " + (r.stderr or r.stdout)[-300:])
    os.chmod(key, 0o600)
    return str(cert), str(key)


def cmd_init(args) -> int:
    init_db()
    if q("SELECT COUNT(*) AS n FROM users", one=True)["n"]:
        print("A user already exists. Use 'passwd <user>' to change a password.")
        return 1
    username = args.user or input("Admin username [admin]: ").strip() or "admin"
    pw = os.environ.get("SECSCANNER_WEB_PASSWORD") or getpass.getpass("Admin password: ")
    if pw != os.environ.get("SECSCANNER_WEB_PASSWORD") and getpass.getpass("Repeat password: ") != pw:
        print("The passwords do not match.")
        return 1
    problem = valid_password(pw)
    if problem:
        print("Password rejected: " + problem)
        return 1
    run_sql("INSERT INTO users (username, pw_hash, role, active, created) VALUES (?, ?, 'admin', 1, ?)",
            (username, hash_password(pw), iso(now_utc())))
    audit("setup", "admin_created", username)
    print(f"Admin '{username}' created. Start the portal with:  python3 {WEBAPP / 'server.py'} serve")
    return 0


def cmd_ensure_admin(args) -> int:
    """Create the first admin when there is none. Interactive when a terminal is attached, otherwise a random
    password is generated and printed once. Does nothing when users exist."""
    init_db()
    if q("SELECT COUNT(*) AS n FROM users", one=True)["n"]:
        print("Portal users already exist - nothing to do.")
        return 0
    username = args.user or "admin"
    pw = os.environ.get("SECSCANNER_WEB_PASSWORD", "")
    if not pw and sys.stdin.isatty():
        print(f"Create the portal admin '{username}'. Password: 10+ characters, upper + lower case and a digit.")
        for _ in range(3):
            a, b = getpass.getpass("Admin password: "), getpass.getpass("Repeat password: ")
            problem = valid_password(a) or ("the passwords do not match" if a != b else "")
            if not problem:
                pw = a
                break
            print("  " + problem)
    generated = False
    if not pw:
        pw = "Bah-" + secrets.token_urlsafe(9) + "9a"
        generated = True
    problem = valid_password(pw)
    if problem:
        print("Password rejected: " + problem)
        return 1
    run_sql("INSERT INTO users (username, pw_hash, role, active, created) VALUES (?, ?, 'admin', 1, ?)",
            (username, hash_password(pw), iso(now_utc())))
    audit("setup", "admin_created", username)
    if generated:
        print(f"Portal admin created:  user {username}   password {pw}")
        print("Write it down now and change it after the first login (Users page).")
    else:
        print(f"Portal admin '{username}' created.")
    return 0


def cmd_passwd(args) -> int:
    init_db()
    row = q("SELECT id FROM users WHERE username = ?", (args.user,), one=True)
    if not row:
        print("no such user")
        return 1
    pw = os.environ.get("SECSCANNER_WEB_PASSWORD") or getpass.getpass("New password: ")
    problem = valid_password(pw)
    if problem:
        print("Password rejected: " + problem)
        return 1
    run_sql("UPDATE users SET pw_hash = ? WHERE id = ?", (hash_password(pw), row["id"]))
    run_sql("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
    audit("setup", "password_reset", args.user)
    print("password changed")
    return 0


class PortalServer(http.server.ThreadingHTTPServer):
    """TLS handshake runs in the connection's own thread. Wrapping the listening socket instead makes accept()
    do the handshake in the main thread, so one idle browser connection (preconnect, certificate warning page)
    froze the whole portal - uploads hung at "Uploading..."."""
    ssl_ctx = None
    request_queue_size = 64

    def finish_request(self, request, client_address):
        if self.ssl_ctx is None:
            request.settimeout(300)
            return super().finish_request(request, client_address)
        try:
            request.settimeout(30)
            tls = self.ssl_ctx.wrap_socket(request, server_side=True)
        except (OSError, ValueError):
            return                                     # bad / abandoned handshake: drop only this connection
        try:
            tls.settimeout(300)
            super().finish_request(tls, client_address)
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def handle_error(self, request, client_address):
        log.debug("connection error from %s", client_address, exc_info=True)


def cmd_serve(args) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    init_db()
    recover_interrupted()
    if not q("SELECT COUNT(*) AS n FROM users", one=True)["n"]:
        print(f"No user yet. Create the admin first:  python3 {WEBAPP / 'server.py'} init")
        return 1
    threading.Thread(target=worker_loop, name="scan-worker", daemon=True).start()
    srv = PortalServer((args.host, args.port), Handler)
    srv.daemon_threads = True
    if not args.http and not (DATA / "tls" / "cert.pem").is_file() and not shutil.which("openssl"):
        print("WARNING: openssl is not installed, so no HTTPS certificate can be created - starting with plain http. "
              f"Put a certificate in {DATA / 'tls'}/cert.pem and key.pem to use https.")
        args.http = True
    if not args.http:
        cert, key = ensure_tls()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.ssl_ctx = ctx                  # handshake per connection in its own thread (see PortalServer)
        Handler.tls = True
        scheme = "https"
    else:
        scheme = "http"
    print(f"Source Code Review Tool running at {scheme}://{args.host}:{args.port}  (Ctrl+C to stop)")
    print(f"Data folder: {DATA}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("stopped")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="SecScanner web portal")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="start the portal")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=8443)
    s.add_argument("--http", action="store_true", help="plain http instead of https")
    i = sub.add_parser("init", help="create the first admin user")
    i.add_argument("--user", default="")
    pw = sub.add_parser("passwd", help="set a new password for a user")
    pw.add_argument("user")
    ea = sub.add_parser("ensure-admin", help="create the first admin if there is no user yet")
    ea.add_argument("--user", default="admin")
    args = p.parse_args(argv)
    if args.cmd == "ensure-admin":
        return cmd_ensure_admin(args)
    if args.cmd == "serve":
        return cmd_serve(args)
    if args.cmd == "init":
        return cmd_init(args)
    return cmd_passwd(args)


if __name__ == "__main__":
    sys.exit(main())
