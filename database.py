import os
import re
import json
import hashlib
import sqlite3
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

_STR_LIT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')
_FLAG_LINE = re.compile(r"^>>>\s*\d+ \| ?(.*)$", re.M)


def code_anchor(finding: Dict) -> str:
    """Flagged line without string literals / whitespace: survives line shifts, but tells two sites apart."""
    m = _FLAG_LINE.search(str(finding.get("evidence") or ""))
    code = re.sub(r"\s+", "", _STR_LIT.sub('""', m.group(1))) if m else ""
    return code or f"L{finding.get('line', 0)}"


_CACHE_PATH_RE = re.compile(r"/(?:unpacked|decompiled)/[0-9a-f]{12,40}/")


def portable_path(finding: Dict) -> str:
    """The file's path INSIDE the project, used for the finding id. Independent of where the project was unpacked
    (portal upload folder, cache folder) and of the archive's own file name (Payments.zip vs Payments_v2.zip), so a
    finding keeps its id in the next version of the code - which is what revalidation by id needs."""
    if finding.get("id_path"):
        return str(finding["id_path"])
    rel = str(finding.get('relative_path') or '').replace("\\", "/")
    if rel and not rel.startswith("/") and not rel.startswith("../") and not re.match(r"^[A-Za-z]:/", rel):
        if "!/" in rel:
            rel = rel.split("!/", 1)[1]                # 'App.zip!/src/A.java' -> 'src/A.java'
        return rel.lstrip("./")
    path = str(finding.get('absolute_path') or rel).replace("\\", "/")
    m = _CACHE_PATH_RE.search(path)
    return path[m.end():].split("/", 1)[-1] if m else path


class DatabaseManager:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._init_db()

    def _get_conn(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = self._get_conn()
        cursor = conn.cursor()
        cursor.executescript("""
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_name TEXT,
                project_path TEXT UNIQUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT UNIQUE,
                project_id INTEGER,
                started_at TIMESTAMP,
                completed_at TIMESTAMP,
                status TEXT,
                scanner_version TEXT,
                config_hash TEXT,
                model_name TEXT,
                files_scanned INTEGER,
                finding_count INTEGER,
                FOREIGN KEY (project_id) REFERENCES projects(id)
            );
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER,
                relative_path TEXT,
                absolute_path TEXT,
                language TEXT,
                sha256 TEXT,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                UNIQUE(project_id, relative_path)
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT UNIQUE,
                project_id INTEGER,
                stable_id TEXT,
                version_hash TEXT,
                title TEXT,
                vulnerability_name TEXT,
                severity TEXT,
                confidence TEXT,
                language TEXT,
                relative_path TEXT,
                absolute_path TEXT,
                line INTEGER,
                column INTEGER,
                tool TEXT,
                rule_id TEXT,
                cwe TEXT,
                owasp TEXT,
                description TEXT,
                evidence TEXT,
                source TEXT,
                sink TEXT,
                sanitization TEXT,
                ai_verdict TEXT,
                ai_confidence TEXT,
                ai_reason TEXT,
                ai_remediation TEXT,
                status TEXT,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                resolved_at TIMESTAMP,
                scan_id TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id)
            );
            CREATE TABLE IF NOT EXISTS finding_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT,
                scan_id TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                event_type TEXT,
                old_status TEXT,
                new_status TEXT,
                old_hash TEXT,
                new_hash TEXT,
                details TEXT
            );
            CREATE TABLE IF NOT EXISTS validations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                validation_type TEXT,
                old_code TEXT,
                new_code TEXT,
                old_hash TEXT,
                new_hash TEXT,
                result TEXT,
                confidence TEXT,
                reason TEXT
            );
        """)
        conn.commit()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            cursor.executescript("""
                CREATE INDEX IF NOT EXISTS ix_findings_proj_stable ON findings(project_id, stable_id);
                CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS ix_history_scan ON finding_history(scan_id);
                CREATE INDEX IF NOT EXISTS ix_history_finding ON finding_history(finding_id);
            """)
            conn.commit()
        except Exception:
            pass

        # Add columns that older DBs are missing (migration for existing DBs)
        try:
            cursor.execute("PRAGMA table_info(findings)")
            cols = [r[1] for r in cursor.fetchall()]
            for col in ("scan_id", "vulnerability_name"):
                if col not in cols:
                    cursor.execute(f"ALTER TABLE findings ADD COLUMN {col} TEXT")
            conn.commit()
        except Exception:
            pass

        conn.close()

    # ────────────────────────────────────────────────────
    # PROJECTS
    # ────────────────────────────────────────────────────

    def get_or_create_project(self, path: str) -> int:
        conn = self._get_conn()
        cursor = conn.cursor()
        p = Path(path).resolve()
        if p.is_file():
            p = p.parent
        abs_path = str(p)
        cursor.execute("SELECT id FROM projects WHERE project_path = ?", (abs_path,))
        row = cursor.fetchone()
        if row:
            proj_id = row['id']
            cursor.execute("UPDATE projects SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", (proj_id,))
        else:
            cursor.execute(
                "INSERT INTO projects (project_name, project_path) VALUES (?, ?)",
                (Path(abs_path).name, abs_path)
            )
            proj_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return proj_id

    # ────────────────────────────────────────────────────
    # SCANS
    # ────────────────────────────────────────────────────

    def create_scan(self, project_id: int, model_name: str, config_hash: str) -> str:
        conn = self._get_conn()
        cursor = conn.cursor()
        scan_id = f"SCAN-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        cursor.execute("""
            INSERT INTO scans (scan_id, project_id, started_at, status, model_name, config_hash, files_scanned, finding_count)
            VALUES (?, ?, CURRENT_TIMESTAMP, 'RUNNING', ?, ?, 0, 0)
        """, (scan_id, project_id, model_name, config_hash))
        conn.commit()
        conn.close()
        return scan_id

    # ────────────────────────────────────────────────────
    # FINDINGS
    # ────────────────────────────────────────────────────

    def upsert_finding(self, finding: Dict, project_id: int, scan_id: str, conn=None) -> str:
        """Pass an open `conn` to batch many upserts in one transaction (the caller commits)."""
        own = conn is None
        if own:
            conn = self._get_conn()
        cursor = conn.cursor()

        clean_evidence = re.sub(
            r'^\s*(?:>>>|\s*\d+\s*\|)\s*', '',
            str(finding.get('evidence', '')),
            flags=re.MULTILINE
        )
        clean_evidence = "".join(clean_evidence.split())

        # path + rule + code of the flagged line (+ occurrence index for identical lines): two hits of the same
        # rule in one file get two ids, and the id survives code moving up or down the file
        # Files taken out of an archive / jar live in a cache folder named after the archive's hash: that path
        # changes with every new version of the archive. Their identity is the display path
        # ('App.zip!/lib/x.jar!/com/a/B.java'), so "new / still present / fixed" works across versions.
        id_path = portable_path(finding)
        stable_id = hashlib.sha256(
            f"{id_path}:{finding['rule_id']}:"
            f"{code_anchor(finding)}:{int(finding.get('occurrence') or 0)}".encode()
        ).hexdigest()[:16]
        version_hash = hashlib.sha256(f"{stable_id}:{clean_evidence}".encode()).hexdigest()
        finding_id = f"FIND-{stable_id.upper()}"

        cursor.execute(
            "SELECT id, status, version_hash FROM findings WHERE stable_id = ? AND project_id = ?",
            (stable_id, project_id)
        )
        existing = cursor.fetchone()

        now = datetime.now().isoformat()

        if existing:
            old_status = existing['status'] or 'NEW'
            old_hash = existing['version_hash']
            if old_hash == version_hash:
                event_type = 'UNCHANGED'
                new_status = old_status
                if old_status == 'POTENTIALLY_FIXED':       # it was not seen last time, now it is back
                    event_type, new_status = 'REAPPEARED', 'OPEN'
                elif old_status == 'RESOLVED':              # marked fixed, but the scanner still finds it
                    event_type, new_status = 'REGRESSION', 'REGRESSION'
                # the display path is refreshed too (e.g. 'Archive.zip!/src/File.esql' instead of a temp folder)
                cursor.execute("UPDATE findings SET last_seen = ?, scan_id = ?, status = ?, "
                               "vulnerability_name = COALESCE(NULLIF(?, ''), vulnerability_name), "
                               "relative_path = ?, absolute_path = ? WHERE id = ?",
                               (now, scan_id, new_status, finding.get('vulnerability_name') or '',
                                finding['relative_path'], finding['absolute_path'], existing['id']))
            else:
                event_type = 'CHANGED'
                new_status = {'NEW': 'OPEN', 'OPEN': 'OPEN', 'POTENTIALLY_FIXED': 'OPEN',
                              'RESOLVED': 'REGRESSION'}.get(old_status, old_status)
                cursor.execute("""
                    UPDATE findings SET version_hash=?, vulnerability_name=COALESCE(NULLIF(?, ''), vulnerability_name), severity=?, confidence=?, relative_path=?, absolute_path=?,
                    line=?, column=?, tool=?, rule_id=?, cwe=?, owasp=?, description=?, evidence=?,
                    ai_verdict=?, ai_confidence=?, ai_reason=?, ai_remediation=?, status=?, last_seen=?, scan_id=?
                    WHERE id=?
                """, (
                    version_hash, finding.get('vulnerability_name') or '', finding['severity'], finding.get('confidence', 'MEDIUM'),
                    finding['relative_path'], finding['absolute_path'], finding['line'],
                    finding.get('column', 0), finding['tool'], finding['rule_id'],
                    str(finding.get('cwe', 'Unknown')), str(finding.get('owasp', 'Unknown')),
                    finding.get('description', ''), finding.get('evidence', ''),
                    finding.get('ai_verdict', 'NEEDS_REVIEW'),
                    finding.get('ai_confidence', 'LOW'), finding.get('ai_reason', ''),
                    finding.get('ai_remediation', ''), new_status, now, scan_id, existing['id']
                ))
        else:
            event_type = 'NEW'
            new_status = 'NEW'
            cursor.execute("""
                INSERT OR REPLACE INTO findings (
                    finding_id, project_id, stable_id, version_hash, title, vulnerability_name, severity, confidence,
                    language, relative_path, absolute_path, line, column, tool, rule_id, cwe, owasp,
                    description, evidence, source, sink, sanitization, ai_verdict, ai_confidence,
                    ai_reason, ai_remediation, status, first_seen, last_seen, scan_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding_id, project_id, stable_id, version_hash,
                finding.get('message', 'Security Finding'), finding.get('vulnerability_name') or '', finding['severity'],
                finding.get('confidence', 'MEDIUM'), finding.get('language', 'unknown'),
                finding['relative_path'], finding['absolute_path'], finding['line'],
                finding.get('column', 0), finding['tool'], finding['rule_id'],
                str(finding.get('cwe', 'Unknown')), str(finding.get('owasp', 'Unknown')),
                finding.get('message', ''), finding.get('evidence', ''),
                finding.get('source', 'Unknown'), finding.get('sink', 'Unknown'),
                finding.get('sanitization', 'None'),
                finding.get('ai_verdict', 'NEEDS_REVIEW'),
                finding.get('ai_confidence', 'LOW'),
                finding.get('ai_reason', ''), finding.get('ai_remediation', ''),
                new_status, now, now, scan_id
            ))

        cursor.execute("""
            INSERT INTO finding_history (finding_id, scan_id, event_type, old_status, new_status, old_hash, new_hash, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            finding_id, scan_id, event_type,
            existing['status'] if existing else None, new_status,
            existing['version_hash'] if existing else None,
            version_hash, finding.get('message', '')
        ))

        if own:
            conn.commit()
            conn.close()
        return finding_id

    # ────────────────────────────────────────────────────
    # FIXED-FINDING TRACKING
    # ────────────────────────────────────────────────────
    UNSEEN_TOOLS = {"semgrep": "semgrep", "gitleaks": "gitleaks", "trivy": "trivy", "hadolint": "hadolint"}

    def mark_unseen(self, project_id: int, scan_id: str, ok_scanners: set,
                    severities: Optional[List[str]] = None) -> Dict[str, int]:
        """After a scan: open findings that this scan did NOT report.

        First time unseen  -> POTENTIALLY_FIXED   (fix looks done, waiting for a second clean scan or `validate`)
        Second time unseen -> RESOLVED
        Only findings of scanners that finished OK in this scan are touched (a crashed Semgrep must never
        'fix' everything), and only severities this scan reported (a filter change is not a fix).
        """
        tools = [t for t, name in self.UNSEEN_TOOLS.items() if name in ok_scanners]
        out = {"potentially_fixed": 0, "resolved": 0}
        if not tools:
            return out
        conn = self._get_conn()
        cur = conn.cursor()
        q = ",".join("?" * len(tools))
        sevs = [str(s).upper() for s in (severities or [])]
        sev_sql = f" AND UPPER(severity) IN ({','.join('?' * len(sevs))})" if sevs else ""
        cur.execute(f"""SELECT id, finding_id, status FROM findings
                        WHERE project_id = ? AND COALESCE(scan_id, '') != ? AND tool IN ({q})
                        AND status IN ('NEW','OPEN','CONFIRMED','NOT_FIXED','PARTIALLY_FIXED','REGRESSION','POTENTIALLY_FIXED')"""
                    + sev_sql, (project_id, scan_id, *tools, *sevs))
        for row in cur.fetchall():
            if row["status"] == "POTENTIALLY_FIXED":
                new, event = "RESOLVED", "AUTO_RESOLVED"
                cur.execute("UPDATE findings SET status=?, resolved_at=CURRENT_TIMESTAMP WHERE id=?", (new, row["id"]))
                out["resolved"] += 1
            else:
                new, event = "POTENTIALLY_FIXED", "NOT_SEEN"
                cur.execute("UPDATE findings SET status=? WHERE id=?", (new, row["id"]))
                out["potentially_fixed"] += 1
            cur.execute("INSERT INTO finding_history (finding_id, scan_id, event_type, old_status, new_status, details) "
                        "VALUES (?,?,?,?,?,?)",
                        (row["finding_id"], scan_id, event, row["status"], new, "Not reported by this scan"))
        conn.commit()
        conn.close()
        return out

    def scan_delta(self, scan_id: str) -> Dict[str, int]:
        """What changed in this scan: new / unchanged / changed / reappeared / not seen (fixed) / regressions."""
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("SELECT event_type, COUNT(*) AS n FROM finding_history WHERE scan_id = ? GROUP BY event_type", (scan_id,))
        raw = {r["event_type"]: r["n"] for r in cur.fetchall()}
        conn.close()
        return {"new": raw.get("NEW", 0), "persisting": raw.get("UNCHANGED", 0) + raw.get("CHANGED", 0),
                "reappeared": raw.get("REAPPEARED", 0), "regression": raw.get("REGRESSION", 0),
                "potentially_fixed": raw.get("NOT_SEEN", 0), "resolved": raw.get("AUTO_RESOLVED", 0)}

    def latest_validations(self, finding_ids: List[str]) -> Dict[str, Dict]:
        """Most recent validation row per finding (used by `validate` to resume without redoing work)."""
        if not finding_ids:
            return {}
        conn = self._get_conn()
        cur = conn.cursor()
        out: Dict[str, Dict] = {}
        for i in range(0, len(finding_ids), 500):
            chunk = finding_ids[i:i + 500]
            cur.execute(f"SELECT * FROM validations WHERE finding_id IN ({','.join('?' * len(chunk))}) ORDER BY id", tuple(chunk))
            for r in cur.fetchall():
                out[r["finding_id"]] = dict(r)
        conn.close()
        return out

    def get_findings_for_validation(self, finding_ids=None, finding_id=None, file_path=None):
        conn = self._get_conn()
        cursor = conn.cursor()
        ACTIVE_STATUSES = ('NEW', 'OPEN', 'POTENTIALLY_FIXED', 'CONFIRMED',
                          'NOT_FIXED', 'PARTIALLY_FIXED', 'REGRESSION')
        placeholders = ','.join(['?'] * len(ACTIVE_STATUSES))

        if finding_ids:
            qmarks = ','.join(['?'] * len(finding_ids))
            cursor.execute(f"SELECT * FROM findings WHERE finding_id IN ({qmarks})", tuple(finding_ids))
        elif finding_id:
            cursor.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,))
        elif file_path:
            abs_path = str(Path(file_path).resolve())
            rel_path = str(Path(file_path))
            cursor.execute(f"""
                SELECT * FROM findings
                WHERE (absolute_path = ? OR relative_path = ? OR absolute_path LIKE ?)
                AND status IN ({placeholders})
            """, (abs_path, rel_path, f"%{rel_path}%", *ACTIVE_STATUSES))
        else:
            cursor.execute(f"SELECT * FROM findings WHERE status IN ({placeholders})", ACTIVE_STATUSES)

        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return results

    def record_validation(self, finding_id: str, validation_data: Dict):
        conn = self._get_conn()
        cursor = conn.cursor()

        def _to_str(val):
            if val is None: return ""
            if isinstance(val, str): return val
            if isinstance(val, (list, tuple, set)): return "\n".join(str(v) for v in val)
            if isinstance(val, dict): return json.dumps(val, default=str)
            return str(val)

        cursor.execute("""
            INSERT INTO validations (
                finding_id, validation_type, old_code, new_code,
                old_hash, new_hash, result, confidence, reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            _to_str(finding_id), 'REVALIDATION',
            _to_str(validation_data.get('old_code')),
            _to_str(validation_data.get('new_code')),
            _to_str(validation_data.get('old_hash')),
            _to_str(validation_data.get('new_hash')),
            _to_str(validation_data.get('result')),
            _to_str(validation_data.get('confidence')),
            _to_str(validation_data.get('reason'))
        ))

        new_status = validation_data.get('result')
        if new_status == 'FIXED':
            cursor.execute("UPDATE findings SET status = 'RESOLVED', resolved_at = CURRENT_TIMESTAMP WHERE finding_id = ?", (finding_id,))
        elif new_status in ['PARTIALLY_FIXED', 'NOT_FIXED', 'REGRESSION']:
            cursor.execute("UPDATE findings SET status = ? WHERE finding_id = ?", (new_status, finding_id))

        cursor.execute("INSERT INTO finding_history (finding_id, scan_id, event_type, old_status, new_status, details) "
                       "VALUES (?, '', 'VALIDATED', NULL, ?, ?)",
                       (finding_id, str(new_status), _to_str(validation_data.get('reason'))[:500]))
        conn.commit()
        conn.close()

    # ────────────────────────────────────────────────────
    # REPORTS
    # ────────────────────────────────────────────────────

    def find_by_id(self, ident: str) -> Optional[Dict]:
        """Latest stored finding whose id is `ident` (FIND-... , case-insensitive, also a unique prefix of 8+ chars)."""
        key = ident.strip().upper()
        if not key.startswith("FIND-"):
            key = "FIND-" + key
        if len(key) < 13:
            return None
        conn = self._get_conn()
        try:
            rows = conn.execute("SELECT * FROM findings WHERE finding_id LIKE ? ORDER BY last_seen DESC LIMIT 2",
                                (key + "%",)).fetchall()
        except sqlite3.OperationalError:
            rows = conn.execute("SELECT * FROM findings WHERE finding_id LIKE ? LIMIT 2", (key + "%",)).fetchall()
        finally:
            conn.close()
        exact = [r for r in rows if str(r["finding_id"]).upper() == key]
        if exact:
            return dict(exact[0])
        return dict(rows[0]) if len(rows) == 1 else None

    def get_scan_data(self, scan_id: str, severity_filter: List[str] = None) -> Dict:
        """
        Fetch scan data.
        If severity_filter given, only findings with those severities are returned.
        IMPORTANT: Uses scan_id column so only THIS scan's findings are returned.
        """
        conn = self._get_conn()
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
        scan_row = cursor.fetchone()
        scan = dict(scan_row) if scan_row else {}

        # Try to fetch by scan_id column first (preferred — new DBs)
        try:
            cursor.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
            findings = [dict(row) for row in cursor.fetchall()]
        except sqlite3.OperationalError:
            findings = []

        # Fallback for old DBs without scan_id: use project_id
        if not findings:
            cursor.execute(
                "SELECT * FROM findings WHERE project_id = (SELECT project_id FROM scans WHERE scan_id = ?)",
                (scan_id,)
            )
            findings = [dict(row) for row in cursor.fetchall()]

        # Apply severity filter at DB level
        if severity_filter:
            allowed = {str(s).upper() for s in severity_filter}
            findings = [f for f in findings if str(f.get("severity", "")).upper() in allowed]

        # only this scan's events (the full project history grew findings.json on every scan and nothing read it)
        cursor.execute("SELECT * FROM finding_history WHERE scan_id = ?", (scan_id,))
        history = [dict(row) for row in cursor.fetchall()]

        cursor.execute("SELECT project_path FROM projects WHERE id = ?", (scan.get('project_id'),))
        proj_row = cursor.fetchone()

        conn.close()

        return {
            "scan_info": {
                **scan,
                "project_path": proj_row['project_path'] if proj_row else "Unknown"
            },
            "findings": findings,
            "history": history,
            "stats": {
                "total": len(findings),
                "critical": sum(1 for f in findings if f['severity'] == 'CRITICAL'),
                "high": sum(1 for f in findings if f['severity'] == 'HIGH'),
                "medium": sum(1 for f in findings if f['severity'] == 'MEDIUM'),
                "low": sum(1 for f in findings if f['severity'] == 'LOW'),
                "info": sum(1 for f in findings if f['severity'] == 'INFO'),
                "true_positives": sum(1 for f in findings if f.get('ai_verdict') == 'TRUE_POSITIVE'),
                "false_positives": sum(1 for f in findings if f.get('ai_verdict') == 'FALSE_POSITIVE'),
                "resolved": sum(1 for f in findings if f.get('status') == 'RESOLVED'),
            }
        }
