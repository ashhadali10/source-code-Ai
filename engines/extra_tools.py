"""Open-source scanners for the smaller file types, bundled for offline use:

  Bandit 1.9 (PyCQA, Apache-2.0)        .py           - Python security issues (shell=True, pickle, yaml.load ...)
  gixy-ng 0.2 (Apache-2.0)              nginx configs - SSRF, alias traversal, weak TLS, origin regex, ...
  ShellCheck 0.11 (GPL-3.0, own binary) .sh / .bash   - only the findings that matter for security

Bandit and gixy are pure Python in tools/pylib (run with the scanner's own Python), ShellCheck is tools/bin/shellcheck.
Each engine has run() -> findings, plus ok / error like the other engines.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent.parent
PYLIB = APP_DIR / "tools" / "pylib"


def _py_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(PYLIB)] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _has_module(name: str) -> bool:
    return (PYLIB / name).is_dir() or bool(shutil.which(name))


def _rel(p: Path, target: str) -> str:
    try:
        return str(Path(p).resolve().relative_to(Path(target).resolve()))
    except ValueError:
        return str(p)


def is_nginx_conf(path: Path) -> bool:
    name = path.name.lower()
    if name in ("nginx.conf", "default.conf") or name.endswith(".nginx") or name.endswith(".nginx.conf"):
        return True
    if not name.endswith(".conf") and "nginx" not in str(path.parent).lower():
        return False
    if not name.endswith((".conf", ".template", ".tmpl")):
        return False
    try:
        head = path.read_text(encoding="utf-8", errors="ignore")[:20000]
    except OSError:
        return False
    return bool(re.search(r"^\s*(server|location|upstream|http)\b[^;{]*\{", head, re.M)) and \
        bool(re.search(r"\b(listen|proxy_pass|root|server_name|location)\b", head))


def is_shell_script(path: Path) -> bool:
    if path.suffix.lower() in (".sh", ".bash", ".ksh"):
        return True
    if path.suffix:
        return False
    try:
        with open(path, "rb") as fh:
            first = fh.readline(200)
    except OSError:
        return False
    return bool(re.match(rb"#!\s*/\S*(/env\s+)?(ba|k|da|z)?sh\b", first))


class _Base:
    tool = ""

    def __init__(self, files: List[Path], target: str, timeout: int = 900):
        self.files = [Path(f) for f in files]
        self.target = target
        self.timeout = timeout
        self.ok = True
        self.error = ""

    def _finding(self, path, line, rule, title, severity, message, cwe="Unknown", confidence="MEDIUM",
                 language="", evidence=""):
        return {"tool": self.tool, "rule_id": f"{self.tool}.{rule}", "vulnerability_name": title,
                "severity": severity, "confidence": confidence, "relative_path": _rel(path, self.target),
                "absolute_path": str(Path(path).resolve()), "line": int(line or 0), "column": 0,
                "message": message, "cwe": cwe, "owasp": "Unknown", "language": language, "evidence": evidence[:300]}


# ───────────────────────────── Bandit ─────────────────────────────

class BanditEngine(_Base):
    tool = "bandit"
    # B4xx = "a risky module is imported" (pickle, subprocess ...): the real use is reported by B3xx / B6xx
    SKIP = {"B101", "B404", "B403", "B401", "B402", "B405", "B406", "B407", "B408", "B409", "B410", "B411",
            "B412", "B413", "B415"}

    def run(self) -> List[Dict]:
        if not self.files:
            return []
        if not _has_module("bandit"):
            self.ok, self.error = False, "Bandit is not installed (tools/pylib) - .py files not checked"
            return []
        out: List[Dict] = []
        for i in range(0, len(self.files), 400):
            chunk = self.files[i:i + 400]
            with tempfile.TemporaryDirectory(prefix="secscan_bandit_") as tmp:
                report = Path(tmp) / "bandit.json"
                cmd = [sys.executable, "-m", "bandit", "-q", "-f", "json", "-o", str(report)] + [str(f) for f in chunk]
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, env=_py_env(),
                                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
                except (subprocess.TimeoutExpired, OSError) as e:
                    self.ok, self.error = False, f"Bandit did not finish: {e}"
                    return out
                if r.returncode not in (0, 1) or not report.is_file():
                    self.ok, self.error = False, "Bandit failed: " + (r.stderr or r.stdout).strip()[-200:]
                    return out
                data = json.loads(report.read_text(encoding="utf-8") or "{}")
            for res in data.get("results") or []:
                tid = str(res.get("test_id", ""))
                sev, conf = str(res.get("issue_severity", "LOW")).upper(), str(res.get("issue_confidence", "LOW")).upper()
                if tid in self.SKIP or (conf == "LOW" and sev != "HIGH"):
                    continue
                cwe = (res.get("issue_cwe") or {}).get("id")
                out.append(self._finding(res.get("filename"), res.get("line_number"), tid.lower() + "-" +
                                         str(res.get("test_name", "")).replace("_", "-"),
                                         str(res.get("issue_text", tid)).split(".")[0][:90], sev,
                                         str(res.get("issue_text", "")) + f" (Bandit {tid}: {res.get('more_info', '')})",
                                         cwe=f"CWE-{cwe}" if cwe else "Unknown", confidence=conf, language="python",
                                         evidence=str(res.get("code", ""))))
        logger.info(f"Bandit: {len(out)} finding(s) in {len(self.files)} Python file(s)")
        return out


# ───────────────────────────── gixy (nginx) ─────────────────────────────

class GixyEngine(_Base):
    tool = "gixy"
    SEVERITY = {"if_is_evil": "LOW", "version_disclosure": "LOW", "add_header_redefinition": "LOW",
                "add_header_multiline": "LOW", "proxy_pass_normalized": "MEDIUM", "low_keepalive_requests": "LOW",
                "worker_rlimit_nofile_vs_connections": "INFO", "error_log_off": "LOW", "resolver_external": "LOW"}
    CWE = {"ssrf": "CWE-918", "alias_traversal": "CWE-22", "weak_ssl_tls": "CWE-327", "origins": "CWE-942",
           "host_spoofing": "CWE-644", "http_splitting": "CWE-113", "valid_referers": "CWE-346",
           "version_disclosure": "CWE-200", "add_header_redefinition": "CWE-693", "proxy_pass_normalized": "CWE-22",
           "regex_redos": "CWE-1333", "default_server_flag": "CWE-16", "allow_without_deny": "CWE-284",
           "hash_without_default": "CWE-16", "unanchored_regex": "CWE-185", "invalid_regex": "CWE-185",
           "add_header_content_type": "CWE-16", "return_bypasses_allow_deny": "CWE-284"}

    def run(self) -> List[Dict]:
        if not self.files:
            return []
        if not _has_module("gixy"):
            self.ok, self.error = False, "gixy is not installed (tools/pylib) - nginx configs not checked"
            return []
        out: List[Dict] = []
        code = "import sys; from gixy.cli.main import main; sys.argv = ['gixy'] + sys.argv[1:]; main()"
        for f in self.files:
            try:
                r = subprocess.run([sys.executable, "-c", code, "-f", "json", str(f)], capture_output=True, text=True,
                                   timeout=120, env=_py_env(), stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
            except (subprocess.TimeoutExpired, OSError) as e:
                self.error = f"gixy did not finish on {f.name}: {e}"
                continue
            text = (r.stdout or "").strip()
            start = text.find("[")
            try:
                items = json.loads(text[start:]) if start >= 0 else []
            except ValueError:
                self.error = f"gixy output for {f.name} was not readable"
                continue
            for it in items:
                plugin = str(it.get("plugin", "nginx"))
                sev = self.SEVERITY.get(plugin, str(it.get("severity", "MEDIUM")).upper())
                sev = sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "MEDIUM"
                msg = " ".join(x for x in (str(it.get("summary", "")), str(it.get("description", "")),
                                           str(it.get("reason", "")), f"See {it.get('reference', '')}") if x)
                out.append(self._finding(it.get("path") or f, it.get("line"), plugin.replace("_", "-"),
                                         str(it.get("summary", plugin))[:90], sev, msg, cwe=self.CWE.get(plugin, "Unknown"),
                                         language="nginx", evidence=str(it.get("config", "")).strip()))
        logger.info(f"gixy: {len(out)} finding(s) in {len(self.files)} nginx config(s)")
        return out


# ───────────────────────────── ShellCheck ─────────────────────────────

class ShellCheckEngine(_Base):
    tool = "shellcheck"
    DANGEROUS = re.compile(r"\b(eval|rm|ssh|scp|rsync|exec|xargs|mysql|psql|sqlplus|chmod|chown|curl|wget|kill|"
                           r"sh\s+-c|bash\s+-c|sudo|docker|kubectl|find)\b")
    KEEP = {2115: ("HIGH", "CWE-73", "rm -rf with a variable that may be empty deletes from /"),
            2029: ("MEDIUM", "CWE-78", "Variable expanded on the client side of ssh"),
            2087: ("MEDIUM", "CWE-78", "Unquoted heredoc sent to ssh is expanded locally"),
            2294: ("MEDIUM", "CWE-95", "eval of an array negates quoting")}

    def run(self) -> List[Dict]:
        if not self.files:
            return []
        exe = shutil.which("shellcheck") or str(APP_DIR / "tools" / "bin" / "shellcheck")
        if not Path(exe).is_file():
            self.ok, self.error = False, "ShellCheck is not installed (tools/bin) - .sh files not checked"
            return []
        out: List[Dict] = []
        for i in range(0, len(self.files), 200):
            chunk = self.files[i:i + 200]
            try:
                r = subprocess.run([exe, "-f", "json1", "-S", "warning", "-s", "bash"] + [str(f) for f in chunk],
                                   capture_output=True, text=True, timeout=self.timeout, stdin=subprocess.DEVNULL,
                                   encoding="utf-8", errors="replace")
                data = json.loads(r.stdout or "{}")
            except (subprocess.TimeoutExpired, OSError, ValueError) as e:
                self.ok, self.error = False, f"ShellCheck did not finish: {e}"
                return out
            for c in data.get("comments") or []:
                code, path, line = int(c.get("code", 0)), c.get("file"), int(c.get("line", 0))
                if code in self.KEEP:
                    sev, cwe, title = self.KEEP[code]
                elif code in (2086, 2046):           # unquoted expansion: only where it reaches a dangerous command
                    try:
                        src = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()[line - 1]
                    except (OSError, IndexError):
                        continue
                    if not self.DANGEROUS.search(src):
                        continue
                    sev, cwe, title = "MEDIUM", "CWE-78", "Unquoted variable in a dangerous command (injection / globbing)"
                else:
                    continue
                out.append(self._finding(path, line, f"sc{code}", title, sev,
                                         f"{title}. ShellCheck SC{code}: {c.get('message', '')}", cwe=cwe, language="shell"))
        logger.info(f"ShellCheck: {len(out)} security finding(s) in {len(self.files)} shell script(s)")
        return out
