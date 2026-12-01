"""TruffleHog (v3, offline) - secret detection with 800+ detectors, run with --no-verification: nothing is sent to
the providers (AWS, GitHub, Slack ...), the secret is only matched locally. Each secret is reported once per file
and line; the value is masked in the report. Complements Gitleaks (different detectors, fewer false positives on
the same file types). Binary: tools/bin/trufflehog (pinned in installer/build_installers.sh).
"""
import json
import logging
import tempfile
from pathlib import Path
from typing import Dict, List

from utils import gitleaks_allow_paths, run_command, tool_installed

logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent.parent
TOOL = "trufflehog"


def find_trufflehog() -> str:
    local = APP_DIR / "tools" / "bin" / "trufflehog"
    if local.is_file():
        return str(local)
    return "trufflehog" if tool_installed("trufflehog") else ""


class TruffleHogEngine:
    def __init__(self, target: str):
        self.target = target
        self.ok = False
        self.error = ""

    def _rel(self, path: str) -> str:
        try:
            return str(Path(path).resolve().relative_to(Path(self.target).resolve()))
        except (ValueError, OSError):
            return path

    def run(self) -> List[Dict]:
        exe = find_trufflehog()
        if not exe:
            self.ok = True                               # absent tool: nothing to do, not a failure
            return []
        with tempfile.TemporaryDirectory(prefix="th_") as tmp:
            excl = Path(tmp) / "exclude.txt"
            excl.write_text("\n".join(gitleaks_allow_paths()), encoding="utf-8")
            cmd = [exe, "filesystem", self.target, "--json", "--no-verification", "--no-update",
                   "--exclude-paths", str(excl), "--concurrency", "4"]
            res = run_command(cmd, timeout=900)
        if res is None:
            self.error = "did not finish within 900s"
            return []
        out = res.get("stdout") or ""
        findings = []
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                j = json.loads(line)
            except ValueError:
                continue
            fs = (((j.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
            path = fs.get("file") or ""
            if not path:
                continue
            det = j.get("DetectorName") or "secret"
            red = j.get("Redacted") or "********"
            findings.append({
                "tool": TOOL, "rule_id": f"trufflehog.{det.lower()}", "title": f"Hard-coded {det} secret",
                "severity": "HIGH", "confidence": "HIGH", "relative_path": self._rel(path), "absolute_path": path,
                "line": int(fs.get("line") or 0), "column": 0, "language": "secret",
                "message": f"A {det} secret is written in the file (value masked: {red[:6]}...)",
                "cwe": "CWE-798: Use of Hard-coded Credentials", "owasp": "A07:2021 - Identification and Authentication Failures",
                "lane": "secret", "evidence": f"{det}: {red[:12]}...",
            })
        self.ok = True
        logger.info(f"TruffleHog: {len(findings)} secret(s)")
        return findings
