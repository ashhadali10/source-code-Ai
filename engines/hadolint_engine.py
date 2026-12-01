# secscanner/engines/hadolint_engine.py
"""Hadolint engine (Dockerfile linting)."""

import logging
from pathlib import Path
from typing import List, Dict

from utils import parse_json_output, run_command, tool_installed
HADOLINT_SEV_MAP = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "INFO"}

# hadolint codes whose weakness is not "outdated component"
_CWE = {"DL3002": "CWE-250", "DL3004": "CWE-250", "DL3020": "CWE-829", "DL4006": "CWE-754"}

logger = logging.getLogger(__name__)


class HadolintEngine:
    def __init__(self, target_files: List[Path]):
        self.dockerfiles = [
            str(f) for f in target_files
            if f.name.lower().startswith("dockerfile")
        ]
        self.ok = False
        self.error = ""
    def run(self) -> List[Dict]:
        if not self.dockerfiles:
            self.ok = True
            return []
        if not tool_installed("hadolint"):
            logger.warning("[!] Hadolint not installed. Skipping Dockerfile linting.")
            self.ok = True                       # optional tool: absent is not a failure
            return []

        logger.info("Running Hadolint...")
        findings: List[Dict] = []
        failed: List[str] = []
        for df in self.dockerfiles:
            # exit 0 = clean, 1 = issues found (both print a JSON list); anything else is an error
            result = run_command(["hadolint", "--no-color", "-f", "json", df], timeout=120)
            if not result or result["returncode"] not in (0, 1):
                why = "timeout" if not result else (
                    ((result.get("stderr") or "").strip().splitlines() or [f"exit {result['returncode']}"])[-1][:200])
                failed.append(f"{Path(df).name}: {why}")
                continue
            issues, perr = parse_json_output(result["stdout"] or "[]")
            if not isinstance(issues, list):
                failed.append(f"{Path(df).name}: invalid JSON ({perr})")
                continue
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                level = str(issue.get("level", "info")).lower()
                if level == "style":
                    continue
                code = str(issue.get("code") or "DL3000")
                try:
                    line, col = int(issue.get("line") or 0), int(issue.get("column") or 0)
                except (TypeError, ValueError):
                    line, col = 0, 0
                findings.append({
                    "tool": "hadolint",
                    "language": "docker",
                    "relative_path": df,
                    "absolute_path": str(Path(df).resolve()),
                    "line": line,
                    "column": col,
                    "rule_id": code,
                    "severity": HADOLINT_SEV_MAP.get(level, "LOW"),
                    "confidence": "HIGH" if level == "error" else "MEDIUM",
                    "message": str(issue.get("message") or "Dockerfile issue"),
                    "cwe": _CWE.get(code.upper(), "CWE-1104"),
                    "owasp": "A08:2021",
                })
        self.ok = len(failed) < len(self.dockerfiles)
        if failed:
            self.error = f"{len(failed)} of {len(self.dockerfiles)} Dockerfile(s) failed: {failed[0]}"
            logger.warning(f"Hadolint: {self.error}")
        return findings
