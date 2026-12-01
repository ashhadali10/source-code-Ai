# secscanner/engines/gitleaks_engine.py
"""Gitleaks engine - secrets in source and security-relevant config files (.env, appsettings.json, web.config, keys).

* Lock files / manifests, minified bundles, binaries and templates (.env.example) are skipped through a generated
  allowlist (their hashes and sample values are the classic false positives).
* Secrets are redacted by Gitleaks itself: the real value never reaches our JSON, database or report.
* The report goes to a private temp file, so parallel scans cannot overwrite each other.
"""

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Dict, List

from utils import gitleaks_allow_paths, read_json_report, run_command, tool_installed

logger = logging.getLogger(__name__)

# entropy-only Gitleaks rules are less certain than provider-specific ones -> HIGH instead of CRITICAL
_WEAK_RULES = ("generic-api-key",)


def _toml_list(items: List[str]) -> str:
    return "[" + ", ".join("'" + i.replace("'", "") + "'" for i in items) + "]"


class GitleaksEngine:
    def __init__(self, target_dir: str):
        self.target_dir = str(target_dir)
        self.ok = False
        self.error = ""                          # why the run failed (shown as the scanner status)

    def run(self) -> List[Dict]:
        if not tool_installed("gitleaks"):
            logger.warning("[!] Gitleaks not installed. Skipping secret detection.")
            self.ok = True                       # nothing to cache wrongly: tool is simply absent
            return []

        logger.info("Running Gitleaks...")
        target = Path(self.target_dir).resolve()
        with tempfile.TemporaryDirectory(prefix="secscan_gl_") as tmp:
            report_file = Path(tmp) / "gitleaks.json"
            cfg_file = Path(tmp) / "gitleaks.toml"
            cfg_file.write_text(
                "title = 'secscanner'\n[extend]\nuseDefault = true\n[allowlist]\n"
                f"paths = {_toml_list(gitleaks_allow_paths())}\n", encoding="utf-8")
            res = run_command(
                ["gitleaks", "dir", str(target), "--config", str(cfg_file),
                 "--report-format", "json", "--report-path", str(report_file),
                 "--redact", "--no-banner", "--exit-code", "0", "--max-target-megabytes", "3"],
                timeout=300, low_priority=True)
            # --exit-code 0: leaks found still exit 0, so anything else is a real error
            if res is None or res["returncode"] != 0:
                self.error = ("did not finish within 300s" if res is None else
                              ((res.get("stderr") or "").strip().splitlines() or [f"exit code {res['returncode']}"])[-1][:300])
                logger.warning(f"Gitleaks failed: {self.error}")
                return []
            raw: list = []
            if report_file.is_file() and report_file.stat().st_size > 0:
                data, perr = read_json_report(report_file)
                if data is None:
                    self.error = f"invalid JSON report ({perr})"
                    logger.error(f"Gitleaks: {self.error}")
                    return []
                raw = data if isinstance(data, list) else []
            self.ok = True

        findings: List[Dict] = []
        seen = set()
        for leak in raw:
            if not isinstance(leak, dict) or not leak.get("File"):
                continue
            file_abs = Path(str(leak.get("File", "")))
            if not file_abs.is_absolute():
                file_abs = target / file_abs
            try:
                rel = str(file_abs.resolve().relative_to(target))
            except ValueError:
                rel = str(file_abs)
            rule = str(leak.get("RuleID", "secret"))
            key = (rel, leak.get("StartLine"), rule)
            if key in seen:
                continue
            seen.add(key)
            weak = any(w in rule for w in _WEAK_RULES)
            findings.append({
                "tool": "gitleaks",
                "language": "generic",
                "relative_path": rel,
                "absolute_path": str(file_abs.resolve()),
                "line": leak.get("StartLine", 0),
                "column": leak.get("StartColumn", 0),
                "rule_id": f"gitleaks.{rule}",
                "vulnerability_name": "Hard-coded Secret",
                "severity": "HIGH" if weak else "CRITICAL",
                "confidence": "MEDIUM" if weak else "HIGH",
                "message": f"Hardcoded secret: {leak.get('Description', 'Secret')} (value redacted)",
                "cwe": "CWE-798",
                "owasp": "A07:2021",
                "secret_entropy": leak.get("Entropy"),
            })
        logger.info(f"  → Gitleaks findings: {len(findings)}")
        return findings
