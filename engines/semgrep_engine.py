# secscanner/engines/semgrep_engine.py
"""Semgrep - custom rules (rules/*) + registry packs, per-language, with Vue <script> extraction.

* Vue: Semgrep >= 1.93 cannot parse .vue, so the <script> block is extracted to a temp file (line numbers kept).
* Registry packs are chosen by the languages actually present and are configurable
  (`semgrep.registry_packs` in scan_rules.yaml). `p/secrets` is no longer used by default - Gitleaks owns secrets.
  If the registry is unreachable the scan continues with the custom rules only.
* Nearby findings of the same weakness (same file, same CWE, within 3 lines) are collapsed to one.
* ``self.ok`` is True only when Semgrep ran and its JSON was parsed (used by the result cache);
  ``self.parse_errors`` lists files Semgrep could not parse (coverage gaps).
"""

import json
import os
import logging
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from collections import defaultdict

from utils import run_command, scan_exclude_dirs

logger = logging.getLogger(__name__)

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_SCRIPT_BLOCK_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_RULE_ID_RE = re.compile(r"^\s*-\s*id:\s*([\w.\-]+)\s*$", re.MULTILINE)


# --------------------------------------------------------------------------- helpers
def extract_vue_scripts(vue_files: List[str], out_dir: Path) -> Dict[str, str]:
    """Write the <script> code of each .vue file to ``out_dir`` and return {temp_path: vue_path}.

    The script text is placed on the SAME line numbers it has in the .vue file (the lines before
    it are left blank), so a finding on line N of the temp file is on line N of the .vue file.
    """
    mapping: Dict[str, str] = {}
    for idx, vue_path in enumerate(vue_files):
        try:
            text = Path(vue_path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.warning("Cannot read %s: %s", vue_path, exc)
            continue

        lines: List[str] = []
        ext = "js"
        found = False
        for m in _SCRIPT_BLOCK_RE.finditer(text):
            attrs, code = m.group(1), m.group(2)
            if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE) or not code.strip():
                continue                      # external script or empty block
            found = True
            lang = re.search(r"\blang\s*=\s*[\"']?(\w+)", attrs, re.IGNORECASE)
            lang = lang.group(1).lower() if lang else "js"
            if lang in ("ts", "tsx"):
                ext = "ts" if ext == "js" else ext
            elif lang == "jsx" and ext == "js":
                ext = "jsx"
            start_line = text.count("\n", 0, m.start(2))      # 0-based line where the code starts
            code_lines = code.split("\n")
            needed = start_line + len(code_lines)
            if len(lines) < needed:
                lines.extend([""] * (needed - len(lines)))
            for i, cl in enumerate(code_lines):
                lines[start_line + i] = cl
        if not found:
            continue

        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(vue_path).name)
        tmp_path = out_dir / f"{idx:04d}_{safe}.{ext}"
        tmp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        mapping[str(tmp_path)] = vue_path
    return mapping


def _first_cwe_number(cwe: str) -> Optional[str]:
    m = re.search(r"CWE-(\d+)", cwe or "")
    return m.group(1) if m else None


def _name_from_cwe(cwe: str) -> Optional[str]:
    """'CWE-89: Improper ... ('SQL Injection')' -> 'SQL Injection'; otherwise the text after the colon."""
    first = (cwe or "").split(",")[0]
    m = re.search(r"\('([^']+)'\)", first)
    if m:
        return m.group(1)
    if ":" in first:
        return first.split(":", 1)[1].strip() or None
    return None


def _humanize_rule_id(rule_id: str) -> str:
    last = rule_id.split(".")[-1]
    last = re.sub(r"^(java|js|vue|ts|csharp|cs|py)[-_]", "", last)
    return last.replace("-", " ").replace("_", " ").strip().title() or rule_id


def vulnerability_name(meta: dict, rule_id: str, cwe: str) -> str:
    """Clean display name: metadata.name -> registry vulnerability_class -> CWE title -> rule id."""
    name = meta.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    vclass = meta.get("vulnerability_class")
    if isinstance(vclass, list) and vclass:
        return str(vclass[0]).strip()
    if isinstance(vclass, str) and vclass.strip():
        return vclass.strip()
    return _name_from_cwe(cwe) or _humanize_rule_id(rule_id)


def _as_text(value) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value) if value else "Unknown"


# --------------------------------------------------------------------------- engine
class SemgrepEngine:
    DEFAULT_PACKS = {"all": ["p/owasp-top-ten", "p/security-audit", "p/command-injection"],
                     "java": ["p/java"], "javascript": ["p/javascript", "p/nodejs"], "typescript": ["p/typescript"],
                     "csharp": ["p/csharp"]}

    def __init__(self, target_files: List[Path], config: Optional[Dict] = None):
        self.target_files = [str(f) for f in target_files]
        self.cfg = config or {}
        self.rules_dir = Path("rules").resolve()
        self.ok = False
        self.parse_errors: List[str] = []
        self.timeout = int(self.cfg.get("timeout", 900))

    def _packs(self, langs: set) -> List[str]:
        if self.cfg.get("registry_packs") is not None:                  # explicit list (may be [] = custom rules only)
            return list(self.cfg["registry_packs"])
        packs = list(self.DEFAULT_PACKS["all"])
        for lang in sorted(langs):
            packs += self.DEFAULT_PACKS.get(lang, [])
        return packs

    def _build_exclude_args(self) -> List[str]:
        args: List[str] = []
        for d in scan_exclude_dirs():
            args.extend(["--exclude", d])
        return args

    def _custom_rule_files(self) -> List[str]:
        files: List[str] = []
        for lang_dir in ["java", "javascript", "vue", "csharp", "esql"]:
            lang_path = self.rules_dir / lang_dir
            if lang_path.exists():
                files.extend(str(f) for f in sorted(lang_path.rglob("*.yml")))
        return files

    @staticmethod
    def _custom_rule_ids(rule_files: List[str]) -> set:
        ids = set()
        for rf in rule_files:
            try:
                ids.update(_RULE_ID_RE.findall(Path(rf).read_text(encoding="utf-8")))
            except OSError:
                pass
        return ids

    def run(self) -> List[Dict]:
        logger.info("[2/5] Semgrep Analysis")
        logger.info("-" * 40)

        if not self.target_files:
            logger.info("Status: SKIPPED (No eligible files found)")
            return []

        lang_counts = defaultdict(int)
        langs: set = set()
        for f in self.target_files:
            ext = Path(f).suffix.lower()
            if ext == '.java': lang_counts['Java'] += 1; langs.add("java")
            elif ext in ('.js', '.jsx'): lang_counts['JavaScript'] += 1; langs.add("javascript")
            elif ext in ('.ts', '.tsx'): lang_counts['TypeScript'] += 1; langs.add("typescript")
            elif ext == '.vue': lang_counts['Vue'] += 1; langs.add("javascript")
            elif ext == '.cs': lang_counts['C#'] += 1; langs.add("csharp")
            else: lang_counts['Other'] += 1

        logger.info(f"Files to scan: {len(self.target_files)}")
        for lang, count in lang_counts.items():
            logger.info(f"  - {lang}: {count} files")

        registry_rules = self._packs(langs)
        custom_rules = self._custom_rule_files()
        custom_ids = self._custom_rule_ids(custom_rules)

        # Semgrep cannot parse .vue: scan the extracted <script> code instead.
        tmp_dir: Optional[Path] = None
        vue_map: Dict[str, str] = {}
        scan_targets = list(self.target_files)
        vue_files = [f for f in self.target_files if f.lower().endswith(".vue")]
        if vue_files:
            tmp_dir = Path(tempfile.mkdtemp(prefix="secscan_vue_"))
            vue_map = extract_vue_scripts(vue_files, tmp_dir)
            scan_targets.extend(vue_map.keys())
            logger.info(f"Vue: extracted <script> code from {len(vue_map)}/{len(vue_files)} files")

        logger.info(f"Rulesets: registry={len(registry_rules)}, custom={len(custom_rules)}")
        logger.info("Status: RUNNING...")

        def build_cmd(with_registry: bool) -> List[str]:
            cmd = ["semgrep", "scan"]
            for rule in (registry_rules if with_registry else []):
                cmd.extend(["--config", rule])
            for rule in custom_rules:
                cmd.extend(["--config", rule])
            cmd.extend(["--json", "--quiet", "--no-git-ignore", "--disable-version-check", "--metrics", "off",
                        "--max-target-bytes", str(int(self.cfg.get("max_target_bytes", 2_000_000))),
                        "--timeout", str(int(self.cfg.get("rule_timeout", 30))),
                        "--jobs", str(int(self.cfg.get("jobs", max(1, (os.cpu_count() or 4) // 2))))])
            cmd.extend(self._build_exclude_args())
            cmd.extend(scan_targets)
            return cmd

        start = time.time()
        try:
            result = run_command(build_cmd(True), timeout=self.timeout, low_priority=True)
            if (not result or result["returncode"] not in (0, 1)) and registry_rules and custom_rules:
                logger.warning("Semgrep with registry packs failed (offline?) - retrying with your custom rules only")
                result = run_command(build_cmd(False), timeout=self.timeout, low_priority=True)
        except Exception:
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            raise
        elapsed = time.time() - start

        if not result or result["returncode"] not in (0, 1):
            logger.error("Status: FAILED")
            logger.error(f"Error: {result['stderr'][:500] if result else 'timeout / not installed'}")
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return []

        findings = []
        try:
            data = json.loads(result["stdout"])
            for f in data.get("results", []):
                extra = f.get("extra", {}) or {}
                meta = extra.get("metadata", {}) or {}
                start_pos = f.get("start", {}) or {}

                # Map findings in extracted Vue scripts back to the original .vue file
                raw_path = str(f.get("path", ""))
                path = vue_map.get(raw_path, raw_path)
                is_vue_script = raw_path in vue_map

                sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
                raw_sev = str(extra.get("severity", "INFO")).upper()
                sev = str(meta.get("severity") or sev_map.get(raw_sev, "LOW")).upper()

                cwe = _as_text(meta.get("cwe", "Unknown"))
                owasp = _as_text(meta.get("owasp", "Unknown"))
                rule_id = f["check_id"]
                language = meta.get("language", "unknown")
                if is_vue_script or path.lower().endswith(".vue"):
                    language = "vue"

                findings.append({
                    "tool": "semgrep",
                    "language": language,
                    "relative_path": path,
                    "absolute_path": str(Path(path).resolve()),
                    "line": start_pos.get("line", 0),
                    "column": start_pos.get("col", 0),
                    "rule_id": rule_id,
                    "vulnerability_name": vulnerability_name(meta, rule_id, cwe),
                    "severity": sev,
                    "confidence": str(meta.get("confidence", "MEDIUM")).upper(),
                    "message": extra.get("message", ""),
                    "cwe": cwe,
                    "owasp": owasp,
                    "_custom": rule_id.split(".")[-1] in custom_ids,
                })

            self.parse_errors = sorted({str(e.get("path", "")) for e in data.get("errors", []) or []
                                        if e.get("level") == "error" and e.get("path") and
                                        "Syntax error" in str(e.get("type", "")) + str(e.get("message", ""))
                                        or "Partial parsing" in str(e.get("type", ""))})
            if self.parse_errors:
                logger.warning(f"Semgrep could not fully parse {len(self.parse_errors)} file(s) (coverage gap): "
                               f"{', '.join(Path(p).name for p in self.parse_errors[:5])}")
            self.ok = True
            before = len(findings)
            findings = self._deduplicate(findings)
            for item in findings:
                item.pop("_custom", None)

            logger.info(f"Status: COMPLETED in {elapsed:.2f}s")
            logger.info(f"Findings: {len(findings)}"
                        + (f" ({before - len(findings)} duplicates merged)" if before != len(findings) else ""))
        except json.JSONDecodeError:
            logger.error("Status: FAILED (JSON parse error)")
        finally:
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        logger.info("-" * 40)
        return findings

    @staticmethod
    def _deduplicate(findings: List[Dict]) -> List[Dict]:
        """Collapse findings that report the same weakness at (nearly) the same place.

        Same file + same first CWE number + lines within 3 of each other = one finding.
        Winner = highest severity, then custom rule over registry rule, then first seen.
        Findings without a CWE are only merged when file, line and rule are identical.
        """
        groups: List[Dict] = []
        for item in findings:
            cwe_no = _first_cwe_number(item.get("cwe", "")) or ("rule:" + item["rule_id"])
            line = int(item.get("line") or 0)
            slot = None
            for g in groups:
                if g["file"] == item["relative_path"] and g["cwe"] == cwe_no and \
                        abs(g["line"] - line) <= (3 if not cwe_no.startswith("rule:") else 0):
                    slot = g
                    break
            if slot is None:
                groups.append({"file": item["relative_path"], "cwe": cwe_no, "line": line, "best": item})
                continue
            new = (_SEV_RANK.get(item["severity"], 0), 1 if item.get("_custom") else 0)
            cur = (_SEV_RANK.get(slot["best"]["severity"], 0), 1 if slot["best"].get("_custom") else 0)
            if new > cur:
                slot["best"], slot["line"] = item, line
        return [g["best"] for g in groups]
