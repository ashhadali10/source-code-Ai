# secscanner/engines/semgrep_engine.py
"""Semgrep - custom rules (rules/*) + registry packs, per-language, with Vue <script> extraction.

* Vue: Semgrep >= 1.93 cannot parse .vue, so the <script> block is extracted to a temp file (line numbers kept).
* Registry packs are chosen by the languages actually present and are configurable
  (`semgrep.registry_packs` in config.yaml). A pack saved in rules/_registry/<name>.yml (`python main.py
  update-rules`) is used instead of downloading it: offline, and the same rules on every scan. `p/secrets` is no longer used by default - Gitleaks owns secrets.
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

from utils import read_json_report, run_command, scan_exclude_dirs

logger = logging.getLogger(__name__)

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_SCRIPT_BLOCK_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_RULE_ID_RE = re.compile(r"^\s*-\s*id:\s*([\w.\-]+)\s*$", re.MULTILINE)
# Semgrep prefixes rule ids from local files with their directory ("rules._registry."); strip it so a saved
# pack reports exactly the same rule ids as the online pack
_REGISTRY_PREFIX_RE = re.compile(r"^(?:[\w.\-]*\.)?_registry\.")
REGISTRY_DIR = Path("rules") / "_registry"


def registry_pack_file(pack: str) -> Path:
    """'p/java' -> rules/_registry/java.yml"""
    return REGISTRY_DIR / (pack.split("/", 1)[-1].replace("/", "_") + ".yml")


def all_default_packs() -> List[str]:
    return list(dict.fromkeys(p for packs in SemgrepEngine.DEFAULT_PACKS.values() for p in packs))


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


_LVL = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def semgrep_severity(extra: dict, meta: dict) -> str:
    """metadata.severity (custom rules) -> registry impact + likelihood -> Semgrep ERROR/WARNING/INFO."""
    if meta.get("severity"):
        return str(meta["severity"]).upper()
    imp = _LVL.get(str(meta.get("impact", "")).upper())
    lik = _LVL.get(str(meta.get("likelihood", "")).upper())
    if imp and lik:
        return "HIGH" if imp + lik >= 5 else "MEDIUM" if imp + lik >= 4 else "LOW"
    return {"ERROR": "HIGH", "WARNING": "MEDIUM"}.get(str(extra.get("severity", "INFO")).upper(), "LOW")


def trace_lines(trace) -> List[int]:
    """Line numbers on Semgrep's taint path (source, intermediate variables, sink); [] when absent.
    Note: Semgrep 1.183 writes taint traces only to text/SARIF output, so JSON usually has no
    `dataflow_trace` and this returns []. Kept so traces are used automatically if the JSON carries them."""
    out = set()

    def walk(x):
        if isinstance(x, dict):
            st = x.get("start")
            if isinstance(st, dict) and isinstance(st.get("line"), int):
                out.add(st["line"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(trace or {})
    return sorted(out)


def _as_text(value) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value) if value else "Unknown"


# --------------------------------------------------------------------------- engine
_LINE_RULE_LANGS = {"esql", "ace", "text", "sql"}     # metadata.language of the line-based (regex) rules


class SemgrepEngine:
    FOLDER_MODE_MIN = 20          # from this many target files on, scan folders instead of single files (much faster)
    DEFAULT_PACKS = {"all": ["p/owasp-top-ten", "p/security-audit", "p/command-injection"],
                     "java": ["p/java"], "javascript": ["p/javascript", "p/nodejs"], "typescript": ["p/typescript"],
                     "csharp": ["p/csharp"]}

    def __init__(self, target_files: List[Path], config: Optional[Dict] = None, jar_files: Optional[List[Path]] = None,
                 cache_root: Optional[Path] = None, trivy_cache: Optional[Path] = None):
        """jar_files: .jar files of the project; own-code jars are decompiled (jar_decompiler.py) and scanned too."""
        self.target_files = [str(f) for f in target_files]
        self.jar_files = [Path(j) for j in (jar_files or [])]
        self.cache_root = Path(cache_root or ".scanner_cache")
        self.trivy_cache = Path(trivy_cache or os.environ.get("TRIVY_CACHE_DIR") or Path.home() / ".cache" / "trivy")
        self.cfg = config or {}
        self.rules_dir = Path("rules").resolve()
        self.ok = False
        self.partial = False          # True when the registry packs were unavailable (custom rules only)
        self.parse_errors: List[str] = []
        self.error = ""                   # why the run failed (scanner status)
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
        for lang_dir in ["java", "android", "mobsfscan", "javascript", "vue", "csharp", "esql"]:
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

        if not self.target_files and not self.jar_files:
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
            elif ext in ('.html', '.htm'): lang_counts['HTML (inline scripts)'] += 1; langs.add("javascript")
            elif ext == '.cs': lang_counts['C#'] += 1; langs.add("csharp")
            elif ext == '.esql': lang_counts['ESQL'] += 1
            elif ext in ('.msgflow', '.subflow', '.cmf', '.policyxml'): lang_counts['ACE flows/policies'] += 1
            elif ext in ('.properties', '.yml', '.yaml', '.xml', '.wsdl'): lang_counts['Config/XML'] += 1
            elif ext == '.sql': lang_counts['SQL'] += 1
            elif ext == '.txt': lang_counts['Text'] += 1
            else: lang_counts['Other'] += 1

        logger.info(f"Files to scan: {len(self.target_files)}")
        for lang, count in lang_counts.items():
            logger.info(f"  - {lang}: {count} files")

        # own-code .jar files -> decompiled Java + packed text files (library jars are Trivy's job)
        jar_map: Dict[str, Tuple[str, str]] = {}          # scanned file -> (jar, display path "app.jar!/a/B.java")
        jar_roots: List[str] = []
        if self.jar_files:
            import utils
            from jar_decompiler import JarDecompiler
            dec = JarDecompiler(self.cfg.get("jar_decompile") or {}, self.cache_root, self.trivy_cache,
                                sorted(utils._SEMGREP_INCLUDE_EXT))
            for src, jar, display in dec.prepare(self.jar_files):
                jar_map[os.path.realpath(src)] = (str(Path(jar).resolve()), display)
                if src.lower().endswith(".java"):
                    langs.add("java")
            jar_roots = list(dict.fromkeys(os.path.realpath(r) for r in dec.roots))      # same jar twice = one root
            if jar_map:
                logger.info(f"  - from own-code jar files: {len(jar_map)} files")
        if not self.target_files and not jar_map:
            logger.info("Status: SKIPPED (no own-code jar files and no source files)")
            self.ok = True
            return []

        registry_rules = self._packs(langs)
        custom_rules = self._custom_rule_files()
        custom_ids = self._custom_rule_ids(custom_rules)

        # Semgrep cannot parse .vue: scan the extracted <script> code instead.
        tmp_dir: Optional[Path] = None
        vue_map: Dict[str, str] = {}
        # .vue and .html: Semgrep cannot parse them, their inline <script> code is scanned with the JS rules
        vue_files = [f for f in self.target_files if f.lower().endswith((".vue", ".html", ".htm"))]
        scan_targets = [f for f in self.target_files if not f.lower().endswith((".vue", ".html", ".htm"))]
        if vue_files:
            tmp_dir = Path(tempfile.mkdtemp(prefix="secscan_vue_"))
            vue_map = extract_vue_scripts(vue_files, tmp_dir)
            scan_targets.extend(vue_map.keys())
            logger.info(f"Vue: extracted <script> code from {len(vue_map)}/{len(vue_files)} files")
        scan_targets.extend(jar_map.keys())

        logger.info(f"Rulesets: registry={len(registry_rules)}, custom={len(custom_rules)}")
        logger.info("Status: RUNNING...")

        local = {p: registry_pack_file(p) for p in registry_rules if registry_pack_file(p).is_file()}
        if registry_rules:
            online = [p for p in registry_rules if p not in local]
            logger.info(f"Registry packs: {len(local)} saved locally"
                        + (f", {len(online)} downloaded ({', '.join(online)}) - run `python main.py update-rules` "
                           f"to save them" if online else " (offline, same rules every scan)"))

        def build_cmd(with_registry: bool, targets: List[str], includes: Optional[List[str]] = None) -> List[str]:
            cmd = ["semgrep", "scan"]
            for rule in (registry_rules if with_registry else []):
                cmd.extend(["--config", str(local[rule].resolve()) if rule in local else rule])
            for rule in custom_rules:
                cmd.extend(["--config", rule])
            cmd.extend(["--json", "--quiet", "--no-git-ignore", "--disable-version-check", "--metrics", "off",
                        "--max-target-bytes", str(int(self.cfg.get("max_target_bytes", 2_000_000))),
                        "--timeout", str(int(self.cfg.get("rule_timeout", 30))),
                        "--jobs", str(int(self.cfg.get("jobs", max(1, (os.cpu_count() or 4) // 2))))])
            cmd.extend(self._build_exclude_args())
            for pat in includes or []:
                cmd.extend(["--include", pat])
            cmd.extend(targets)
            return cmd

        def scan_all(with_registry: bool) -> Optional[Dict]:
            """Semgrep is ~6x slower when given hundreds of single files (fixed cost per target), so scan the
            folders that hold them and keep only results for our target files. Target files that Semgrep
            skipped in folder mode (e.g. a default .semgrepignore hides tests/) are scanned by name afterwards,
            so coverage is exactly the target list."""
            wanted = {os.path.realpath(t) for t in scan_targets}
            if len(scan_targets) < self.FOLDER_MODE_MIN:
                runs = [build_cmd(with_registry, scan_targets)]
            else:
                # extracted Vue scripts and decompiled jars live outside the project: they are scan roots of their own
                extra = ([os.path.realpath(tmp_dir)] if tmp_dir is not None else []) + jar_roots
                inside = lambda t, r: os.path.realpath(t).startswith(r + os.sep)
                normal = [t for t in scan_targets if not any(inside(t, r) for r in extra)]
                roots = ([os.path.commonpath([os.path.realpath(t) for t in normal])] if normal else []) + \
                        [r for r in extra if any(inside(t, r) for t in scan_targets)]
                exts = sorted({"*" + Path(t).suffix for t in scan_targets if Path(t).suffix})
                runs = [build_cmd(with_registry, roots, exts)]
            merged: Dict = {"results": [], "errors": []}
            scanned: set = set()
            for i, cmd in enumerate(runs):
                # the JSON goes to its own file: progress / warning lines on stdout can never corrupt it
                with tempfile.TemporaryDirectory(prefix="secscan_sg_") as tmp:
                    report = Path(tmp) / "semgrep.json"
                    res = run_command(cmd[:2] + ["--output", str(report)] + cmd[2:], timeout=self.timeout,
                                      low_priority=True)
                    if not res or res["returncode"] not in (0, 1):
                        return {"_failed": res, "_error": "timeout / could not start" if not res else
                                ((res.get("stderr") or "").strip()[-500:] or f"exit code {res['returncode']}")}
                    data, perr = read_json_report(report, res.get("stdout") or "")
                if not isinstance(data, dict) or not isinstance(data.get("results", []), list):
                    why = (res.get("stderr") or "").strip()
                    why = why.splitlines()[-1][:300] if why else ""
                    return {"_failed": res, "_error": f"Semgrep output is not a valid JSON report ({perr or 'bad shape'})"
                                                      + (f" - semgrep said: {why}" if why else "")}
                for r in data.get("results") or []:
                    if isinstance(r, dict) and os.path.realpath(str(r.get("path", ""))) in wanted:
                        merged["results"].append(r)
                merged["errors"].extend(e for e in (data.get("errors") or []) if isinstance(e, dict) and
                                        (not e.get("path") or os.path.realpath(str(e["path"])) in wanted))
                paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
                scanned |= {os.path.realpath(str(p)) for p in (paths.get("scanned") or [])}
                if i == 0 and len(runs) == 1 and len(scan_targets) >= self.FOLDER_MODE_MIN:
                    left = [t for t in scan_targets if os.path.realpath(t) not in scanned]
                    if left:
                        logger.info(f"Semgrep skipped {len(left)} target file(s) in folder mode - scanning them by name")
                        runs.append(build_cmd(with_registry, left))
            return merged

        if not scan_targets:
            logger.info("Status: SKIPPED (no parsable targets)")
            self.ok = True
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return []
        start = time.time()
        try:
            data = scan_all(True)
            if "_failed" in data and registry_rules and custom_rules:
                logger.warning("Semgrep with registry packs failed (offline?) - retrying with your custom rules only "
                               "(results are not cached and do not mark old findings as fixed)")
                data = scan_all(False)
                self.partial = True
        except json.JSONDecodeError:
            logger.error("Status: FAILED (JSON parse error)")
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return []
        except Exception:
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            raise
        elapsed = time.time() - start

        if "_failed" in data:
            self.error = str(data.get("_error") or "unknown error")[:500]
            logger.error("Status: FAILED")
            logger.error(f"Error: {self.error}")
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return []

        findings = []
        given = {os.path.realpath(t): t for t in scan_targets}      # report paths exactly as before (not resolved)
        try:
            malformed = 0
            for f in data.get("results", []):
                if not isinstance(f, dict) or not f.get("check_id") or not f.get("path"):
                    malformed += 1                                   # never let one odd result break the scan
                    continue
                extra = f.get("extra") if isinstance(f.get("extra"), dict) else {}
                meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
                start_pos = f.get("start") if isinstance(f.get("start"), dict) else {}
                end_pos = f.get("end") if isinstance(f.get("end"), dict) else {}

                # Map findings in extracted Vue scripts back to the original .vue file
                raw_path = given.get(os.path.realpath(str(f.get("path", ""))), str(f.get("path", "")))
                jar_src = jar_map.get(os.path.realpath(raw_path))
                path = vue_map.get(raw_path, raw_path)
                is_vue_script = raw_path in vue_map

                sev = semgrep_severity(extra, meta)

                cwe = _as_text(meta.get("cwe", "Unknown"))
                owasp = _as_text(meta.get("owasp", "Unknown"))
                rule_id = _REGISTRY_PREFIX_RE.sub("", f["check_id"])
                language = meta.get("language", "unknown")
                if path.lower().endswith((".html", ".htm")):
                    language = "html"
                elif is_vue_script or path.lower().endswith(".vue"):
                    language = "vue"

                findings.append({
                    "tool": "semgrep",
                    "language": language,
                    "relative_path": jar_src[1] if jar_src else path,
                    "absolute_path": str(Path(path).resolve()),
                    "line": start_pos.get("line", 0),
                    "end_line": end_pos.get("line", start_pos.get("line", 0)),
                    "column": start_pos.get("col", 0),
                    "trace_lines": trace_lines(extra.get("dataflow_trace")),
                    "rule_id": rule_id,
                    "vulnerability_name": vulnerability_name(meta, rule_id, cwe),
                    "severity": sev,
                    "confidence": str(meta.get("confidence", "MEDIUM")).upper(),
                    "message": extra.get("message", ""),
                    "cwe": cwe,
                    "owasp": owasp,
                    "_custom": rule_id.split(".")[-1] in custom_ids,
                })
                if jar_src:
                    findings[-1]["source_file"] = jar_src[0]          # the jar (result cache + report)
                    if findings[-1]["language"] == "unknown" and path.lower().endswith(".java"):
                        findings[-1]["language"] = "java"

            if malformed:
                logger.warning(f"Semgrep: {malformed} malformed result(s) skipped")
            self.parse_errors = sorted({str(e.get("path", "")) for e in data.get("errors", []) or []
                                        if e.get("path") and (
                                            (e.get("level") == "error" and
                                             "Syntax error" in str(e.get("type", "")) + str(e.get("message", "")))
                                            or "Partial parsing" in str(e.get("type", "")))})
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
        Line-based rules (ESQL, ACE flows/policies, text, SQL) only merge on the SAME line: there every
        line is a separate statement / node / setting, so two passwords 2 lines apart are two findings.
        """
        groups: List[Dict] = []
        for item in findings:
            cwe_no = _first_cwe_number(item.get("cwe", "")) or ("rule:" + item["rule_id"])
            line = int(item.get("line") or 0)
            window = 0 if cwe_no.startswith("rule:") or str(item.get("language", "")).lower() in _LINE_RULE_LANGS else 3
            slot = None
            for g in groups:
                if g["file"] == item["relative_path"] and g["cwe"] == cwe_no and abs(g["line"] - line) <= window:
                    slot = g
                    break
            if slot is None:
                groups.append({"file": item["relative_path"], "cwe": cwe_no, "line": line, "best": item, "members": [item]})
                continue
            slot["members"].append(item)                # every merged line is kept (shown under the finding)
            new = (_SEV_RANK.get(item["severity"], 0), 1 if item.get("_custom") else 0)
            cur = (_SEV_RANK.get(slot["best"]["severity"], 0), 1 if slot["best"].get("_custom") else 0)
            if new > cur:
                slot["best"], slot["line"] = item, line
        out = []
        for g in groups:
            best = dict(g["best"])
            locs = [{"path": m["relative_path"], "line": int(m.get("line") or 0), "snippet": ""} for m in g["members"]]
            if len(locs) > 1:
                best["duplicate_locations"] = locs
            out.append(best)
        return out
