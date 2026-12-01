# secscanner/commands/scan.py
"""Scan - parallel scanners, safe result cache, pattern dedup, strict + bounded AI triage.

Pipeline
  [1] file discovery
  [2] Semgrep + Hadolint + Gitleaks + Trivy run IN PARALLEL
        - Semgrep re-scans only files whose content (or the rules) changed
        - Trivy is re-run only when a dependency manifest changed (or the cache expired)
  [3] evidence snippets -> exclude filter -> severity filter
  [4] de-duplication: same rule + same code pattern in N files  ->  1 finding with N locations
  [5] triage: SCA / secrets / Dockerfile config by rules, code by the AI (budgeted, most important first)
  [6] save to DB, sync AI results, build report
"""

import sys
import os
import json
import time
import re
import hashlib
import logging
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from database import DatabaseManager
from utils import (
    walk_project, filter_findings, extract_security_context,
)
from engines.semgrep_engine import SemgrepEngine
from engines.hadolint_engine import HadolintEngine
from engines.gitleaks_engine import GitleaksEngine
from engines.trivy_engine import TrivyEngine
from ai_validator import AIValidator
from resource_governor import ResourceGovernor
from triage import route, order_for_ai, triage_sca, lane_of
from findings_schema import normalize_findings
from archive_unpack import is_archive, open_archive
from sca_reporter import build_sca_report
from report_generator import ReportGenerator

logger = logging.getLogger(__name__)

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# keys the database does not store but the report needs (copied onto the report rows)
REPORT_EXTRA_KEYS = (
    "ai_description", "ai_impact", "ai_evidence", "ai_explanation", "ai_source", "ai_sink",
    "ai_sanitization", "ai_confidence_score", "ai_severity", "ai_review_status", "ai_context_level",
    "ai_model", "ai_origin", "llm_model", "llm_reviewer_model", "duplicate_count", "duplicate_locations",
    "tools", "also_rules", "trace_lines",
)
# files that define dependencies: when none changed, Trivy results are still valid
TRIVY_MANIFESTS = {
    "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "requirements.txt", "pipfile.lock", "poetry.lock",
    "go.mod", "go.sum", "cargo.lock", "gemfile.lock", "composer.lock", "packages.config",
    "packages.lock.json", "directory.packages.props", "docker-compose.yml", "docker-compose.yaml",
    "podfile.lock",
}


# ═══════════════════════════════════════════════════════════
# CONFIG HELPERS
# ═══════════════════════════════════════════════════════════

def _filter_by_report_severity(findings: List[Dict], include_sevs: List[str],
                               docker_sevs: Optional[List[str]] = None) -> Tuple[List[Dict], int]:
    """Dockerfile findings (Trivy misconfig / Hadolint) use their own list, so LOW ones can be shown
    without letting LOW code findings flood the report."""
    if not include_sevs:
        return findings, 0
    docker_sevs = include_sevs if docker_sevs is None else docker_sevs
    keep = [f for f in findings if str(f.get("severity", "")).upper() in
            (docker_sevs if lane_of(f) == "config" else include_sevs) or f.get("rule_id") == "OUTDATED-COMPONENT"]
    return keep, len(findings) - len(keep)


# ═══════════════════════════════════════════════════════════
# RESULT CACHE  (what makes the second scan fast)
# ═══════════════════════════════════════════════════════════

def _semgrep_version() -> str:
    """Identify the installed Semgrep WITHOUT starting it (starting the CLI takes seconds)."""
    try:
        from importlib import metadata
        return "pkg:" + metadata.version("semgrep")
    except Exception:
        pass
    exe = shutil.which("semgrep")
    if exe:
        try:
            st = os.stat(os.path.realpath(exe))
            return f"bin:{st.st_size}:{st.st_mtime_ns}"
        except OSError:
            pass
    return ""


class ScanCache:
    """On-disk cache of scanner results.

    Safety rules
      * Semgrep OSS analyses one file at a time, so a file with the same content and the same rules always
        gives the same result -> cached per file (key = sha256 of content).
      * The whole Semgrep cache is dropped when rules/, the engine, the Semgrep version or the Semgrep section
        of config.yaml change. Entries also expire (registry rule packs such as p/owasp-top-ten update online).
      * A run is only cached if the engine says it really succeeded (engine.ok), so a crash is never stored as
        'clean'.
    """
    VERSION = 2

    def __init__(self, cfg: Dict, enabled: bool):
        self.enabled = enabled
        self.dir = Path(cfg.get("dir") or ".scanner_cache")
        self.file = self.dir / "scan_cache.json"
        self.lock = threading.Lock()
        self.data: Dict = {"version": self.VERSION, "semgrep": {"rules_fp": "", "files": {}}, "trivy": {}, "hashes": {}}
        if enabled and self.file.exists():
            try:
                loaded = json.loads(self.file.read_text(encoding="utf-8"))
                if loaded.get("version") == self.VERSION:
                    self.data = loaded
            except Exception:
                pass

    # ---- hashing
    def file_sha(self, path: Path) -> str:
        key = str(path)
        try:
            st = path.stat()
        except OSError:
            return ""
        with self.lock:
            memo = self.data["hashes"].get(key)
        if memo and memo["size"] == st.st_size and memo["mtime"] == st.st_mtime_ns:
            return memo["sha"]
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return ""
        sha = h.hexdigest()
        with self.lock:
            self.data["hashes"][key] = {"size": st.st_size, "mtime": st.st_mtime_ns, "sha": sha}
        return sha

    # ---- semgrep
    def semgrep_split(self, files: List[Path], rules_fp: str, ttl_days: float) -> Tuple[List[Path], List[Dict], int]:
        sg = self.data["semgrep"]
        if sg.get("rules_fp") != rules_fp:
            sg["rules_fp"], sg["files"] = rules_fp, {}
        changed, cached, hits = [], [], 0
        now = time.time()
        for f in files:
            abs_p = str(Path(f).resolve())
            entry = sg["files"].get(abs_p)
            if (entry and entry.get("sha") == self.file_sha(Path(abs_p))
                    and now - entry.get("ts", 0) < ttl_days * 86400):
                cached.extend(json.loads(json.dumps(entry["findings"])))
                hits += 1
            else:
                changed.append(f)
        return changed, cached, hits

    def semgrep_store(self, files: List[Path], findings: List[Dict], rules_fp: str) -> None:
        sg = self.data["semgrep"]
        sg["rules_fp"] = rules_fp
        grouped: Dict[str, List[Dict]] = {}
        for fd in findings:      # findings from a decompiled .jar belong to the jar (source_file)
            grouped.setdefault(str(fd.get("source_file") or fd.get("absolute_path", "")), []).append(fd)
        now = time.time()
        for f in files:
            abs_p = str(Path(f).resolve())
            sg["files"][abs_p] = {"sha": self.file_sha(Path(abs_p)), "ts": now, "findings": grouped.get(abs_p, [])}

    # ---- trivy
    def trivy_get(self, key: str, ttl_hours: float) -> Optional[List[Dict]]:
        e = self.data["trivy"].get(key)
        if e and time.time() - e.get("ts", 0) < ttl_hours * 3600:
            global TRIVY_META
            TRIVY_META = json.loads(json.dumps(e.get("meta") or {}))
            return json.loads(json.dumps(e["findings"]))
        return None

    def trivy_put(self, key: str, findings: List[Dict], meta: Optional[Dict] = None) -> None:
        self.data["trivy"] = {key: {"ts": time.time(), "findings": findings, "meta": meta or {}}}     # keep only the latest key

    def save(self) -> None:
        if not self.enabled:
            return
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            sg = self.data["semgrep"]["files"]
            for k in [k for k in sg if not os.path.exists(k)]:      # forget deleted files
                sg.pop(k, None)
            self.data["hashes"] = {k: v for k, v in self.data["hashes"].items() if os.path.exists(k)}
            tmp = self.file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data), encoding="utf-8")
            os.replace(tmp, self.file)
        except Exception as e:
            logger.debug(f"scan cache save failed: {e}")


def _semgrep_fingerprint(semgrep_cfg: Dict) -> str:
    h = hashlib.sha256(b"semgrep-cache-v2")
    for p in sorted(Path("rules").rglob("*.yml")) if Path("rules").exists() else []:
        h.update(p.as_posix().encode())
        h.update(p.read_bytes())
    for extra in ("engines/semgrep_engine.py", "jar_decompiler.py"):
        ep = Path(extra)
        if ep.exists():
            h.update(ep.read_bytes())
    h.update(json.dumps(semgrep_cfg, sort_keys=True, default=str).encode())
    h.update(_semgrep_version().encode())
    return h.hexdigest()[:24]


def _trivy_cache_key(target: Path, config: Dict, trivy_rules: Dict, cache: ScanCache, all_files: List[Path]) -> str:
    """Changes when any dependency manifest / Dockerfile changes (all_files = the shared project walk)."""
    h = hashlib.sha256(b"trivy-cache-v7")
    h.update(str(target).encode())                 # never share a result between two projects
    for p in sorted(all_files, key=lambda x: str(x)):
        low = p.name.lower()
        if low in TRIVY_MANIFESTS or low.startswith("dockerfile") or \
                low.endswith((".csproj", ".fsproj", ".vbproj", ".dockerfile", ".jar", ".war", ".ear", ".deps.json")):
            try:
                rel = str(p.relative_to(target))
            except ValueError:
                rel = str(p)
            h.update(rel.encode())
            h.update(cache.file_sha(p).encode())
    # node_modules of a project without a lock file is scanned too (installed versions): it is part of the key
    from utils import scan_exclude_dirs
    skip = set(scan_exclude_dirs()) - {"node_modules"}
    locks = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
    for cur, dirs, files in os.walk(target):
        if "node_modules" in dirs and "package.json" in files and not any(f in files for f in locks):
            for pj in sorted(Path(cur, "node_modules").glob("*/package.json")) + \
                    sorted(Path(cur, "node_modules").glob("@*/*/package.json")):
                h.update(str(pj.relative_to(target)).encode())
                h.update(cache.file_sha(pj).encode())
        dirs[:] = [d for d in dirs if d not in skip and d != "node_modules"]
    h.update(json.dumps([config.get("trivy"), trivy_rules], sort_keys=True, default=str).encode())
    return h.hexdigest()[:24]


# ═══════════════════════════════════════════════════════════
# DUPLICATE MERGE  (same weakness, N places -> 1 finding, N locations)
# ═══════════════════════════════════════════════════════════

_STR_LIT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')
_FLAG_LINE = re.compile(r"^>>>\s*\d+ \| ?(.*)$", re.M)
_ANY_LINE = re.compile(r"^(?:>>>)?\s*\d+ \| ?(.*)$")


def _flagged_line(f: Dict) -> str:
    m = _FLAG_LINE.search(f.get("evidence") or "")
    return m.group(1) if m else ""


def _flagged_window(f: Dict, before: int = 2) -> str:
    """Flagged line + the lines just above it (where the tainted value is usually built)."""
    rows = (f.get("evidence") or "").splitlines()
    idx = next((i for i, r in enumerate(rows) if r.startswith(">>>")), None)
    if idx is None:
        return ""
    out = []
    for r in rows[max(0, idx - before):idx + 1]:
        m = _ANY_LINE.match(r)
        out.append(m.group(1) if m else r)
    return "\n".join(out)


def _code_shape(text: str) -> str:
    """Flagged line with string literals / numbers / spacing removed: 'same code, different constants' collapses."""
    t = _STR_LIT.sub('""', text or "")
    t = re.sub(r"\d+(?:\.\d+)?", "0", t)
    return re.sub(r"\s+", " ", t).strip().lower()[:400]


def _merge_duplicates(findings: List[Dict], mode: str = "pattern") -> Tuple[List[Dict], int]:
    """mode 'pattern' (default): rule + message + code shape.   mode 'rule': rule + message only (old behaviour)."""
    original = len(findings)
    groups: Dict[str, List[Dict]] = {}
    for f in findings:
        rid = str(f.get("rule_id", "")).strip()
        msg = re.sub(r"\d+", "0", " ".join(str(f.get("message", "") or "").split())[:160].lower())
        key = f"{rid}||{msg}"
        if mode == "pattern":
            shape = _code_shape(_flagged_window(f))
            if shape:
                key += f"||{shape}"
        groups.setdefault(key, []).append(f)

    merged = []
    for items in groups.values():
        items.sort(key=lambda x: (SEV_ORDER.get(str(x.get("severity", "")).upper(), 5),
                                  str(x.get("relative_path", "")), int(x.get("line") or 0)))
        primary = dict(items[0])
        seen, locations = set(), []
        for it in items:
            own = it.get("duplicate_locations") or [{"path": it.get("relative_path", ""), "line": it.get("line", 0),
                                                       "absolute_path": it.get("absolute_path", ""),
                                                       "snippet": _flagged_line(it)[:160]}]
            for loc in own:
                loc_key = (loc.get("absolute_path") or loc.get("path"), loc.get("line", 0))
                if loc_key in seen:
                    continue
                seen.add(loc_key)
                locations.append({"path": loc.get("path", it.get("relative_path", "")),
                                  "absolute_path": loc.get("absolute_path", it.get("absolute_path", "")),
                                  "line": loc.get("line", 0), "snippet": loc.get("snippet", "")})
        primary["duplicate_count"] = len(locations)
        primary["duplicate_locations"] = locations[:500]
        merged.append(primary)
    return merged, original


def _cwe_no(f: Dict) -> str:
    m = re.search(r"CWE-(\d+)", str(f.get("cwe", "")))
    return m.group(1) if m else ""


def _correlate(findings: List[Dict]) -> Tuple[List[Dict], int]:
    """Same file + same CWE + line +/-2 reported by DIFFERENT tools -> one finding with tools=[...].
    (Generalises the old 'drop AI duplicates': Gitleaks+Semgrep, Trivy+Hadolint, AI lead+Semgrep ...)
    Without a CWE on either side only the exact same line is merged."""
    groups: Dict[str, List[Dict]] = {}
    out, merged = [], 0
    order = sorted(findings, key=lambda x: SEV_ORDER.get(str(x.get("severity", "")).upper(), 5))   # stable: scanner order breaks ties
    for f in order:
        path, c, line = str(f.get("absolute_path", "")), _cwe_no(f), int(f.get("line") or 0)
        tools = f.get("tools") or [f.get("tool")]
        hit = None
        for g in groups.get(path, []):
            gc = _cwe_no(g)
            tol = 2 if (c and gc) else 0
            if (c == gc or not c or not gc) and abs(int(g.get("line") or 0) - line) <= tol \
                    and not set(tools) & set(g["tools"]):
                hit = g
                break
        if hit:
            hit["tools"] = hit["tools"] + [t for t in tools if t not in hit["tools"]]
            hit.setdefault("also_rules", []).append(f.get("rule_id"))
            # keep the other tool's lines too (they would otherwise disappear from the grouped row)
            own = f.get("duplicate_locations") or [{"path": f.get("relative_path", ""), "line": line, "snippet": ""}]
            have = {(str(x.get("path")), int(x.get("line") or 0)) for x in (hit.get("duplicate_locations") or [])}
            base = hit.get("duplicate_locations") or [{"path": hit.get("relative_path", ""), "line": int(hit.get("line") or 0), "snippet": ""}]
            for loc in own:
                k = (str(loc.get("path")), int(loc.get("line") or 0))
                if k not in have:
                    have.add(k)
                    base = base + [loc]
            hit["duplicate_locations"] = base
            merged += 1
            continue
        f["tools"] = list(tools)
        groups.setdefault(path, []).append(f)
        out.append(f)
    return out, merged


# ═══════════════════════════════════════════════════════════
# SLOW MODE / PACING
# ═══════════════════════════════════════════════════════════

def _validate_in_chunks(validator: AIValidator, items: List[Dict], chunk_size: int,
                        deadline: float = 0.0) -> List[Dict]:
    """Validate in chunks. The LLM cache is saved after every chunk and Ctrl+C keeps the progress.
    GPU heat is handled by the resource governor (it pauses before each LLM call while the GPU is too hot)."""
    results: List[Dict] = []
    total = len(items)
    try:
        size = max(1, chunk_size)
        for start in range(0, total, size):
            if deadline and time.time() > deadline:
                print(f"  ⏱  AI time budget reached - {total - start} lower-priority finding(s) stay queued for the next scan.")
                break
            chunk = items[start:start + size]
            print(f"  AI chunk {start // size + 1}/{(total + size - 1) // size}  ({start + 1}-{start + len(chunk)} of {total})", flush=True)
            results.extend(validator.validate_batch(chunk))
    except KeyboardInterrupt:
        print(f"\n⚠️  Interrupted. {len(results)}/{total} findings were validated; the rest stay NOT_REVIEWED.")
    return results


# ═══════════════════════════════════════════════════════════
# SCANNER JOBS (run in parallel)
# ═══════════════════════════════════════════════════════════

def _job_semgrep(files: List[Path], semgrep_cfg: Dict, cache: ScanCache, ttl_days: float,
                 jars: Optional[List[Path]] = None, trivy_cache: Optional[Path] = None) -> Tuple[List[Dict], str]:
    """jars: the project's .jar files - each one is cached like a source file (same jar = same findings)."""
    jars = list(jars or [])
    make = lambda src, jar_list: SemgrepEngine(src, semgrep_cfg, jar_files=jar_list, cache_root=cache.dir,
                                               trivy_cache=trivy_cache)
    if not cache.enabled:
        eng = make(files, jars)
        res = eng.run()
        if not getattr(eng, "ok", False) and (files or jars):
            return res, f"FAILED: {getattr(eng, 'error', '') or 'Semgrep did not finish'}"[:300]
        return res, f"{len(files)} files" + (f" + {len(jars)} jar(s)" if jars else "") + " scanned"
    fp = _semgrep_fingerprint(semgrep_cfg)
    changed, cached, hits = cache.semgrep_split(list(files) + jars, fp, ttl_days)
    findings = list(cached)
    if changed:
        is_jar = lambda p: str(p).lower().endswith((".jar", ".war", ".ear", ".bar"))
        eng = make([f for f in changed if not is_jar(f)], [f for f in changed if is_jar(f)])
        new = eng.run()
        if getattr(eng, "ok", False) and not getattr(eng, "partial", False):
            cache.semgrep_store(changed, new, fp)
        else:
            logger.warning("Semgrep did not finish cleanly (or ran without the registry packs) - results NOT cached")
        findings.extend(new)
        if not getattr(eng, "ok", False):
            return findings, f"FAILED: {getattr(eng, 'error', '') or 'Semgrep did not finish'}"[:300]
        if getattr(eng, "partial", False):
            return findings, f"PARTIAL: registry packs unavailable, custom rules only ({len(changed)} scanned)"
    else:
        logger.info("[2/5] Semgrep: all files unchanged - using cached results")
    return findings, f"{len(changed)} scanned, {hits} from cache"


TRIVY_META: Dict = {}          # coverage + warnings of the last Trivy run (also restored from the cache)


def _job_trivy(target: Path, config: Dict, trivy_rules: Dict, cache: ScanCache, ttl_hours: float,
               project: Dict[str, List[Path]]) -> Tuple[List[Dict], str]:
    key = _trivy_cache_key(target, config, trivy_rules, cache, project["all"]) if cache.enabled else ""
    if key:
        hit = cache.trivy_get(key, ttl_hours)
        if hit is not None:
            logger.info("Trivy: no dependency/Dockerfile change - using cached results")
            return hit, "from cache"
    eng = TrivyEngine(str(target), config, project_files=project)
    res = eng.run()
    global TRIVY_META
    TRIVY_META = {"coverage": getattr(eng, "sca_coverage", []), "warnings": getattr(eng, "warnings", [])}
    # engines without an `ok` flag are only cached when they returned something (never cache an unknown failure)
    if getattr(eng, "incomplete", False):
        logger.info("Trivy: some dependencies could not be resolved - results are NOT cached (re-checked next scan)")
    elif key and (getattr(eng, "ok", None) is True or (getattr(eng, "ok", None) is None and res)):
        cache.trivy_put(key, res, TRIVY_META)
    return res, eng.status_text() if hasattr(eng, "status_text") else "scanned"


def _job_spotbugs(jars: List[Path], cfg: Dict) -> Tuple[List[Dict], str]:
    """SpotBugs + FindSecBugs on the compiled classes of the project's jars (bytecode, not decompiled)."""
    from bytecode_scan import run as run_spotbugs
    from jar_decompiler import find_java
    findings, err = run_spotbugs(jars, find_java(cfg), cfg, timeout=int(cfg.get("timeout", 900)))
    if err and not findings:
        return findings, f"FAILED: {err}"[:300]
    return findings, (f"PARTIAL: {err}"[:300] if err else "")


def _job_engine(eng) -> Tuple[List[Dict], str]:
    """Gitleaks / Hadolint: run and turn the engine's own ok / error into the scanner status."""
    res = eng.run()
    err = getattr(eng, "error", "")
    if not getattr(eng, "ok", True):
        return res, f"FAILED: {err or 'did not finish'}"[:300]
    return res, (f"PARTIAL: {err}"[:300] if err else "")


def _run_jobs(jobs: Dict[str, Callable], workers: int, parallel: bool) -> Dict[str, Tuple[List[Dict], float, str]]:
    def timed(fn):
        t0 = time.time()
        res, info = fn()
        return res, time.time() - t0, info

    out: Dict[str, Tuple[List[Dict], float, str]] = {}
    if not parallel or len(jobs) == 1:
        for name, fn in jobs.items():
            try:
                out[name] = timed(fn)
            except Exception as e:
                logger.error(f"{name} failed: {e}")
                out[name] = ([], 0.0, f"FAILED: {e}")
        return out
    with ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="scanner") as ex:
        futures = {ex.submit(timed, fn): name for name, fn in jobs.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                out[name] = fut.result()
            except Exception as e:
                logger.error(f"{name} failed: {e}")
                out[name] = ([], 0.0, f"FAILED: {e}")
    return out


# ═══════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════

_LOC = lambda f: f"{f.get('relative_path', '')}:{f.get('line', 0)}"
_VERDICT_TXT = {"TRUE_POSITIVE": "CONFIRMED", "FALSE_POSITIVE": "false positive", "NEEDS_REVIEW": "needs review"}


def _count_by_sev(items: List[Dict]) -> str:
    c: Dict[str, int] = {}
    for f in items:
        c[str(f.get("severity", "?")).upper()] = c.get(str(f.get("severity", "?")).upper(), 0) + 1
    return ", ".join(f"{n} {k}" for k, n in sorted(c.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9))) or "none"


def _print_ai_selection(to_review: List[Dict], others: List[Dict], over_budget: List[Dict], levels: List[str],
                        max_ai: int, explicit: bool) -> None:
    print("\n" + "-" * 70)
    print(f" AI REVIEW   severities selected: {', '.join(levels)}" + ("  (from --ai)" if explicit else ""))
    print("-" * 70)
    print(f" Will review {len(to_review)} finding(s): {_count_by_sev(to_review)}")
    for f in to_review[:30]:
        print(f"   [{str(f.get('severity', '')):<8}] {_LOC(f)}  {f.get('vulnerability_name') or f.get('rule_id', '')}")
    if len(to_review) > 30:
        print(f"   ... and {len(to_review) - 30} more")
    if others:
        print(f" Skipped (severity not selected): {len(others)}  ({_count_by_sev(others)})")
    if over_budget:
        print(f" Skipped (AI budget of {max_ai}; raise it with --ai-max N or --ai-max 0): {len(over_budget)}  ({_count_by_sev(over_budget)})")
    print("-" * 70)


def _print_ai_results(reviewed: List[Dict]) -> None:
    print("\n AI RESULTS")
    for i, f in enumerate(reviewed, 1):
        v = str(f.get("ai_verdict", "NEEDS_REVIEW"))
        mark = {"TRUE_POSITIVE": "[CONFIRMED]", "FALSE_POSITIVE": "[false pos.]"}.get(v, "[needs rev.]")
        conf = f.get("ai_confidence_score")
        pct = f" {int(float(conf) * 100)}%" if isinstance(conf, (int, float)) else ""
        reason = " ".join(str(f.get("ai_reason", "")).split())[:110]
        print(f" {i:>3}. {mark}{pct:<5} {str(f.get('severity', '')):<8} {_LOC(f)}")
        if reason:
            print(f"        {reason}")
    counts = {k: sum(1 for f in reviewed if f.get("ai_verdict") == k) for k in ("TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW")}
    print(f" Summary: {counts['TRUE_POSITIVE']} confirmed, {counts['FALSE_POSITIVE']} false positive(s), "
          f"{counts['NEEDS_REVIEW']} need a human look\n")


def _print_confirmed(validated: List[Dict]) -> None:
    conf = [f for f in validated if f.get("ai_verdict") == "TRUE_POSITIVE" and f.get("lane") != "sca"]
    conf.sort(key=lambda f: (SEV_ORDER.get(str(f.get("severity", "")).upper(), 9), _LOC(f)))
    print("=" * 70)
    print(f" CONFIRMED FINDINGS: {len(conf)}" + (f"   ({_count_by_sev(conf)})" if conf else ""))
    print("=" * 70)
    how = {"CONFIRMED": "AI", "DISAGREED": "AI", "SKIPPED": "AI", "SECRET_RULE": "rule", "CONFIG_RULE": "rule"}
    for f in conf[:40]:
        print(f" [{str(f.get('severity', '')):<8}] {_LOC(f)}  {f.get('vulnerability_name') or f.get('rule_id', '')}  "
              f"(confirmed by {how.get(str(f.get('ai_review_status')), 'tool')})")
    if len(conf) > 40:
        print(f" ... and {len(conf) - 40} more (see the report)")
    print()


_CURRENT_SCAN: Dict[str, str] = {}


def cmd_scan(args, config: Dict):
    """Run a scan. If anything crashes, the scan row is marked FAILED (instead of staying RUNNING) and the error
    is shown, then re-raised so the exit code is non-zero."""
    _CURRENT_SCAN.clear()
    try:
        return _cmd_scan(args, config)
    except BaseException as e:
        scan_id = _CURRENT_SCAN.get("scan_id")
        if scan_id and not isinstance(e, SystemExit):
            try:
                import sqlite3
                with sqlite3.connect(_CURRENT_SCAN["db"], timeout=10) as conn:
                    conn.execute("UPDATE scans SET status=?, completed_at=CURRENT_TIMESTAMP WHERE scan_id=? "
                                 "AND status='RUNNING'",
                                 ("INTERRUPTED" if isinstance(e, KeyboardInterrupt) else "FAILED", scan_id))
            except Exception as db_err:
                logger.error(f"could not mark scan {scan_id} as failed: {db_err}")
            if not isinstance(e, KeyboardInterrupt):
                logger.error(f"Scan {scan_id} FAILED: {type(e).__name__}: {e}")
        raise


def _show_archive_paths(findings: list, root: Path, archive_name: str) -> None:
    """Findings inside an opened archive show 'Archive.rar!/src/File.esql' instead of the temp folder path."""
    key = f"unpacked/{root.parent.name}/{root.name}/"          # <cache>/unpacked/<sha>/<stem>/
    try:                                        # archives opened inside the archive/folder: show them by name
        nested = json.loads((root.parent / "archive_map.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        nested = {}
    prefixes = sorted(nested.items(), key=lambda kv: -len(kv[0]))
    for f in findings:
        p = str(f.get("relative_path") or "").replace("\\", "/")
        at = p.find(key)
        if at >= 0:
            rest = p[at + len(key):]
            for inner, arc in prefixes:
                if rest.startswith(inner + "/"):
                    rest = arc + "!/" + rest[len(inner) + 1:]
                    break
            if archive_name and not rest.startswith(archive_name + "!/"):    # a jar given as the target is named
                rest = f"{archive_name}!/{rest}"
            f["relative_path"] = rest
        elif archive_name and p and not p.startswith(("/", "\\")) and not re.match(r"^[A-Za-z]:", p) \
                and "unpacked/" not in p:
            f["relative_path"] = f"{archive_name}!/{p}"        # loose file: scanners report it relative to the archive
    for f in findings:                      # files the scanner derived from binaries: show the binary instead
        p = str(f.get("relative_path") or "")
        p = _DOTNET_SRC_RE.sub(r"\1!/", p)
        p = _DOTNET_FILE_RE.sub(lambda m: m.group(1) + ("!/(strings)" if m.group(2) == "strings.txt" else ""), p)
        p = p.replace("_vendored_js/package-lock.json", "(copied-in JavaScript libraries)")
        f["relative_path"] = p
        if f.get("manifest"):                                   # dependency findings: the file the SCA report shows
            m = _DOTNET_FILE_RE.sub(lambda x: x.group(1), str(f["manifest"]))
            f["manifest"] = m.replace("_vendored_js/package-lock.json", "(copied-in JavaScript libraries)")


_DOTNET_SRC_RE = re.compile(r"_dotnet/([^/]+\.(?:dll|exe))\.src/", re.I)
_DOTNET_FILE_RE = re.compile(r"_dotnet/([^/]+\.(?:dll|exe))\.(strings\.txt|deps\.json)", re.I)

# CWE numbers that describe the same weakness for the purpose of matching two scanners' findings
_CWE_GROUPS = [{259, 798, 321, 547}, {89, 564, 943}, {77, 78, 88}, {22, 23, 36, 73}, {326, 327, 328, 916},
               {611, 776, 827}, {79, 80, 83}, {330, 338}, {295, 297, 599}, {601}, {502}, {90}, {918}, {643}]
_CWE_KEY = {n: min(g) for g in _CWE_GROUPS for n in g}


def _cwe_key(f: Dict) -> int:
    m = re.search(r"CWE-(\d+)", str(f.get("cwe") or ""))
    n = int(m.group(1)) if m else 0
    return _CWE_KEY.get(n, n)


def _locate_in_decompiled(f: Dict, cache_dir: Path, sha_cache: Dict[str, str]) -> None:
    """A SpotBugs finding names a class and a method, not a line of source. Point it at the decompiled source of
    that class (the line of the dangerous call inside the method), so the report shows code like for any other
    finding."""
    jar = str(f.get("sb_jar") or "")
    cls = str(f.get("sb_class") or "").split("$", 1)[0]
    if not jar or not cls:
        return
    try:
        if jar not in sha_cache:
            from jar_decompiler import _sha1
            sha_cache[jar] = _sha1(Path(jar))
        src = Path(cache_dir) / "decompiled" / sha_cache[jar][:20] / "src" / (cls.replace(".", "/") + ".java")
        if not src.is_file():
            return
        lines = src.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return
    method = str(f.get("sb_method") or "")
    sink = str(f.get("sb_sink") or "").split("(", 1)[0].rsplit(".", 1)[-1]          # .../Statement.executeQuery(..) -> executeQuery
    start = 0
    if method and method not in ("<init>", "<clinit>"):
        decl = re.compile(r"\b" + re.escape(method) + r"\s*\([^;]*$")
        start = next((i for i, text in enumerate(lines) if decl.search(text) and not text.strip().startswith(("//", "*"))), 0)
    hit = start
    if sink:
        call = re.compile(r"\b" + re.escape(sink) + r"\s*\(")
        hit = next((i for i in range(start, min(len(lines), start + 200)) if call.search(lines[i])), start)
    f["absolute_path"] = str(src.resolve())
    f["line"] = hit + 1
    f["end_line"] = hit + 1


def _merge_bytecode_findings(findings: List[Dict], cache_dir: Optional[Path] = None) -> Tuple[List[Dict], int]:
    """SpotBugs (bytecode) and Semgrep (decompiled source) often report the same issue in the same class.
    Such a pair becomes ONE finding: the Semgrep one (it has the code line), marked as confirmed by the bytecode
    analysis with HIGH confidence. SpotBugs findings without a Semgrep twin are kept as they are."""
    by_key: Dict[Tuple[str, int], List[Dict]] = {}
    for f in findings:
        if f.get("tool") == "semgrep" and _cwe_key(f):
            by_key.setdefault((str(f.get("relative_path")), _cwe_key(f)), []).append(f)
    used: Dict[Tuple[str, int], int] = {}
    out, merged = [], 0
    sha_cache: Dict[str, str] = {}
    for f in findings:
        if f.get("tool") != "spotbugs":
            out.append(f)
            continue
        key = (str(f.get("relative_path")), _cwe_key(f))
        twins = by_key.get(key) or []
        n = used.get(key, 0)
        if key[1] and n < len(twins):
            twin = twins[n]
        elif key[1] and twins:
            twin = twins[-1]                       # more SpotBugs reports than Semgrep ones for one statement type
        else:
            if cache_dir is not None:
                _locate_in_decompiled(f, cache_dir, sha_cache)
            out.append(f)
            continue
        used[key] = n + 1
        twin["confidence"] = "HIGH"
        twin["confirmed_by"] = "spotbugs"
        if "bytecode analysis" not in str(twin.get("message", "")):
            twin["message"] = (str(twin.get("message", "")).rstrip() +
                               " [Confirmed by bytecode analysis: SpotBugs/FindSecBugs " +
                               str(f.get("rule_id", "")).split(".")[-1] + "]")
        merged += 1
    return out, merged



# ── mobile apps (.apk / .ipa prepared by mobile_scan.py) ──
# Code rules that are precise on decompiled Android code. Other Java rules were written for server code
# (Spring, servlets, JDBC ...) and only make noise on jadx output, so their hits there are dropped.
MOBILE_CODE_RULES = (
    "android-", "java-insecure-tls-validation", "java-static-iv-or-key", "java-weak-cipher-algorithm",
    "java-insecure-protocol-version", "java-hardcoded-credentials", "java-hardcoded-secret-token-shape",
    "java-xxe-xml-parser", "java-insecure-deserialization", "java-plaintext-http-url", "ecb-cipher",
    "use-of-aes-ecb", "des-is-deprecated", "desede-is-deprecated", "weak-ssl-context", "no-null-cipher",
)


# ── revalidation helpers ──
def _single_top_dir(root: Path) -> Optional[str]:
    try:
        items = [p for p in Path(root).iterdir() if not p.name.startswith((".", "_")) and p.name != "archive_map.json"]
    except OSError:
        return None
    return items[0].name if len(items) == 1 and items[0].is_dir() else None


def _same_file(a: str, b: str) -> bool:
    """Same file in two versions of a project: equal paths, or equal below a (renamed) top folder."""
    tail = lambda x: x.split("/", 1)[1] if "/" in x else x
    return a == b or (tail(a) == tail(b) and "/" in a and "/" in b)


def _parse_ids(text) -> List[str]:
    out = []
    for tok in re.split(r"[\s,;]+", str(text or "")):
        tok = tok.strip().upper()
        if not tok:
            continue
        tok = tok if tok.startswith("FIND-") else "FIND-" + tok
        if re.fullmatch(r"FIND-[0-9A-F]{6,16}", tok) and tok not in out:
            out.append(tok)
    return out


def _parse_sevs(text) -> set:
    names = {"C": "CRITICAL", "CRIT": "CRITICAL", "H": "HIGH", "M": "MEDIUM", "MED": "MEDIUM", "L": "LOW", "I": "INFO"}
    out = set()
    for tok in re.split(r"[\s,;]+", str(text or "")):
        tok = tok.strip().upper()
        if tok:
            out.add(names.get(tok, tok))
    return {s for s in out if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}


def _revalidate(db, rows: List[Dict], ids: List[str]) -> Tuple[List[Dict], List[Dict]]:
    """Each requested id: still found (same id, or the same rule in the same file when the flagged line was edited)
    -> NOT_FIXED and the current finding is reported; not found -> FIXED and the original finding is reported with
    status Fixed; unknown id -> UNKNOWN. Everything else of the scan is left out of the report."""
    from database import portable_path
    by_id = {str(r.get("finding_id", "")).upper(): r for r in rows}
    used, out, result = set(), [], []
    for key in ids:
        hit = by_id.get(key) or next((r for fid, r in by_id.items() if fid.startswith(key)), None) if len(key) >= 13 else by_id.get(key)
        orig = db.find_by_id(key)
        how = "the same finding is still reported"
        if hit is None and orig:
            op = portable_path(orig)
            cands = [r for r in rows if r.get("rule_id") == orig.get("rule_id") and _same_file(portable_path(r), op)
                     and id(r) not in used]
            if cands:
                hit = min(cands, key=lambda r: abs(int(r.get("line") or 0) - int(orig.get("line") or 0)))
                how = "the code line was changed but the same issue is still reported in this file"
        base = orig or hit or {}
        info = {"id": key, "title": base.get("vulnerability_name") or base.get("title") or "",
                "severity": base.get("severity") or "", "file": base.get("relative_path") or "",
                "line": base.get("line") or 0, "rule_id": base.get("rule_id") or ""}
        if hit is not None and id(hit) not in used:
            used.add(id(hit))
            r = dict(hit)
            r["report_status"] = "OPEN"
            r["revalidation_note"] = f"Revalidation of {key}: NOT FIXED - {how}"
            out.append(r)
            result.append(dict(info, result="NOT_FIXED", now_id=hit.get("finding_id"), now_line=hit.get("line"), how=how))
        elif orig:
            r = dict(orig)
            r["report_status"] = "FIXED"
            r["revalidation_note"] = f"Revalidation of {key}: FIXED - not reported any more in this version of the code"
            out.append(r)
            result.append(dict(info, result="FIXED", how="not reported any more"))
        else:
            result.append(dict(info, result="UNKNOWN", how="this id is not in the scanner database (wrong id, or a "
                                                               "scan made before this version)"))
    return out, result


def _print_revalidation(res: List[Dict]) -> None:
    print("\n" + "=" * 70)
    print(" REVALIDATION RESULT")
    print("=" * 70)
    for r in res:
        print(f" {r['id']:<22} {r['result']:<10} {str(r.get('severity') or ''):<9} {str(r.get('title') or '')[:45]}")
        if r.get("file"):
            print(f" {'':<22} {r['file']}:{r.get('line')}")
    print("=" * 70)


BUILD_WRAPPERS = {"gradlew", "gradlew.bat", "mvnw", "mvnw.cmd", "gradle-wrapper.jar", "maven-wrapper.jar"}


def _build_wrapper(p: Path) -> bool:
    """Gradle / Maven wrapper scripts and jars are generated build tools, not project code: code scanners skip them
    (their library version is still checked by Trivy)."""
    return p.name.lower() in BUILD_WRAPPERS


def _archive_cfg(config: Dict) -> Dict:
    return {**(config.get("archives") or {}), "mobile": config.get("mobile") or {}}


def _mobile_roots(all_files: List[Path]) -> List[Path]:
    return sorted({p.parent for p in all_files if p.name == "mobile_app.json"}, key=lambda x: -len(x.parts))


def _mobile_root_of(p: Path, roots: List[Path]) -> Optional[Path]:
    for r in roots:
        if r in p.parents:
            return r
    return None


def _mobile_code_file(p: Path, roots: List[Path]) -> bool:
    """Inside a prepared app only its code is a Semgrep target: Android sources/ (jadx) and web code that hybrid
    apps ship (Cordova / Ionic www, React Native bundle). res/, plists, string dumps are not code."""
    r = _mobile_root_of(p, roots)
    if r is None:
        return True
    rel = p.relative_to(r).parts
    if rel and rel[0] == "sources":
        return True
    return p.suffix.lower() in (".js", ".html", ".htm") and ("www" in rel or "public" in rel)


def _mobile_rule_filter(res: List[Dict], roots: List[Path], mcfg: Dict) -> Tuple[List[Dict], int]:
    allowed = tuple(mcfg.get("code_rules") or MOBILE_CODE_RULES)
    keep, dropped = [], 0
    for f in res:
        p = Path(str(f.get("absolute_path", "")))
        if p.suffix.lower() in (".kt", ".kts", ".swift", ".m", ".mm") and \
                not str(f.get("rule_id", "")).rsplit(".", 1)[-1].startswith("mobsfscan-"):
            dropped += 1
            continue
        r = _mobile_root_of(p, roots)
        rid = str(f.get("rule_id", "")).rsplit(".", 1)[-1]
        if r is not None and p.suffix.lower() == ".java" and not any(rid.startswith(a) for a in allowed):
            dropped += 1
            continue
        keep.append(f)
    return keep, dropped


def _group_same_file(items: List[Dict]) -> Tuple[List[Dict], int]:
    """Report view: the same rule found many times in ONE file becomes ONE finding (e.g. 15 hard-coded secrets in a
    .env, 50 SQL injections in one class). The primary row keeps its own id; every line is listed under it
    (duplicate_locations) and shown when the row is expanded. Database rows are not changed (ids stay per line)."""
    groups: Dict[Tuple[str, str], List[Dict]] = {}
    for f in items:
        path = str(f.get("relative_path") or f.get("file") or f.get("absolute_path") or "")
        rule = str(f.get("rule_id") or f.get("rule") or f.get("title") or "")
        if str(f.get("engine") or f.get("tool") or "").lower() == "gitleaks":
            rule = "SECRET"                      # every hard-coded secret of one file is one finding
        groups.setdefault((path, rule), []).append(f)
    out, saved = [], 0
    for members in groups.values():
        if len(members) == 1:
            out.append(members[0])
            continue
        members.sort(key=lambda x: (SEV_ORDER.get(str(x.get("severity", "")).upper(), 5), int(x.get("line") or 0)))
        primary = dict(members[0])
        locs, seen = [], set()
        for m in members:
            for loc in (m.get("duplicate_locations") or [{"path": m.get("relative_path") or m.get("file") or "",
                                                          "line": m.get("line") or 0, "snippet": ""}]):
                k = (str(loc.get("path")), int(loc.get("line") or 0))
                if k not in seen:
                    seen.add(k)
                    locs.append({"path": loc.get("path", ""), "line": loc.get("line", 0), "snippet": loc.get("snippet", "")})
        primary["duplicate_count"] = len(locs)
        primary["duplicate_locations"] = locs[:500]
        primary["grouped_in_file"] = True
        out.append(primary)
        saved += len(members) - 1
    return out, saved


def _cmd_scan(args, config: Dict):
    t_start = time.time()
    target = Path(args.target).resolve()
    if not target.exists():
        logger.error(f"Target path does not exist: {target}")
        sys.exit(3)
    project_label = str(target)                    # the project record stays the archive, not its temp folder
    archive_notes = []
    archive_root = archive_name = None
    if is_archive(target):
        cache_dir = Path((config.get("cache") or {}).get("dir") or ".scanner_cache")
        try:
            target, archive_notes = open_archive(target, cache_dir, _archive_cfg(config))
        except OSError as e:
            logger.error(f"Archive not opened: {e}")
            sys.exit(3)
        logger.info(f"Archive opened: {project_label} -> {target}")
        if (config.get("archives") or {}).get("scan_build_dirs", True):
            from utils import include_build_dirs
            back = include_build_dirs()
            if back:
                logger.info(f"Archive: build-output folders are scanned too ({', '.join(back)}) - "
                            f"packages keep their DLLs / jars there")
        archive_root, archive_name = target, Path(project_label).name
    elif target.is_dir() and (config.get("archives") or {}).get("stage_folders", True):
        # a folder with .dll / .exe files, archives or copied-in JS libraries: scan a processed copy of it
        from archive_unpack import stage_folder
        cache_dir = Path((config.get("cache") or {}).get("dir") or ".scanner_cache")
        staged = stage_folder(target, cache_dir, _archive_cfg(config))
        if staged is not None:
            staged_root, archive_notes = staged
            for note in archive_notes:
                logger.warning(f"Folder: {note}")
            if staged_root is not None:
                logger.info(f"Folder holds .dll / archive / copied-in JS files: scanning a processed copy of it "
                            f"(your folder is not changed)")
                target, archive_root, archive_name = staged_root, staged_root, ""
                from utils import include_build_dirs
                include_build_dirs()
        for note in archive_notes:
            logger.warning(f"Archive: {note}")

    # ── settings (all from config.yaml; filters/excludes were applied by load_config) ──

    smart = config.get("smart_review") or {}
    perf = config.get("performance") or {}
    cache_cfg = config.get("cache") or {}
    triage = config.get("ai_triage") or {}

    semgrep_cfg = config.get("semgrep") or {}
    trivy_cfg = config.get("trivy") or {}

    dedup = bool(smart.get("deduplicate", True))
    dedup_mode = str(triage.get("dedup_mode", "pattern")).lower()
    ai_review_sevs = [str(s).upper() for s in (smart.get("review_severities") or ["CRITICAL", "HIGH"])]
    report_include = [str(s).upper() for s in ((config.get("reporting") or {}).get("include_severities")
                                               or ["CRITICAL", "HIGH", "MEDIUM"])]
    # whatever the AI is asked to review must also be reported (otherwise `--ai medium` silently does nothing)
    report_include = sorted(set(report_include) | set(ai_review_sevs), key=lambda x: SEV_ORDER.get(x, 9))
    docker_include = [str(s).upper() for s in ((config.get("reporting") or {}).get("dockerfile_include_severities")
                                               or report_include)]
    report_any = sorted(set(report_include) | set(docker_include), key=lambda x: SEV_ORDER.get(x, 9))
    max_ai = int(triage.get("max_findings", 40))
    ai_minutes = float(getattr(args, "ai_minutes", None) or triage.get("max_minutes", 0) or 0)
    chunk_size = int(triage.get("chunk_size", 25))

    use_cache = bool(cache_cfg.get("enabled", True)) and not (
        getattr(args, "no_cache", False) or getattr(args, "fresh", False) or os.environ.get("SCANNER_NO_CACHE"))
    cache = ScanCache(cache_cfg, use_cache)
    workers = int(perf.get("max_workers", 4))
    parallel = bool(perf.get("parallel_scanners", True))

    print("\n" + "=" * 60)
    print(" PROFESSIONAL SOURCE-CODE SECURITY SCANNER")
    print("=" * 60)
    print(f"  Semgrep extensions:   {semgrep_cfg.get('include_extensions', [])}")
    print(f"  Trivy misconfig:      {'Dockerfiles only' if trivy_cfg.get('misconfig', {}).get('enabled') else 'OFF'}")
    print(f"  Trivy SCA:            {'ON' if trivy_cfg.get('sca', {}).get('enabled') else 'OFF'}")
    print(f"  Trivy SBOM:           {'ON' if trivy_cfg.get('sbom', {}).get('enabled') else 'OFF'}")
    print(f"  AI reviews:           {ai_review_sevs}  (max {max_ai or 'unlimited'} per scan)")
    print(f"  Report shows:         {report_include}"
          + (f"  (Dockerfiles: {docker_include})" if docker_include != report_include else ""))
    print(f"  Dedup:                {('ON (' + dedup_mode + ')') if dedup else 'OFF'}")
    print(f"  Parallel scanners:    {'ON' if parallel else 'OFF'}   Result cache: {'ON' if use_cache else 'OFF'}")
    print("=" * 60 + "\n")

    db = DatabaseManager(config["database"]["path"])
    proj_id = db.get_or_create_project(project_label)
    llm_models = config["llm"].get("models") or [config["llm"].get("model", "")]
    scan_id = db.create_scan(
        proj_id, ", ".join(llm_models),
        hashlib.sha256(json.dumps(config, default=str).encode()).hexdigest()[:16]
    )
    _CURRENT_SCAN.update({"scan_id": scan_id, "db": str(getattr(db, "db_path", "") or
                                                        (config.get("database") or {}).get("path", ""))})

    ai_mode = config.get("ai_mode", {}) or {}
    ai_reviewer_enabled = bool(ai_mode.get("finding_reviewer", False))

    # ── [1] File discovery ──
    logger.info("[1/5] File Discovery (semgrep targets)")
    logger.info("-" * 40)
    project = walk_project(str(target))                 # ONE walk, shared by every scanner below
    mobile_roots = _mobile_roots(project["all"])
    if mobile_roots:
        before = len(project["semgrep"])
        project["semgrep"] = [p for p in project["semgrep"] if _mobile_code_file(p, mobile_roots)]
        logger.info(f"Mobile app(s): {len(mobile_roots)} - code rules run on the decompiled app code only "
                    f"({before - len(project['semgrep'])} resource / plist / string files left to the config, "
                    f"secret and library checks)")
    files = project["semgrep"]
    logger.info(f"Semgrep-eligible files: {len(files)}  (project files: {len(project['all'])}, "
                f"Dockerfiles: {len(project['dockerfiles'])})")
    logger.info("-" * 40 + "\n")

    # ── [2] Scanners in parallel ──
    logger.info("[2/5] Scanners (parallel)" if parallel else "[2/5] Scanners")
    logger.info("-" * 40)
    tools = config.get("tools", {}) or {}
    jobs: Dict[str, Callable] = {}
    if tools.get("semgrep", True) and semgrep_cfg.get("enabled", True):
        jar_cfg = semgrep_cfg.get("jar_decompile") or {}
        from jar_decompiler import trivy_cache_dir, ARCHIVE_EXTS
        jars = [p for p in project["all"] if p.name.lower().endswith(ARCHIVE_EXTS) and not _build_wrapper(p)] \
            if jar_cfg.get("enabled", True) else []
        jobs["semgrep"] = lambda: _job_semgrep(files, semgrep_cfg, cache, float(cache_cfg.get("semgrep_ttl_days", 7)),
                                               jars, trivy_cache_dir(config))
    java_archives = [p for p in project["all"] if p.name.lower().endswith((".jar", ".war", ".ear")) and not _build_wrapper(p)]
    if tools.get("spotbugs", True) and java_archives:
        jobs["spotbugs"] = lambda: _job_spotbugs(java_archives, config.get("spotbugs") or {})
    from utils import is_compose_file
    compose_files = [p for p in project["all"] if is_compose_file(p)]
    if tools.get("docker_review", True) and (project["dockerfiles"] or compose_files):
        from engines.docker_review import DockerReviewEngine
        jobs["docker"] = lambda: _job_engine(DockerReviewEngine(project["dockerfiles"], compose_files, str(target)))
    from engines.extra_tools import BanditEngine, GixyEngine, ShellCheckEngine, is_nginx_conf, is_shell_script
    from engines.config_review import ConfigReviewEngine
    py_files = [p for p in project["all"] if p.suffix.lower() == ".py"]
    nginx_files = [p for p in project["all"] if p.suffix.lower() in (".conf", ".nginx", ".template", ".tmpl", "")
                   and is_nginx_conf(p)]
    shell_files = [p for p in project["all"] if is_shell_script(p) and not _build_wrapper(p)]
    if tools.get("bandit", True) and py_files:
        jobs["bandit"] = lambda: _job_engine(BanditEngine(py_files, str(target)))
    if tools.get("gixy", True) and nginx_files:
        jobs["gixy"] = lambda: _job_engine(GixyEngine(nginx_files, str(target)))
    if tools.get("shellcheck", True) and shell_files:
        jobs["shellcheck"] = lambda: _job_engine(ShellCheckEngine(shell_files, str(target)))
    if tools.get("config_review", True):
        jobs["config"] = lambda: _job_engine(ConfigReviewEngine([p for p in project["all"] if not _build_wrapper(p)],
                                                                str(target)))
    if tools.get("mobile_review", True) and mobile_roots:
        from engines.mobile_review import MobileReviewEngine
        jobs["mobile"] = lambda: _job_engine(MobileReviewEngine(project["all"], str(target)))
    top_pkg = Path(project_label) if Path(project_label).is_file() else None
    if tools.get("mobsf", True) and mobile_roots and (config.get("mobsf") or {}).get("enabled", True):
        from engines.mobsf_engine import MobSFEngine
        jobs["mobsf"] = lambda: _job_engine(MobSFEngine(project["all"], str(target), config.get("mobsf") or {}, top_pkg))
    if tools.get("ghidra", True) and mobile_roots and (config.get("ghidra") or {}).get("enabled", True):
        from engines.ghidra_engine import GhidraEngine
        jobs["ghidra"] = lambda: _job_engine(GhidraEngine(project["all"], str(target), config.get("ghidra") or {}, top_pkg))
    if tools.get("android_lint", True) and any(p.name == "AndroidManifest.xml" and _mobile_root_of(p, mobile_roots) is None
                                               for p in project["all"]):
        from engines.lint_engine import AndroidLintEngine
        jobs["lint"] = lambda: _job_engine(AndroidLintEngine(project["all"], str(target), config.get("android_lint") or {},
                                                             mobile_roots))
    if tools.get("hadolint", True):
        jobs["hadolint"] = lambda: _job_engine(HadolintEngine(project["dockerfiles"]))
    if tools.get("gitleaks", True):
        jobs["gitleaks"] = lambda: _job_engine(GitleaksEngine(str(target)))
    if tools.get("trufflehog", True):
        from engines.trufflehog_engine import TruffleHogEngine
        jobs["trufflehog"] = lambda: _job_engine(TruffleHogEngine(str(target)))
    if tools.get("trivy", True):
        jobs["trivy"] = lambda: _job_trivy(target, config, trivy_cfg, cache, float(cache_cfg.get("trivy_ttl_hours", 12)),
                                           project)

    ai_review_stats: Dict = {}
    # MobSF and Ghidra are heavy (MobSF runs its own jadx, Ghidra its own analysis): run in parallel with Semgrep they
    # slowed each other down many times over, so they run after the other scanners, one after the other.
    heavy = {k: jobs.pop(k) for k in ("mobsf", "ghidra") if k in jobs}
    results = _run_jobs(jobs, workers, parallel)
    if heavy:
        results.update(_run_jobs(heavy, 1, False))

    all_findings: List[Dict] = []
    for name in ("semgrep", "spotbugs", "bandit", "docker", "gixy", "shellcheck", "config", "mobile", "mobsf", "ghidra",
                 "lint", "hadolint", "gitleaks", "trivy"):                                          # fixed order = stable output
        if name in results:
            res, secs, info = results[name]
            res, _dropped = normalize_findings(res, name)              # one schema for every scanner
            if name == "semgrep":
                res, n_off = _mobile_rule_filter(res, mobile_roots, config.get("mobile") or {})
                if n_off:
                    info = (info + "; " if info else "") + f"{n_off} server-side rule hit(s) in decompiled app code dropped"
            if archive_root is not None:
                _show_archive_paths(res, archive_root, archive_name)
            results[name] = (res, secs, info)
            all_findings.extend(res)
            logger.info(f"  {name:<9} {len(res):>5} findings  {secs:6.1f}s  {info}")
    if "mobsf" in results:
        from engines.mobsf_engine import merge_confirmations
        all_findings, n_conf = merge_confirmations(all_findings)
        if n_conf:
            logger.info(f"  {n_conf} MobSF result(s) repeated our own findings: kept once, marked 'confirmed by MobSF'")
    if "spotbugs" in results:
        all_findings, n_merged = _merge_bytecode_findings(all_findings, Path(cache.dir))
        if n_merged:
            logger.info(f"  {n_merged} SpotBugs finding(s) matched a Semgrep finding in the same class: kept once, "
                        f"marked 'confirmed by bytecode analysis' (HIGH confidence)")
    cache.save()
    scan_secs = time.time() - t_start
    logger.info(f"Scanners finished in {scan_secs:.1f}s (wall clock)")
    logger.info("-" * 40 + "\n")

    # ── [3] Evidence, filters ──
    logger.info("[3/5] Evidence & filters")
    logger.info("-" * 40)

    def enrich(f: Dict) -> Dict:
        try:
            f["evidence"] = extract_security_context(f["absolute_path"], f["line"], context_lines=5)["snippet"]
        except Exception:
            f.setdefault("evidence", "")
        return f

    # Dependency (SCA) findings go to their own report: no source evidence, no code filters, no LLM
    sca_f = [f for f in all_findings if lane_of(f) == "sca"]
    all_findings = [f for f in all_findings if lane_of(f) != "sca"]
    for f in sca_f:
        f["lane"] = "sca"
        f.update(triage_sca(f))
    with ThreadPoolExecutor(max_workers=max(1, min(8, workers * 2))) as ex:
        enriched = list(ex.map(enrich, all_findings))

    enriched = filter_findings(enriched)
    logger.info(f"After exclude filter: {len(enriched)}")

    enriched, dropped = _filter_by_report_severity(enriched, report_include, docker_include)
    logger.info(f"After report-severity filter ({report_include}"
                + (f", Dockerfiles {docker_include}" if docker_include != report_include else "")
                + f"): {len(enriched)} (dropped {dropped} not in report)")

    # ── [4] Dedup ──
    enriched, correlated = _correlate(enriched)
    if correlated:
        logger.info(f"Cross-scanner correlation: {correlated} finding(s) merged into the same site reported by another tool")
    if dedup:
        enriched, original = _merge_duplicates(enriched, dedup_mode)
        multi = sum(1 for f in enriched if f.get("duplicate_count", 1) > 1)
        logger.info(f"Dedup ({dedup_mode}): {original} → {len(enriched)} unique ({multi} with several locations)")
    logger.info("-" * 40 + "\n")

    # ── [5] Triage ──
    logger.info("[4/5] Triage & AI validation")
    logger.info("-" * 40)
    _, secret_f, code_f = route(enriched)               # secrets + Dockerfile config: deterministic, never sent to the LLM
    logger.info(f"Lanes: {len(sca_f)} dependency (SCA), {len(secret_f)} secret/config (rules), {len(code_f)} code "
                f"-> only code goes to the LLM")
    lane_done = sca_f + secret_f
    candidates, others = [], []
    for f in code_f:
        (candidates if str(f.get("severity", "")).upper() in ai_review_sevs else others).append(f)

    # most dangerous first, so that the AI budget is spent where it matters
    candidates = order_for_ai(candidates)
    validator: Optional[AIValidator] = AIValidator(config["llm"]) if (ai_reviewer_enabled and candidates) else None
    cached_n = 0
    if max_ai > 0 and validator is not None:
        # the budget counts only findings that need a NEW LLM call: already-reviewed, unchanged findings are free,
        # so every scan moves on to the next most important ones
        to_review, over_budget, fresh = [], [], 0
        for f in candidates:
            if validator.is_cached(f):
                to_review.append(f); cached_n += 1
            elif fresh < max_ai:
                to_review.append(f); fresh += 1
            else:
                over_budget.append(f)
    else:
        to_review, over_budget = (candidates[:max_ai], candidates[max_ai:]) if max_ai > 0 else (candidates, [])

    unreviewed: List[Dict] = []
    for f in others:
        f.update({"ai_verdict": "NOT_REVIEWED", "ai_confidence": "N/A", "ai_review_status": "SKIPPED", "llm_model": "N/A",
                  "ai_reason": f"AI skipped (severity {f.get('severity')} not in {ai_review_sevs})"})
        unreviewed.append(f)
    for f in over_budget:
        f.update({"ai_verdict": "NOT_REVIEWED", "ai_confidence": "N/A", "ai_review_status": "SKIPPED", "llm_model": "N/A",
                  "ai_reason": f"Queued for the next scan (AI budget: {max_ai} new reviews per scan, most important first)"})
        unreviewed.append(f)

    logger.info(f"AI review: {len(to_review)} ({cached_n} already reviewed, free), queued for next scan: "
                f"{len(over_budget)}, not eligible: {len(others)}")
    explicit_ai = getattr(args, "ai_level", None) is not None
    if ai_reviewer_enabled and (to_review or explicit_ai):
        _print_ai_selection(to_review, others, over_budget,
                            ai_review_sevs, max_ai, explicit_ai)
        if explicit_ai and not to_review:
            print(" No findings with the selected severities - nothing to review.\n")
    missing = [x for x in ai_review_sevs if x not in report_include]
    if missing and explicit_ai:
        print(f" Note: {', '.join(missing)} are not shown in the report (reporting.include_severities), so they were never reviewed.")

    reviewed: List[Dict] = []
    ai_stats: Dict = {}
    gov_summary: Dict = {}
    if ai_reviewer_enabled and to_review and validator is not None:
        governor = ResourceGovernor(config.get("resource_governor"), validator.max_workers)
        validator.set_governor(governor)
        logger.info(f"Machine: {governor.describe()}")
        governor.wait_until_cool("before AI phase")
        ok, msg = validator.preflight()
        if not ok:
            logger.error(f"AI validation skipped: {msg}")
            print(f"\n ⚠️  AI review could not start: {msg}\n    The scan continues with the scanners' own results. "
                  f"Run `python main.py doctor` to check Ollama and the model.\n")
            for f in to_review:
                f.update({"ai_verdict": "NEEDS_REVIEW", "ai_confidence": "N/A", "ai_review_status": "SKIPPED",
                          "llm_model": "N/A", "ai_reason": f"AI unavailable: {msg}"})
            unreviewed.extend(to_review)
        else:
            validator.warmup()
            reviewed = _validate_in_chunks(validator, to_review, chunk_size,
                                        time.time() + ai_minutes * 60 if ai_minutes > 0 else 0.0)
            gov_summary = governor.summary()
            ai_stats = dict(validator.stats)
            if reviewed:
                _print_ai_results(reviewed)
            done_ids = {(r.get("absolute_path"), r.get("line"), r.get("rule_id")) for r in reviewed}
            for f in to_review:                                  # anything interrupted must not vanish
                if (f.get("absolute_path"), f.get("line"), f.get("rule_id")) not in done_ids:
                    f.update({"ai_verdict": "NEEDS_REVIEW", "ai_confidence": "N/A", "ai_review_status": "SKIPPED",
                              "llm_model": "N/A", "ai_reason": "Not reviewed yet (AI time budget / interrupted) - queued for the next scan"})
                    unreviewed.append(f)
    elif to_review:
        for f in to_review:
            f.update({"ai_verdict": "NEEDS_REVIEW", "ai_confidence": "N/A", "ai_reason": "AI reviewer disabled",
                      "ai_review_status": "SKIPPED", "llm_model": "N/A"})
        unreviewed.extend(to_review)
    logger.info("-" * 40 + "\n")

    validated = reviewed + unreviewed + lane_done

    # occurrence index for findings whose flagged line is identical (same file + rule): keeps their ids distinct
    occ: Dict[Tuple, int] = {}
    for f in sorted(validated, key=lambda x: (str(x.get("absolute_path", "")), int(x.get("line") or 0))):
        k = (f.get("absolute_path"), f.get("rule_id"), _code_shape(_flagged_line(f)))
        f["occurrence"] = occ.get(k, 0)
        occ[k] = f["occurrence"] + 1
    logger.info(f"Total findings to save: {len(validated)}")
    # finding ids ignore the single top folder of an archive ('Payments-1.2.4/src/A.java' -> 'src/A.java'), so the
    # next version of the code (Payments-1.2.5/...) keeps the same ids - needed for revalidation by id
    top = _single_top_dir(archive_root) if archive_root is not None else None
    if top:
        from database import portable_path
        for f in validated:
            pp = portable_path(f)
            if pp.startswith(top + "/"):
                f["id_path"] = pp[len(top) + 1:]

    # ── [6] Save + sync AI results + report ──
    by_fid: Dict[str, Dict] = {}
    ai_updates = []
    conn = db._get_conn()                      # ONE connection + ONE commit for all upserts (was one fsync per finding)
    for f in validated:
        try:
            fid = db.upsert_finding(f, proj_id, scan_id, conn=conn)
            f["finding_id"] = fid
            by_fid[fid] = f
            # upsert_finding keeps the OLD AI fields of an unchanged finding -> write this scan's verdict explicitly
            if f.get("ai_review_status") in ("CONFIRMED", "DISAGREED", "UNAVAILABLE", "SKIPPED", "SCA_RULE", "SECRET_RULE", "CONFIG_RULE") \
                    and f.get("llm_model") not in (None, "", "N/A"):
                ai_updates.append((f.get("ai_verdict", "NEEDS_REVIEW"), f.get("ai_confidence", "LOW"),
                                   f.get("ai_reason", ""), f.get("ai_remediation", ""), fid))
        except Exception as e:
            logger.warning(f"upsert_finding failed: {e}")
    conn.commit()
    if ai_updates:
        conn.executemany(
            "UPDATE findings SET ai_verdict=?, ai_confidence=?, ai_reason=?, ai_remediation=? WHERE finding_id=?",
            ai_updates)
        conn.commit()
    scanner_problems = {n: info for n, (_r, _s, info) in results.items()
                        if str(info).startswith(("FAILED", "PARTIAL"))}
    scan_status = "COMPLETED_WITH_ERRORS" if scanner_problems else "COMPLETED"
    conn.execute(
        "UPDATE scans SET status=?, completed_at=CURRENT_TIMESTAMP, "
        "files_scanned=?, finding_count=? WHERE scan_id=?",
        (scan_status, len(files), len(validated), scan_id)
    )
    conn.commit()
    conn.close()

    # fixed-finding tracking: open findings of scanners that finished OK but were not reported again
    ok_scanners = {n for n, (_r, _s, info) in results.items() if not str(info).startswith(("FAILED", "PARTIAL"))}
    if getattr(args, "sca_only", False):
        ok_scanners = set()          # only part of Trivy ran: never mark other findings as fixed
    delta = db.scan_delta(scan_id)
    delta.update(db.mark_unseen(proj_id, scan_id, ok_scanners, report_any))
    logger.info(f"Since last scan: {delta['new']} new, {delta['persisting']} still present, "
                f"{delta['potentially_fixed']} no longer detected, {delta['resolved']} confirmed fixed, "
                f"{delta['reappeared'] + delta['regression']} came back")

    scan_data = db.get_scan_data(scan_id, severity_filter=report_any)
    scan_data["delta"] = delta
    scan_data["findings"] = [r for r in scan_data.get("findings", [])
                             if (by_fid.get(r.get("finding_id")) or {}).get("lane") != "sca"]      # code report = code only
    sca_wanted = bool(trivy_cfg.get("sca", {}).get("enabled", True)) and "trivy" in results
    scan_data["sca_report_link"] = "sca_report.html" if (sca_f or sca_wanted) else ""
    for row in scan_data.get("findings", []):
        src = by_fid.get(row.get("finding_id"))
        if not src:
            continue
        for k in REPORT_EXTRA_KEYS:
            if src.get(k) not in (None, ""):
                row[k] = src[k]
        if src.get("llm_model") not in (None, "", "N/A"):          # reviewed in THIS scan -> show this scan's verdict
            for k in ("ai_verdict", "ai_confidence", "ai_reason", "ai_remediation"):
                if k in src:
                    row[k] = src[k]
    # ── revalidation: only the given finding ids (Fixed / Not fixed) or only some severities ──
    reval_ids = _parse_ids(getattr(args, "revalidate", None))
    sev_only = _parse_sevs(getattr(args, "severity", None))
    revalidation = None
    if reval_ids:
        scan_data["findings"], revalidation = _revalidate(db, scan_data.get("findings", []), reval_ids)
        sca_f = []                                     # ids are code findings: the library report is not part of it
        fixed = sum(1 for r in revalidation if r["result"] == "FIXED")
        logger.info(f"Revalidation of {len(reval_ids)} finding id(s): {fixed} fixed, "
                    f"{sum(1 for r in revalidation if r['result'] == 'NOT_FIXED')} not fixed, "
                    f"{sum(1 for r in revalidation if r['result'] == 'UNKNOWN')} unknown id(s)")
        if sev_only:
            logger.info("Revalidation by id: the severity filter is not used (the ids decide)")
    elif sev_only:
        before = len(scan_data.get("findings", []))
        scan_data["findings"] = [r for r in scan_data.get("findings", []) if str(r.get("severity", "")).upper() in sev_only]
        sca_f = [f for f in sca_f if str(f.get("severity", "")).upper() in sev_only]
        logger.info(f"Severity filter {sorted(sev_only)}: {len(scan_data['findings'])} of {before} code finding(s) kept")
    scan_data["revalidation"] = {"ids": reval_ids, "results": revalidation, "severities": sorted(sev_only)} \
        if (reval_ids or sev_only) else None
    ai_review_stats.update({"ai": ai_stats, "resource_governor": gov_summary,
                            "lanes": {"sca": len(sca_f), "secret": len(secret_f), "code": len(code_f)}, "over_budget": len(over_budget), "cache": use_cache,
                            "scan_seconds": round(scan_secs, 1)})
    scan_data["ai_review_stats"] = ai_review_stats
    scan_data["ai_mode"] = {"finding_reviewer": ai_reviewer_enabled}
    scan_data["smart_review"] = {
        "review_severities": ai_review_sevs,
        "report_include_severities": report_include,
        "dockerfile_include_severities": docker_include,
        "dedup_enabled": dedup,
    }

    if (config.get("reporting") or {}).get("group_same_file", True):
        before_n = len(scan_data.get("findings", []))
        scan_data["findings"], saved_n = _group_same_file(scan_data.get("findings", []))
        if saved_n:
            logger.info(f"Report: {saved_n} repeated finding(s) grouped under {before_n - saved_n} row(s) (same rule, same file)")
    _add_controls(scan_data.get("findings", []))
    report_path = ReportGenerator.generate(scan_data, config["reporting"]["output_dir"], "SCAN")
    if scan_data.get("revalidation"):
        (Path(report_path) / "revalidation.json").write_text(json.dumps(scan_data["revalidation"], indent=2, default=str),
                                                            encoding="utf-8")
        if revalidation:
            _print_revalidation(revalidation)

    sca_path = None
    if sca_f or sca_wanted:                      # always written, even with 0 findings (it also shows what was analysed)
        try:
            sca_path = build_sca_report(sca_f, target.name, report_path, TRIVY_META if "trivy" in results else None)
        except Exception as e:
            logger.warning(f"SCA report failed: {e}")

    summary_short = ""
    try:                                          # plain-words summary next to the HTML reports
        from plain_summary import build as build_plain_summary
        states = {}
        for n in ("semgrep", "spotbugs", "bandit", "docker", "gixy", "shellcheck", "config", "mobile", "mobsf", "ghidra", "lint", "gitleaks", "trufflehog", "hadolint",
                  "trivy"):
            if n in results:
                info = str(results[n][2])
                states[n] = ("FAILED - " if info.startswith("FAILED") else "PARTIAL - " if info.startswith("PARTIAL") else "OK") + \
                            (info.split(":", 1)[1].strip()[:120] if info.startswith(("FAILED", "PARTIAL")) and ":" in info else "")
        code_for_summary = [f for f in validated if lane_of(f) != "sca"]
        if reval_ids:
            code_for_summary = [r for r in scan_data.get("findings", []) if r.get("report_status") != "FIXED"]
        elif sev_only:
            code_for_summary = [f for f in code_for_summary if str(f.get("severity", "")).upper() in sev_only]
        if (config.get("reporting") or {}).get("group_same_file", True):
            code_for_summary, _ = _group_same_file(code_for_summary)
        full_text, summary_short = build_plain_summary(archive_name or target.name, scan_id, code_for_summary, sca_f, states)
        if revalidation:
            lines = ["REVALIDATION RESULT", "=" * 72]
            for r in revalidation:
                lines.append(f"  {r['id']:<22} {r['result']:<10} {str(r.get('severity') or ''):<9} {str(r.get('title') or '')[:60]}")
                if r.get("file"):
                    lines.append(f"  {'':<22} {r['file']}:{r.get('line')}   ({r.get('how')})")
            full_text = "\n".join(lines) + "\n\n" + full_text
        elif sev_only:
            full_text = f"REVALIDATION: only {', '.join(sorted(sev_only))} findings were checked\n\n" + full_text
        from engines.secure_coding import evaluate as _sc_eval, write_html as _sc_html, summary_block as _sc_sum
        _sc_results = _sc_eval(scan_data.get("findings", []))
        _sc_html(_sc_results, Path(report_path), target.name, scan_id)
        full_text += "\n" + _sc_sum(_sc_results) + "\n"
        (Path(report_path) / "SUMMARY.txt").write_text(full_text, encoding="utf-8")
    except Exception as e:
        logger.warning(f"plain summary failed: {e}")

    if reval_ids:
        _print_confirmed([r for r in scan_data.get("findings", []) if r.get("report_status") != "FIXED"])
    elif sev_only:
        _print_confirmed([f for f in validated if str(f.get("severity", "")).upper() in sev_only])
    else:
        _print_confirmed(validated)
    tp_high = [f for f in validated                      # exit code reflects CODE issues (CVEs are in the SCA report)
               if f.get("ai_verdict") == "TRUE_POSITIVE" and f.get("lane") != "sca"
               and f.get("severity") in ["CRITICAL", "HIGH"]]

    print("\n" + "=" * 60)
    print(" SCAN COMPLETED" + ("  (with scanner errors - see below)" if scanner_problems else ""))
    print("=" * 60)
    print(f"Scan ID:        {scan_id}   status: {scan_status}")
    for n in ("semgrep", "spotbugs", "bandit", "docker", "gixy", "shellcheck", "config", "mobile", "mobsf", "ghidra", "lint", "gitleaks", "trufflehog", "hadolint",
              "trivy"):
        if n in results:
            info = str(results[n][2])
            state = "FAILED" if info.startswith("FAILED") else "PARTIAL" if info.startswith("PARTIAL") else "OK"
            detail = info.split(":", 1)[1].strip() if state != "OK" and ":" in info else ""
            print(f"  {n:<9} {state:<8}{('  ' + detail[:150]) if detail else ''}")
    print(f"Files Scanned:  {len(files)}")
    print(f"After filters:  {len(validated)} findings")
    print(f"SCA / Rules:    {len(sca_f)} / {len(secret_f)} (dependency / secret+Dockerfile, no LLM)")
    if gov_summary.get("pauses"):
        print(f"Cool-down:      {gov_summary['pauses']} pause(s), {gov_summary['paused_seconds']}s  (peak GPU {gov_summary['peak_gpu_temp']}°C)")
    print(f"AI Reviewed:    {len(reviewed)}" + (f"  ({ai_stats.get('cache_hits', 0)} from cache)" if ai_stats else ""))
    print(f"Not reviewed:   {len(unreviewed)}")
    print(f"Since last scan: {delta['new']} new | {delta['persisting']} still present | "
          f"{delta['potentially_fixed'] + delta['resolved']} fixed (no longer detected) | "
          f"{delta['reappeared'] + delta['regression']} came back")
    print(f"True Pos (H/C): {len(tp_high)}")
    print(f"Total time:     {time.time() - t_start:.1f}s")
    if summary_short:
        print("\n" + summary_short + "\n")
        print(f"Plain summary:  {report_path}/SUMMARY.txt")
    print(f"Code report:    {report_path}/index.html")
    if sca_path:
        analysed = sum(c.get("packages", 0) for c in (TRIVY_META or {}).get("coverage", []))
        _real = [f for f in sca_f if f.get("rule_id") != "OUTDATED-COMPONENT"]
        _old = {(f.get("package_name"), f.get("installed_version")) for f in sca_f if f.get("rule_id") == "OUTDATED-COMPONENT"}
        print(f"SCA report:     {sca_path}   ({len({(f.get('package_name'), f.get('installed_version')) for f in _real})} vulnerable packages, "
              f"{len(_real)} advisories, {len(_old)} outdated, {analysed} packages analysed)")
        for w in (TRIVY_META or {}).get("warnings", []):
            print(f"  ⚠️  {w}")
    print(f"Dashboard JSON: {report_path}/dashboard_upload.json")
    print("=" * 60 + "\n")

    sys.exit(0 if len(tp_high) == 0 else 1)


# ── compliance mapping (report only): CWE -> NIST 800-53 controls and Secure Coding Practices checklist ──
_CONTROLS: Dict = {}


def controls_for(cwe_text: str) -> str:
    """'CWE-89: SQL Injection' -> 'NIST 800-53: SI-10, SA-11 | Secure coding: Database security ...'. Empty if unknown."""
    if not _CONTROLS:
        try:
            import yaml
            _CONTROLS.update((yaml.safe_load((Path(__file__).resolve().parent.parent / "rules" / "compliance" / "cwe_controls.yml").read_text(encoding="utf-8"))
                              or {}).get("map") or {})
        except Exception:
            _CONTROLS["_"] = {}
    m = re.search(r"CWE-(\d+)", str(cwe_text or ""))
    row = _CONTROLS.get(m.group(1)) if m else None
    if not row:
        return ""
    parts = [f"NIST 800-53: {row.get('nist', '')}", f"Secure coding: {row.get('checklist', '')}"]
    if row.get("masvs"):
        parts.append(f"MASVS: {row['masvs']}")
    return " | ".join(parts)


def _add_controls(rows: List[Dict]) -> None:
    for r in rows:
        if not r.get("controls"):
            r["controls"] = controls_for(r.get("cwe", ""))
