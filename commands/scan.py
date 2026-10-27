# secscanner/commands/scan.py
"""Scan - parallel scanners, safe result cache, pattern dedup, strict + bounded AI triage.

Pipeline
  [1] file discovery
  [2] Semgrep + Hadolint + Gitleaks + Trivy (+ AI file finder) run IN PARALLEL
        - Semgrep re-scans only files whose content (or the rules) changed
        - Trivy is re-run only when a dependency manifest changed (or the cache expired)
  [3] evidence snippets -> exclude filter -> severity filter
  [4] de-duplication: same rule + same code pattern in N files  ->  1 finding with N locations
  [5] triage: whitelist -> auto TRUE_POSITIVE, AI (budgeted, most severe first), everything else NOT_REVIEWED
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
import yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from database import DatabaseManager
from utils import (
    get_semgrep_files, filter_findings, extract_security_context,
    load_scan_rules,
)
from engines.semgrep_engine import SemgrepEngine
from engines.hadolint_engine import HadolintEngine
from engines.gitleaks_engine import GitleaksEngine
from engines.trivy_engine import TrivyEngine
from ai_validator import AIValidator
from resource_governor import ResourceGovernor
from triage import route, order_for_ai, triage_sca, lane_of
from sca_reporter import build_sca_report
from ai_file_reviewer import AIFileReviewer
from report_generator import ReportGenerator

logger = logging.getLogger(__name__)

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# keys the database does not store but the report needs (copied onto the report rows)
REPORT_EXTRA_KEYS = (
    "ai_description", "ai_impact", "ai_evidence", "ai_explanation", "ai_source", "ai_sink",
    "ai_sanitization", "ai_confidence_score", "ai_severity", "ai_review_status", "ai_context_level",
    "ai_model", "ai_origin", "llm_model", "llm_reviewer_model", "duplicate_count", "duplicate_locations",
)
# files that define dependencies: when none changed, Trivy results are still valid
TRIVY_MANIFESTS = {
    "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "requirements.txt", "pipfile.lock", "poetry.lock",
    "go.mod", "go.sum", "cargo.lock", "gemfile.lock", "composer.lock", "packages.config",
    "packages.lock.json", "directory.packages.props", "docker-compose.yml", "docker-compose.yaml",
}


# ═══════════════════════════════════════════════════════════
# CONFIG HELPERS
# ═══════════════════════════════════════════════════════════

def _load_scan_rules(path: str = "scan_rules.yaml") -> Dict:
    p = Path(path)
    if not p.exists():
        return {}
    try:
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as e:
        logger.warning(f"scan_rules.yaml parse error: {e}")
        return {}


def _filter_by_report_severity(findings: List[Dict], include_sevs: List[str]) -> Tuple[List[Dict], int]:
    if not include_sevs:
        return findings, 0
    keep = [f for f in findings if str(f.get("severity", "")).upper() in include_sevs]
    return keep, len(findings) - len(keep)


def _is_whitelisted(finding: Dict, whitelist: List[str]) -> bool:
    if not whitelist:
        return False
    blob = " ".join(str(finding.get(k, "")) for k in
                    ("rule_id", "message", "title", "description", "cwe")).lower()
    return any(w.lower() in blob for w in whitelist)


def _slow_cfg(config: Dict) -> Dict:
    sm = (config or {}).get("slow_mode") or {}
    return {
        "enabled":                bool(sm.get("enabled", False)),
        "delay_between_findings": int(sm.get("delay_between_findings", 0)),
        "batch_size":             max(1, int(sm.get("batch_size", 10))),
        "long_pause_after_batch": int(sm.get("long_pause_after_batch", 120)),
        "pause_before_start":     int(sm.get("pause_before_start", 0)),
    }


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
        of scan_rules.yaml change. Entries also expire (registry rule packs such as p/owasp-top-ten update online).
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
        for fd in findings:
            grouped.setdefault(str(fd.get("absolute_path", "")), []).append(fd)
        now = time.time()
        for f in files:
            abs_p = str(Path(f).resolve())
            sg["files"][abs_p] = {"sha": self.file_sha(Path(abs_p)), "ts": now, "findings": grouped.get(abs_p, [])}

    # ---- trivy
    def trivy_get(self, key: str, ttl_hours: float) -> Optional[List[Dict]]:
        e = self.data["trivy"].get(key)
        if e and time.time() - e.get("ts", 0) < ttl_hours * 3600:
            return json.loads(json.dumps(e["findings"]))
        return None

    def trivy_put(self, key: str, findings: List[Dict]) -> None:
        self.data["trivy"] = {key: {"ts": time.time(), "findings": findings}}     # keep only the latest key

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
    for extra in ("engines/semgrep_engine.py",):
        ep = Path(extra)
        if ep.exists():
            h.update(ep.read_bytes())
    h.update(json.dumps(semgrep_cfg, sort_keys=True, default=str).encode())
    h.update(_semgrep_version().encode())
    return h.hexdigest()[:24]


def _trivy_cache_key(target: Path, config: Dict, trivy_rules: Dict, cache: ScanCache) -> str:
    skip = set((config.get("scanner") or {}).get("exclude_dirs") or []) | set(scan_exclude_dirs())
    h = hashlib.sha256(b"trivy-cache-v3")
    for root, dirs, names in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for n in sorted(names):
            low = n.lower()
            if low in TRIVY_MANIFESTS or low.startswith("dockerfile") or low.endswith((".csproj", ".fsproj", ".vbproj", ".dockerfile")):
                p = Path(root) / n
                h.update(str(p.relative_to(target)).encode())
                h.update(cache.file_sha(p).encode())
    h.update(json.dumps([config.get("trivy"), trivy_rules], sort_keys=True, default=str).encode())
    return h.hexdigest()[:24]


# ═══════════════════════════════════════════════════════════
# DUPLICATE MERGE  (same weakness, N places -> 1 finding, N locations)
# ═══════════════════════════════════════════════════════════

_STR_LIT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')
_FLAG_LINE = re.compile(r"^>>>\s*\d+ \| ?(.*)$", re.M)


def _flagged_line(f: Dict) -> str:
    m = _FLAG_LINE.search(f.get("evidence") or "")
    return m.group(1) if m else ""


def _code_shape(text: str) -> str:
    """Flagged line with string literals / numbers / spacing removed: 'same code, different constants' collapses."""
    t = _STR_LIT.sub('""', text or "")
    t = re.sub(r"\d+(?:\.\d+)?", "0", t)
    return re.sub(r"\s+", " ", t).strip().lower()[:200]


def _merge_duplicates(findings: List[Dict], mode: str = "pattern") -> Tuple[List[Dict], int]:
    """mode 'pattern' (default): rule + message + code shape.   mode 'rule': rule + message only (old behaviour)."""
    original = len(findings)
    groups: Dict[str, List[Dict]] = {}
    for f in findings:
        rid = str(f.get("rule_id", "")).strip()
        msg = re.sub(r"\d+", "0", " ".join(str(f.get("message", "") or "").split())[:160].lower())
        key = f"{rid}||{msg}"
        if mode == "pattern":
            shape = _code_shape(_flagged_line(f))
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
            loc_key = (it.get("absolute_path") or it.get("relative_path"), it.get("line", 0))
            if loc_key in seen:
                continue
            seen.add(loc_key)
            locations.append({"path": it.get("relative_path", ""), "absolute_path": it.get("absolute_path", ""),
                              "line": it.get("line", 0), "snippet": _flagged_line(it)[:160]})
        primary["duplicate_count"] = len(locations)
        primary["duplicate_locations"] = locations[:500]
        merged.append(primary)
    return merged, original


def _drop_ai_duplicates(findings: List[Dict]) -> Tuple[List[Dict], int]:
    """An AI-found lead that points at the same weakness (same file, CWE, line +/-2) as a tool finding adds nothing."""
    def cwe_no(f):
        m = re.search(r"CWE-(\d+)", str(f.get("cwe", "")))
        return m.group(1) if m else ""

    known: Dict[Tuple[str, str], List[int]] = {}
    for f in findings:
        if f.get("tool") != "ai_file_review":
            known.setdefault((str(f.get("absolute_path", "")), cwe_no(f)), []).append(int(f.get("line") or 0))
    keep, dropped = [], 0
    for f in findings:
        if f.get("tool") == "ai_file_review":
            path, c, line = str(f.get("absolute_path", "")), cwe_no(f), int(f.get("line") or 0)
            if any(abs(line - l) <= 2 for (kp, kc), ls in known.items()
                   if kp == path and (kc == c or not c or not kc) for l in ls):
                dropped += 1
                continue
        keep.append(f)
    return keep, dropped


# ═══════════════════════════════════════════════════════════
# SLOW MODE / PACING
# ═══════════════════════════════════════════════════════════

def _sleep(seconds: int, reason: str = ""):
    if seconds <= 0:
        return
    print(f"    ⏸  Sleeping {seconds}s" + (f" ({reason})" if reason else ""), flush=True)
    for remaining in range(seconds, 0, -1):
        mins, secs = divmod(remaining, 60)
        sys.stdout.write(f"\r    ⏳ {mins:02d}:{secs:02d} remaining... ")
        sys.stdout.flush()
        time.sleep(1)
    sys.stdout.write("\r" + " " * 60 + "\r")
    sys.stdout.flush()


def _validate_in_chunks(validator: AIValidator, items: List[Dict], sm: Dict, chunk_size: int,
                        deadline: float = 0.0) -> List[Dict]:
    """Validate in chunks (two-phase inside each chunk). Returns results for every item that was processed.

    * normal mode : chunks of `chunk_size`; the LLM cache is saved after every chunk and Ctrl+C keeps the progress.
    * slow mode   : chunks of slow_mode.batch_size with a cool-down pause between chunks; if
                    slow_mode.delay_between_findings > 0 the old one-finding-at-a-time mode is used.
    """
    results: List[Dict] = []
    total = len(items)
    try:
        if sm["enabled"] and sm["delay_between_findings"] > 0:
            for i, f in enumerate(items, 1):
                pos = (i - 1) % sm["batch_size"] + 1
                print("─" * 70)
                print(f"[{i}/{total}]  {f.get('relative_path', '')}:{f.get('line', 0)}  {f.get('rule_id', '')}")
                t0 = time.time()
                sr = validator.validate_batch([f])
                results.append(sr[0] if sr else {**f, "ai_verdict": "NEEDS_REVIEW", "ai_confidence": "LOW"})
                print(f"    → {results[-1].get('ai_verdict', '?')}  ({time.time() - t0:.1f}s)")
                if i < total:
                    _sleep(sm["long_pause_after_batch"] if pos == sm["batch_size"] else sm["delay_between_findings"],
                           "batch cool-down" if pos == sm["batch_size"] else "between items")
            return results

        size = sm["batch_size"] if sm["enabled"] else max(1, chunk_size)
        for start in range(0, total, size):
            if deadline and time.time() > deadline:
                print(f"  ⏱  AI time budget reached - {total - start} lower-priority finding(s) stay queued for the next scan.")
                break
            chunk = items[start:start + size]
            print(f"  AI chunk {start // size + 1}/{(total + size - 1) // size}  ({start + 1}-{start + len(chunk)} of {total})", flush=True)
            results.extend(validator.validate_batch(chunk))
            if sm["enabled"] and start + size < total:
                _sleep(sm["long_pause_after_batch"], "batch cool-down")
    except KeyboardInterrupt:
        print(f"\n⚠️  Interrupted. {len(results)}/{total} findings were validated; the rest stay NOT_REVIEWED.")
    return results


# ═══════════════════════════════════════════════════════════
# SCANNER JOBS (run in parallel)
# ═══════════════════════════════════════════════════════════

def _job_semgrep(files: List[Path], semgrep_cfg: Dict, cache: ScanCache, ttl_days: float) -> Tuple[List[Dict], str]:
    if not cache.enabled:
        eng = SemgrepEngine(files, semgrep_cfg)
        return eng.run(), f"{len(files)} files scanned"
    fp = _semgrep_fingerprint(semgrep_cfg)
    changed, cached, hits = cache.semgrep_split(files, fp, ttl_days)
    findings = list(cached)
    if changed:
        eng = SemgrepEngine(changed, semgrep_cfg)
        new = eng.run()
        if getattr(eng, "ok", False):
            cache.semgrep_store(changed, new, fp)
        else:
            logger.warning("Semgrep did not finish cleanly - its results are NOT cached")
        findings.extend(new)
    else:
        logger.info("[2/5] Semgrep: all files unchanged - using cached results")
    return findings, f"{len(changed)} scanned, {hits} from cache"


def _job_trivy(target: Path, config: Dict, trivy_rules: Dict, cache: ScanCache, ttl_hours: float) -> Tuple[List[Dict], str]:
    key = _trivy_cache_key(target, config, trivy_rules, cache) if cache.enabled else ""
    if key:
        hit = cache.trivy_get(key, ttl_hours)
        if hit is not None:
            logger.info("Trivy: no dependency/Dockerfile change - using cached results")
            return hit, "from cache"
    eng = TrivyEngine(str(target), config)
    res = eng.run()
    # engines without an `ok` flag are only cached when they returned something (never cache an unknown failure)
    if key and (getattr(eng, "ok", None) is True or (getattr(eng, "ok", None) is None and res)):
        cache.trivy_put(key, res)
    return res, "scanned"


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
    how = {"CONFIRMED": "AI", "DISAGREED": "AI", "WHITELIST": "rule", "SECRET_RULE": "rule"}
    for f in conf[:40]:
        print(f" [{str(f.get('severity', '')):<8}] {_LOC(f)}  {f.get('vulnerability_name') or f.get('rule_id', '')}  "
              f"(confirmed by {how.get(str(f.get('ai_review_status')), 'tool')})")
    if len(conf) > 40:
        print(f" ... and {len(conf) - 40} more (see the report)")
    print()


def cmd_scan(args, config: Dict):
    t_start = time.time()
    target = Path(args.target).resolve()
    if not target.exists():
        logger.error(f"Target path does not exist: {target}")
        sys.exit(3)

    # ── settings: config.yaml wins over scan_rules.yaml ──
    rules = _load_scan_rules("scan_rules.yaml")
    load_scan_rules("scan_rules.yaml")

    smart = config.get("smart_review") or {}
    perf = config.get("performance") or {}
    cache_cfg = config.get("cache") or {}
    triage = config.get("ai_triage") or {}

    semgrep_cfg = rules.get("semgrep") or {}
    trivy_cfg = rules.get("trivy") or {}
    ai_cfg = rules.get("ai_review") or {}
    rep_cfg = rules.get("report") or {}

    whitelist = list(rules.get("whitelist") or []) + list(smart.get("always_true_positive") or [])
    dedup = bool(smart.get("deduplicate", rules.get("deduplicate", True)))
    dedup_mode = str(triage.get("dedup_mode", "pattern")).lower()
    ai_review_sevs = [str(s).upper() for s in (smart.get("review_severities") or ai_cfg.get("review_severities")
                                               or ["CRITICAL", "HIGH"])]
    report_include = [str(s).upper() for s in ((config.get("reporting") or {}).get("include_severities")
                                               or rep_cfg.get("include_severities") or ["CRITICAL", "HIGH"])]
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
    print(f"  Report shows:         {report_include}")
    print(f"  Whitelist:            {len(whitelist)} rules")
    print(f"  Dedup:                {('ON (' + dedup_mode + ')') if dedup else 'OFF'}")
    print(f"  Parallel scanners:    {'ON' if parallel else 'OFF'}   Result cache: {'ON' if use_cache else 'OFF'}")
    print("=" * 60 + "\n")

    db = DatabaseManager(config["database"]["path"])
    proj_id = db.get_or_create_project(str(target))
    llm_models = config["llm"].get("models") or [config["llm"].get("model", "")]
    scan_id = db.create_scan(
        proj_id, ", ".join(llm_models),
        hashlib.sha256(json.dumps(config, default=str).encode()).hexdigest()[:16]
    )

    ai_mode = config.get("ai_mode", {}) or {}
    ai_finder_enabled = bool(ai_mode.get("vulnerability_finder", False))
    ai_reviewer_enabled = bool(ai_mode.get("finding_reviewer", False))
    sm = _slow_cfg(config)

    # ── [1] File discovery ──
    logger.info("[1/5] File Discovery (semgrep targets)")
    logger.info("-" * 40)
    files = get_semgrep_files(str(target))
    logger.info(f"Semgrep-eligible files: {len(files)}")
    logger.info("-" * 40 + "\n")

    # ── [2] Scanners in parallel ──
    logger.info("[2/5] Scanners (parallel)" if parallel else "[2/5] Scanners")
    logger.info("-" * 40)
    tools = config.get("tools", {}) or {}
    jobs: Dict[str, Callable] = {}
    if tools.get("semgrep", True) and semgrep_cfg.get("enabled", True):
        jobs["semgrep"] = lambda: _job_semgrep(files, semgrep_cfg, cache, float(cache_cfg.get("semgrep_ttl_days", 7)))
    if tools.get("hadolint", True):
        jobs["hadolint"] = lambda: (HadolintEngine(files).run(), "")
    if tools.get("gitleaks", True):
        jobs["gitleaks"] = lambda: (GitleaksEngine(str(target)).run(), "")
    if tools.get("trivy", True):
        jobs["trivy"] = lambda: _job_trivy(target, config, trivy_cfg, cache, float(cache_cfg.get("trivy_ttl_hours", 12)))

    ai_review_stats: Dict = {}
    finder_after = bool((config.get("ai_code_review") or {}).get("only_files_with_findings", False))

    def finder_job():
        reviewer = AIFileReviewer(config)
        ok, msg = reviewer.ai_validator.preflight()
        if not ok:
            logger.error(f"AI finder skipped: {msg}")
            return [], f"skipped ({msg})"
        selected = reviewer.select_files(files, flagged_paths=finder_flagged)
        ai_review_stats.update({"eligible": len(files), "selected": len(selected)})
        found = reviewer.review_files(selected) if selected else []
        return found, f"{len(selected)} files reviewed"

    finder_flagged: Optional[List[str]] = None
    if ai_finder_enabled and not finder_after:
        jobs["ai_finder"] = finder_job          # GPU work overlaps with the CPU-bound scanners

    results = _run_jobs(jobs, workers, parallel)

    if ai_finder_enabled and finder_after:
        finder_flagged = [f.get("absolute_path", "") for r in results.values() for f in r[0]]
        results.update(_run_jobs({"ai_finder": finder_job}, 1, False))
    if not ai_finder_enabled:
        logger.info("AI Vulnerability Finder: DISABLED")

    all_findings: List[Dict] = []
    for name in ("semgrep", "ai_finder", "hadolint", "gitleaks", "trivy"):        # fixed order = stable output
        if name in results:
            res, secs, info = results[name]
            all_findings.extend(res)
            logger.info(f"  {name:<9} {len(res):>5} findings  {secs:6.1f}s  {info}")
    cache.save()
    scan_secs = time.time() - t_start
    logger.info(f"Scanners finished in {scan_secs:.1f}s (wall clock)")
    logger.info("-" * 40 + "\n")

    # ── [3] Evidence, filters ──
    logger.info("[3/5] Evidence & filters")
    logger.info("-" * 40)

    def enrich(f: Dict) -> Dict:
        if f.get("tool") == "ai_file_review":
            return f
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

    enriched, dropped = _filter_by_report_severity(enriched, report_include)
    logger.info(f"After report-severity filter ({report_include}): {len(enriched)} (dropped {dropped} not in report)")

    # ── [4] Dedup ──
    enriched, ai_dup = _drop_ai_duplicates(enriched)
    if ai_dup:
        logger.info(f"Dropped {ai_dup} AI-found lead(s) that duplicate a tool finding")
    if dedup:
        enriched, original = _merge_duplicates(enriched, dedup_mode)
        multi = sum(1 for f in enriched if f.get("duplicate_count", 1) > 1)
        logger.info(f"Dedup ({dedup_mode}): {original} → {len(enriched)} unique ({multi} with several locations)")
    logger.info("-" * 40 + "\n")

    # ── [5] Triage ──
    logger.info("[4/5] Triage & AI validation")
    logger.info("-" * 40)
    _, secret_f, code_f = route(enriched)               # secrets: deterministic, never sent to the LLM
    logger.info(f"Lanes: {len(sca_f)} dependency (SCA), {len(secret_f)} secret, {len(code_f)} code -> only code goes to the LLM")
    lane_done = sca_f + secret_f
    whitelisted, candidates, others = [], [], []
    for f in code_f:
        sev = str(f.get("severity", "")).upper()
        if f.get("tool") != "ai_file_review" and _is_whitelisted(f, whitelist):
            whitelisted.append(f)
        elif sev in ai_review_sevs:
            candidates.append(f)
        else:
            others.append(f)

    for f in whitelisted:
        f.update({
            "ai_verdict": "TRUE_POSITIVE", "ai_confidence": "HIGH", "ai_confidence_score": 0.95,
            "ai_severity": f.get("severity", "HIGH"), "ai_reason": "Whitelisted rule — auto TRUE_POSITIVE",
            "ai_review_status": "WHITELIST", "llm_model": "whitelist",
        })

    # most severe first, so that the AI budget is spent where it matters
    candidates = order_for_ai(candidates)
    to_review, over_budget = (candidates[:max_ai], candidates[max_ai:]) if max_ai > 0 else (candidates, [])

    unreviewed: List[Dict] = []
    for f in others:
        if f.get("tool") == "ai_file_review":
            f["ai_reason"] = f"AI-found lead, not validated (severity {f.get('severity')} not in {ai_review_sevs})"
        else:
            f.update({"ai_verdict": "NOT_REVIEWED", "ai_confidence": "N/A",
                      "ai_reason": f"AI skipped (severity {f.get('severity')} not in {ai_review_sevs})"})
        f.update({"ai_review_status": "SKIPPED", "llm_model": "N/A"})
        unreviewed.append(f)
    for f in over_budget:
        f.update({"ai_verdict": "NOT_REVIEWED", "ai_confidence": "N/A", "ai_review_status": "SKIPPED", "llm_model": "N/A",
                  "ai_reason": f"AI skipped (budget: the {max_ai} most severe findings are reviewed per scan)"})
        unreviewed.append(f)

    logger.info(f"Whitelist: {len(whitelisted)}, AI review: {len(to_review)}, over AI budget: {len(over_budget)}, "
                f"not eligible: {len(others)}")
    explicit_ai = getattr(args, "ai_level", None) is not None
    if ai_reviewer_enabled and (to_review or explicit_ai):
        _print_ai_selection(to_review, [f for f in others if f.get("tool") != "ai_file_review"], over_budget,
                            ai_review_sevs, max_ai, explicit_ai)
        if explicit_ai and not to_review:
            print(" No findings with the selected severities - nothing to review.\n")
    missing = [x for x in ai_review_sevs if x not in report_include]
    if missing and explicit_ai:
        print(f" Note: {', '.join(missing)} are not shown in the report (reporting.include_severities), so they were never reviewed.")

    reviewed: List[Dict] = []
    ai_stats: Dict = {}
    gov_summary: Dict = {}
    if ai_reviewer_enabled and to_review:
        validator = AIValidator(config["llm"])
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
            if sm["enabled"] and sm["pause_before_start"] > 0:
                _sleep(sm["pause_before_start"], "Ctrl+C to abort")
            validator.warmup()
            reviewed = _validate_in_chunks(validator, to_review, sm, chunk_size,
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

    validated = whitelisted + reviewed + unreviewed + lane_done
    logger.info(f"Total findings to save: {len(validated)}")

    # ── [6] Save + sync AI results + report ──
    by_fid: Dict[str, Dict] = {}
    ai_updates = []
    for f in validated:
        try:
            fid = db.upsert_finding(f, proj_id, scan_id)
            f["finding_id"] = fid
            by_fid[fid] = f
            # upsert_finding keeps the OLD AI fields of an unchanged finding -> write this scan's verdict explicitly
            if f.get("ai_review_status") in ("CONFIRMED", "DISAGREED", "UNAVAILABLE", "WHITELIST", "SKIPPED", "SCA_RULE", "SECRET_RULE") \
                    and f.get("llm_model") not in (None, "", "N/A"):
                ai_updates.append((f.get("ai_verdict", "NEEDS_REVIEW"), f.get("ai_confidence", "LOW"),
                                   f.get("ai_reason", ""), f.get("ai_remediation", ""), fid))
        except Exception as e:
            logger.warning(f"upsert_finding failed: {e}")
    conn = db._get_conn()                      # opened only AFTER all upserts (SQLite allows one writer at a time)
    if ai_updates:
        conn.executemany(
            "UPDATE findings SET ai_verdict=?, ai_confidence=?, ai_reason=?, ai_remediation=? WHERE finding_id=?",
            ai_updates)
        conn.commit()
    conn.execute(
        "UPDATE scans SET status='COMPLETED', completed_at=CURRENT_TIMESTAMP, "
        "files_scanned=?, finding_count=? WHERE scan_id=?",
        (len(files), len(validated), scan_id)
    )
    conn.commit()
    conn.close()

    # fixed-finding tracking: open findings of scanners that finished OK but were not reported again
    ok_scanners = {n for n, (_r, _s, info) in results.items() if not str(info).startswith("FAILED")}
    delta = db.scan_delta(scan_id)
    delta.update(db.mark_unseen(proj_id, scan_id, ok_scanners))
    logger.info(f"Since last scan: {delta['new']} new, {delta['persisting']} still present, "
                f"{delta['potentially_fixed']} no longer detected, {delta['resolved']} confirmed fixed, "
                f"{delta['reappeared'] + delta['regression']} came back")

    scan_data = db.get_scan_data(scan_id, severity_filter=report_include)
    scan_data["delta"] = delta
    scan_data["findings"] = [r for r in scan_data.get("findings", [])
                             if (by_fid.get(r.get("finding_id")) or {}).get("lane") != "sca"]      # code report = code only
    scan_data["sca_report_link"] = "sca_report.html" if sca_f else ""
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
    ai_review_stats.update({"ai": ai_stats, "resource_governor": gov_summary,
                            "lanes": {"sca": len(sca_f), "secret": len(secret_f), "code": len(code_f)}, "over_budget": len(over_budget), "cache": use_cache,
                            "scan_seconds": round(scan_secs, 1)})
    scan_data["ai_review_stats"] = ai_review_stats
    scan_data["ai_mode"] = {"vulnerability_finder": ai_finder_enabled, "finding_reviewer": ai_reviewer_enabled}
    scan_data["slow_mode"] = sm
    scan_data["smart_review"] = {
        "review_severities": ai_review_sevs,
        "report_include_severities": report_include,
        "whitelist_count": len(whitelist),
        "dedup_enabled": dedup,
    }

    report_path = ReportGenerator.generate(scan_data, config["reporting"]["output_dir"], "SCAN")

    sca_path = None
    if sca_f:
        try:
            sca_path = build_sca_report(sca_f, target.name, report_path)
        except Exception as e:
            logger.warning(f"SCA report failed: {e}")

    _print_confirmed(validated)
    tp_high = [f for f in validated
               if f.get("ai_verdict") == "TRUE_POSITIVE"
               and f.get("severity") in ["CRITICAL", "HIGH"]]

    print("\n" + "=" * 60)
    print(" SCAN COMPLETED")
    print("=" * 60)
    print(f"Scan ID:        {scan_id}")
    print(f"Files Scanned:  {len(files)}")
    print(f"After filters:  {len(validated)} findings")
    print(f"Whitelisted:    {len(whitelisted)} (auto-TP)")
    print(f"SCA / Secrets:  {len(sca_f)} / {len(secret_f)} (rule-based, no LLM)")
    if gov_summary.get("pauses"):
        print(f"Cool-down:      {gov_summary['pauses']} pause(s), {gov_summary['paused_seconds']}s  (peak GPU {gov_summary['peak_gpu_temp']}°C)")
    print(f"AI Reviewed:    {len(reviewed)}" + (f"  ({ai_stats.get('cache_hits', 0)} from cache)" if ai_stats else ""))
    print(f"Not reviewed:   {len(unreviewed)}")
    print(f"Since last scan: {delta['new']} new | {delta['persisting']} still present | "
          f"{delta['potentially_fixed'] + delta['resolved']} fixed (no longer detected) | "
          f"{delta['reappeared'] + delta['regression']} came back")
    print(f"True Pos (H/C): {len(tp_high)}")
    print(f"Total time:     {time.time() - t_start:.1f}s")
    print(f"Code report:    {report_path}/index.html")
    if sca_path:
        print(f"SCA report:     {sca_path}   ({len({(f.get('package_name'), f.get('installed_version')) for f in sca_f})} packages, {len(sca_f)} advisories)")
    print(f"Dashboard JSON: {report_path}/dashboard_upload.json")
    print("=" * 60 + "\n")

    sys.exit(0 if len(tp_high) == 0 else 1)
