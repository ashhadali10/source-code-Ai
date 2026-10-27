# secscanner/commands/validate.py
"""`validate` - re-check findings after a fix.

Usage:  python main.py validate FIND-ABC123 FIND-DEF456
        python main.py validate src/api/UserController.java
        python main.py validate --all-open        (every open finding)
        add --force to ignore earlier validations

How it decides (the LLM is the LAST resort, not the first):
  1. File deleted                                     -> FIXED
  2. Semgrep (ONE run for all files) still matches the same rule near the finding
        and the flagged line is unchanged             -> NOT_FIXED   (no LLM)
        and the code changed                          -> NOT_FIXED   (no LLM, rule still matches)
  3. Secrets / Hadolint / Trivy-config findings: flagged line still there -> NOT_FIXED, gone -> FIXED (no LLM)
  4. Semgrep no longer matches AND the code changed   -> the LLM checks that it is a real remediation
  Findings whose code did not change since their last validation are skipped (resume support).
"""

import hashlib
import json
import logging
import re
import sys
import time
from datetime import datetime
from html import escape as html_escape
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from ai_validator import AIValidator
from database import DatabaseManager
from engines.semgrep_engine import SemgrepEngine
from resource_governor import ResourceGovernor
from triage import lane_of
from utils import load_scan_rules, load_excludes

logger = logging.getLogger(__name__)

ACTIVE = ("NEW", "OPEN", "CONFIRMED", "NOT_FIXED", "PARTIALLY_FIXED", "REGRESSION", "POTENTIALLY_FIXED")
_MARK = re.compile(r"^\s*>>>\s*(\d+)\s*\|\s?(.*)$")
_NUMBERED = re.compile(r"^\s*(?:>>>)?\s*\d+\s*\|\s?(.*)$")


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "")


def flagged_line_text(evidence: str) -> str:
    """The code of the flagged line, taken from the stored numbered evidence ('>>>  245 | code')."""
    for ln in str(evidence or "").splitlines():
        m = _MARK.match(ln)
        if m:
            return m.group(2).strip()
    return ""


def code_window(path: str, line: int, radius: int = 40) -> str:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    lo, hi = max(0, line - radius - 1), min(len(lines), line + radius)
    return "\n".join(f"{'>>>' if i + 1 == line else '   '} {i + 1:4d} | {lines[i]}" for i in range(lo, hi))


def _file_has(path: str, text: str) -> bool:
    if not text:
        return False
    target = _norm(text)
    try:
        return any(_norm(l) == target for l in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines())
    except OSError:
        return False


def _short_rule(rule_id: str) -> str:
    return str(rule_id or "").split(".")[-1]


# ───────────────────────────── static re-check (one Semgrep run)
def static_recheck(findings: List[Dict], semgrep_cfg: Dict) -> Tuple[Optional[Dict[str, List[Tuple[str, int]]]], str]:
    """-> ({abs_path: [(rule_short, line)]}, note). None = Semgrep unavailable / failed (result unknown)."""
    files = sorted({f["absolute_path"] for f in findings
                    if f.get("tool") == "semgrep" and f.get("absolute_path") and Path(f["absolute_path"]).exists()})
    if not files:
        return {}, "no Semgrep findings to re-check"
    eng = SemgrepEngine([Path(p) for p in files], semgrep_cfg)
    res = eng.run()
    if not eng.ok:
        return None, "Semgrep did not finish - static result unknown"
    out: Dict[str, List[Tuple[str, int]]] = {}
    for r in res:
        out.setdefault(str(Path(r["absolute_path"]).resolve()), []).append((_short_rule(r["rule_id"]), int(r.get("line") or 0)))
    return out, f"Semgrep re-checked {len(files)} file(s)"


def still_flagged(f: Dict, hits: Dict[str, List[Tuple[str, int]]]) -> bool:
    mine = _short_rule(f.get("rule_id"))
    line = int(f.get("line") or 0)
    return any(r == mine and abs(l - line) <= 40 for r, l in hits.get(str(Path(f["absolute_path"]).resolve()), []))


# ───────────────────────────── decision
def decide(f: Dict, hits: Optional[Dict], validator: Optional[AIValidator]) -> Dict:
    path, line = f.get("absolute_path", ""), int(f.get("line") or 0)
    old_code = f.get("evidence") or ""
    base = {"old_code": old_code, "new_code": "", "changes_detected": [], "via": "rules"}

    if not path or not Path(path).exists():
        return {**base, "verdict": "FIXED", "confidence": "MEDIUM",
                "reason": "The file no longer exists (removed or renamed). Confirm it was not moved."}

    new_code = code_window(path, line)
    base["new_code"] = new_code
    old_line = flagged_line_text(old_code)
    unchanged = _file_has(path, old_line)
    tool = str(f.get("tool", "")).lower()

    if tool != "semgrep":                                           # secrets / hadolint / trivy config
        if unchanged:
            return {**base, "verdict": "NOT_FIXED", "confidence": "HIGH",
                    "reason": "The flagged line is still in the file." +
                              (" Removing a secret from code is not enough: rotate it." if lane_of(f) == "secret" else "")}
        return {**base, "verdict": "FIXED", "confidence": "MEDIUM",
                "reason": "The flagged line is gone." +
                          (" Make sure the exposed secret was rotated and purged from git history." if lane_of(f) == "secret" else "")}

    if hits is None:
        flagged = None
    else:
        flagged = still_flagged(f, hits)
    if flagged and unchanged:
        return {**base, "verdict": "NOT_FIXED", "confidence": "HIGH",
                "reason": "Semgrep still reports this rule and the flagged line is unchanged."}
    if flagged:
        return {**base, "verdict": "NOT_FIXED", "confidence": "MEDIUM",
                "reason": "The code changed, but Semgrep still reports the same rule next to the original location."}

    # static clear (or unknown) -> only now is the LLM worth its time
    if validator is None:
        return {**base, "verdict": "FIXED" if flagged is False else "NEEDS_REVIEW",
                "confidence": "MEDIUM" if flagged is False else "LOW",
                "reason": ("Semgrep no longer reports this rule" if flagged is False else "Static re-check unavailable")
                          + "; the AI check was skipped."}
    res = validator.validate_fix(f, old_code, new_code, static_still_vulnerable=bool(flagged))
    return {**base, "via": "ai", "verdict": res.get("result", "NEEDS_REVIEW"), "confidence": res.get("confidence", "LOW"),
            "reason": res.get("reason", ""), "changes_detected": res.get("changes_detected", [])}


# ───────────────────────────── command
def _targets(args) -> Tuple[List[str], List[str]]:
    raw = args.target if isinstance(getattr(args, "target", None), list) else [getattr(args, "target", "")]
    ids, files = [], []
    for t in raw:
        for p in [x.strip() for x in str(t or "").replace(",", " ").split() if x.strip()]:
            (ids if p.upper().startswith("FIND-") else files).append(p)
    return ids, files


def cmd_validate(args, config: Dict):
    load_scan_rules("scan_rules.yaml")
    load_excludes(config)
    try:
        semgrep_cfg = (yaml.safe_load(Path("scan_rules.yaml").read_text(encoding="utf-8")) or {}).get("semgrep") or {}
    except Exception:
        semgrep_cfg = {}
    db = DatabaseManager(config["database"]["path"])

    ids, files = _targets(args)
    if getattr(args, "all_open", False):
        findings = db.get_findings_for_validation()
    else:
        findings = []
        if ids:
            findings += db.get_findings_for_validation(finding_ids=ids)
        for fp in files:
            findings += db.get_findings_for_validation(file_path=fp)
    seen, uniq = set(), []
    for f in findings:
        if f.get("finding_id") not in seen:
            seen.add(f.get("finding_id")); uniq.append(f)
    findings = uniq
    if not findings:
        logger.warning("No open findings found for these targets (use finding IDs like FIND-AB12..., a file path, or --all-open).")
        return

    sca = [f for f in findings if lane_of(f) == "sca"]
    findings = [f for f in findings if lane_of(f) != "sca"]
    if sca:
        print(f"ℹ  {len(sca)} dependency finding(s) skipped: fix them by upgrading the package, then run a new scan "
              f"(they are marked fixed automatically when the CVE is gone).")

    # resume: skip findings whose code did not change since their last (decisive) validation
    todo, skipped = [], 0
    last = db.latest_validations([f["finding_id"] for f in findings])
    for f in findings:
        prev = last.get(f["finding_id"])
        cur = hashlib.sha256(code_window(f.get("absolute_path", ""), int(f.get("line") or 0)).encode()).hexdigest()
        f["_cur_hash"] = cur
        if prev and not getattr(args, "force", False) and prev.get("new_hash") == cur and prev.get("result") not in ("", "NEEDS_REVIEW"):
            skipped += 1
            continue
        todo.append(f)
    if skipped:
        print(f"⏭  {skipped} finding(s) unchanged since their last validation - skipped (use --force to redo).")
    if not todo:
        print("✅ Nothing to validate.")
        return

    print("=" * 70)
    print(f" VALIDATING {len(todo)} finding(s)")
    print("=" * 70)
    t0 = time.time()
    hits, note = static_recheck(todo, semgrep_cfg)
    print(f"  {note} ({time.time() - t0:.1f}s)")

    validator: Optional[AIValidator] = None
    if (config.get("ai_mode") or {}).get("finding_reviewer", True) and not getattr(args, "no_ai", False):
        validator = AIValidator(config["llm"])
        ok, msg = validator.preflight()
        if ok:
            validator.set_governor(ResourceGovernor(config.get("resource_governor"), validator.max_workers))
            validator.warmup()
        else:
            print(f"  AI unavailable ({msg}) - using rules only.")
            validator = None

    results: List[Dict] = []
    interrupted = False
    try:
        for i, f in enumerate(todo, 1):
            t = time.time()
            r = decide(f, hits, validator)
            db.record_validation(f["finding_id"], {
                "old_code": str(f.get("evidence", ""))[:5000], "new_code": r["new_code"][:5000],
                "old_hash": f.get("version_hash", ""), "new_hash": f["_cur_hash"],
                "result": r["verdict"], "confidence": r["confidence"], "reason": r["reason"]})
            results.append({**f, "validation_result": r["verdict"], "validation_confidence": r["confidence"],
                            "validation_reason": r["reason"], "old_code": r["old_code"], "new_code": r["new_code"],
                            "changes_detected": r["changes_detected"], "via": r["via"]})
            print(f"[{i}/{len(todo)}] {f['finding_id']}  {f.get('relative_path', '')}:{f.get('line', 0)}  "
                  f"-> {r['verdict']} ({r['confidence']}, {r['via']}, {time.time() - t:.1f}s)")
    except KeyboardInterrupt:
        interrupted = True
        print("\n⚠️  Interrupted. Finished results are saved; re-run the same command to continue.")

    counts = {k: sum(1 for r in results if r["validation_result"] == k)
              for k in ("FIXED", "PARTIALLY_FIXED", "NOT_FIXED", "REGRESSION", "NEEDS_REVIEW")}
    ai_used = sum(1 for r in results if r["via"] == "ai")
    print("=" * 70)
    print(" VALIDATION SUMMARY   " + "  ".join(f"{k.replace('_', ' ')}: {v}" for k, v in counts.items()))
    print(f" Decided by rules: {len(results) - ai_used}   by AI: {ai_used}   total time: {time.time() - t0:.1f}s")
    print("=" * 70)

    out = Path(config["reporting"]["output_dir"]) / f"VALIDATION_{datetime.now():%Y-%m-%d_%H-%M-%S}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(_html(results), encoding="utf-8")
    (out / "validation.json").write_text(json.dumps({"results": results, "interrupted": interrupted}, indent=2, default=str),
                                         encoding="utf-8")
    print(f"Report: {out}/index.html")
    if interrupted:
        sys.exit(130)


def _html(results: List[Dict]) -> str:
    e = lambda v: html_escape(str(v or ""), quote=True)
    color = {"FIXED": "#15803d", "NOT_FIXED": "#b91c1c", "PARTIALLY_FIXED": "#c2410c", "REGRESSION": "#9f1239", "NEEDS_REVIEW": "#6b7280"}
    cards = ""
    for r in results:
        v = r["validation_result"]
        cards += (f'<div class="c"><div><span class="b" style="background:{color.get(v, "#6b7280")}">{e(v)}</span> '
                  f'<b>{e(r.get("finding_id"))}</b> · {e(r.get("severity"))} · {e(r.get("relative_path"))}:{e(r.get("line"))} · '
                  f'<code>{e(r.get("rule_id"))}</code> <span class="m">{e(r.get("validation_confidence"))} · decided by {e(r.get("via"))}</span></div>'
                  f'<p>{e(r.get("validation_reason"))}</p>'
                  + ("".join(f"<li>{e(c)}</li>" for c in r.get("changes_detected") or []) and
                     f'<ul>{"".join(f"<li>{e(c)}</li>" for c in r["changes_detected"])}</ul>')
                  + f'<details><summary>Code before / after</summary><div class="g"><pre>{e(r.get("old_code"))}</pre>'
                    f'<pre>{e(r.get("new_code"))}</pre></div></details></div>')
    return ("<!doctype html><meta charset=utf-8><title>Validation report</title><style>"
            "body{font:14px/1.5 system-ui;background:#f6f7f9;color:#1f2933;margin:0;padding:24px}.c{background:#fff;border:1px solid #e3e7ec;"
            "border-radius:8px;padding:14px;margin:0 auto 12px;max-width:1200px}.b{color:#fff;border-radius:4px;padding:2px 8px;font-size:.72rem;font-weight:700}"
            ".m{color:#6b7785;font-size:.8rem}.g{display:grid;grid-template-columns:1fr 1fr;gap:10px}pre{background:#0f172a;color:#e2e8f0;padding:10px;"
            "border-radius:6px;overflow:auto;font-size:.78rem;max-height:340px}</style><h2 style='max-width:1200px;margin:0 auto 14px'>Fix validation</h2>"
            + (cards or "<p>No results.</p>"))
