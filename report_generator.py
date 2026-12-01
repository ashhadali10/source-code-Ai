# secscanner/report_generator.py
"""Interactive security report (HTML) + dashboard-ready JSON.

Outputs (one folder per scan):
    index.html            interactive report: click a finding -> code, description, impact, solution,
                          AI analysis, CVSS and CWE/OWASP links. Filters, verdicts, hide, manual add,
                          PDF / CSV / Dashboard-JSON export. Works offline (no CDN).
    dashboard_upload.json clean per-finding JSON to upload to the AppSec Dashboard portal.
    findings.json         raw scan data (unchanged format, used by other commands).
    findings.csv          spreadsheet export.

Text for Description / Impact / Solution comes from, in this order:
    1. the AI fields on the finding (ai_description, ai_impact, ai_remediation ...)
    2. the built-in knowledge base in vuln_knowledge.py (matched by CWE)
    3. generic guidance
Every section in the report shows which of these it came from.
"""

import html as html_lib
import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from utils import mask_secrets as _mask_secrets
except Exception:  # pragma: no cover - utils is always present in the scanner
    _mask_secrets = None

try:
    import vuln_knowledge as kb
except ImportError:  # pragma: no cover
    from . import vuln_knowledge as kb  # type: ignore

logger = logging.getLogger(__name__)

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
KNOWN_VERDICTS = ("TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW", "NOT_REVIEWED")
MAX_EVIDENCE_CHARS = 15000
_NUMBERED_LINE = re.compile(r"^(?P<mark>>>>)?\s*(?P<n>\d+) \| ?(?P<code>.*)$")


# --------------------------------------------------------------------------- small helpers
_FALLBACK_SECRET_PATTERNS = [
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[=:]\s*[\"'])([^\"']{4,})([\"'])"),
     lambda m: m.group(1) + m.group(2)[:2] + "*" * 6 + m.group(3)),
    (re.compile(r"AKIA[0-9A-Z]{16}"), lambda m: m.group(0)[:4] + "*" * 12),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     lambda m: "-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----"),
]


def _mask(text: Any) -> str:
    """Mask secrets with the scanner's own mask_secrets(); small built-in fallback otherwise."""
    s = "" if text is None else str(text)
    if not s:
        return s
    if _mask_secrets is not None:
        try:
            return _mask_secrets(s)
        except Exception:
            pass
    for rx, repl in _FALLBACK_SECRET_PATTERNS:
        s = rx.sub(repl, s)
    return s


def _first(f: Dict, *keys: str) -> str:
    for k in keys:
        v = f.get(k)
        if v is not None and str(v).strip() and str(v).strip().upper() not in ("N/A", "NONE", "UNKNOWN"):
            return str(v).strip()
    return ""


def _display_path(path: Any, project_path: Any) -> str:
    p = str(path or "").replace("\\", "/")
    base = str(project_path or "").replace("\\", "/").rstrip("/")
    if base and p.lower().startswith(base.lower() + "/"):
        return p[len(base) + 1:]
    return p


def _humanize_rule(rule_id: str) -> str:
    last = str(rule_id or "").split(".")[-1]
    if re.fullmatch(r"[A-Za-z]{1,4}\d{2,6}", last):      # hadolint DL3002, SC2086 ... not descriptive
        return ""
    last = re.sub(r"^(java|js|vue|ts|csharp|cs|py|docker|esql)[-_]", "", last, flags=re.I)
    return last.replace("-", " ").replace("_", " ").strip().title()


def _parse_confidence(value: Any) -> Tuple[Optional[float], str]:
    """AI confidence -> (percent or None, text label). Accepts 0.85, '85%', 'HIGH', 'N/A'."""
    s = "" if value is None else str(value).strip()
    if not s or s.upper() in ("N/A", "NA", "NONE", "UNKNOWN"):
        return None, ""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(%?)", s)
    if m:
        x = float(m.group(1))
        pct = x if (m.group(2) or x > 1.0) else x * 100.0
        return max(0.0, min(100.0, pct)), ""
    label = s.upper()
    approx = {"HIGH": 90.0, "MEDIUM": 60.0, "LOW": 30.0}
    return approx.get(label), label


def parse_snippet(evidence: str, finding_line: int = 0) -> Dict[str, Any]:
    """Turn the scanner's numbered evidence into structured lines.

    Input looks like:  '      29 |         code'  and  '>>>   34 |         flagged code'
    Returns {lines:[{n,t,hit}], plain, start, hit, numbered}.  Common indentation is removed.
    """
    raw = (evidence or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while raw and not raw[-1].strip():
        raw.pop()
    matches = [_NUMBERED_LINE.match(l) for l in raw]
    numbered = sum(1 for m in matches if m)
    lines: List[Dict[str, Any]] = []
    if raw and numbered and numbered >= len(raw) / 2.0:
        for m, l in zip(matches, raw):
            if m:
                n = int(m.group("n"))
                lines.append({"n": n, "t": m.group("code"), "hit": bool(m.group("mark")) or (bool(finding_line) and n == finding_line)})
            else:
                lines.append({"n": None, "t": l, "hit": False})
        if not any(l["hit"] for l in lines) and finding_line:
            for l in lines:
                if l["n"] == finding_line:
                    l["hit"] = True
    else:
        lines = [{"n": None, "t": l, "hit": False} for l in raw]

    # remove common indentation (only when all indents use the same character)
    indents = [re.match(r"[ \t]*", l["t"]).group(0) for l in lines if l["t"].strip()]
    if indents and all(set(i) <= {" "} for i in indents) or indents and all(set(i) <= {"\t"} for i in indents):
        cut = min(len(i) for i in indents)
        if cut:
            for l in lines:
                l["t"] = l["t"][cut:] if l["t"].strip() else ""
    hit = next((l["n"] for l in lines if l["hit"]), 0) or 0
    start = next((l["n"] for l in lines if l["n"] is not None), 0) or 0
    return {"lines": lines, "plain": "\n".join(l["t"] for l in lines), "start": start, "hit": hit,
            "numbered": any(l["n"] is not None for l in lines)}


def _cvss_for(f: Dict, entry: Dict) -> Optional[Dict[str, Any]]:
    """Reported CVSS (from scanner/AI) wins; otherwise the typical vector of the CWE, marked 'estimated'."""
    vector = _first(f, "cvss_vector", "ai_cvss_vector")
    score: Optional[float] = None
    for k in ("cvss_score", "ai_cvss_score", "cvss"):
        v = f.get(k)
        try:
            if v is not None and str(v).strip() not in ("", "N/A"):
                score = float(v)
                break
        except (TypeError, ValueError):
            continue
    source = "reported"
    if vector and score is None:
        score = kb.cvss31_score(vector)
    if score is None and entry.get("vector"):
        vector, score, source = entry["vector"], kb.cvss31_score(entry["vector"]), "estimated"
    if score is None:
        return None
    return {"score": round(float(score), 1), "severity": kb.cvss_severity(score), "vector": vector or "",
            "source": source,
            "url": kb.cvss_calculator_url(vector) if vector else "https://www.first.org/cvss/calculator/3.1"}


def _prepare_finding(f: Dict, project_path: str) -> Dict[str, Any]:
    sev = str(f.get("severity") or "MEDIUM").upper()
    if sev not in SEV_ORDER:
        sev = "MEDIUM"
    scanner_sev = sev
    ai_sev = str(f.get("ai_severity") or "").upper()
    if str(f.get("ai_verdict") or "").upper() == "TRUE_POSITIVE" and ai_sev in SEV_ORDER:
        sev = ai_sev                         # severity judged on THIS code wins over the rule's generic severity
    rule_id = str(f.get("rule_id") or "")
    found = _mask(_first(f, "description", "message") or str(f.get("title") or ""))
    title = _mask(str(f.get("title") or ""))
    entry = kb.lookup(f.get("cwe"), rule_id, found or title)
    cves = sorted(set(m.upper() for m in kb.CVE_RE.findall("%s %s %s" % (rule_id, found, title))))
    is_dependency = bool(cves) and (str(f.get("tool") or "").lower() in ("trivy", "grype", "osv-scanner", "dependency-check")
                                    or rule_id.upper().startswith("CVE-"))
    if is_dependency:
        # a known-vulnerable library: describe it as such instead of by its underlying weakness class
        dep = dict(kb.CWE_KB["1104"])
        dep.update({"cwe": entry.get("cwe", ""), "guessed": entry.get("guessed", False),
                    "name": "Vulnerable Dependency (%s)" % cves[0],
                    "solution": "Upgrade the affected package to the fixed version listed for %s (see the NVD link below and "
                                "the scanner message), rebuild, and re-scan. If no fix exists, apply the vendor mitigation or "
                                "replace the library. Add dependency scanning to CI." % cves[0]})
        entry = dep

    # ---- vulnerability name
    name = _first(f, "vulnerability_name")
    if not name and entry.get("name"):
        name = entry["name"]
    if not name and entry.get("cwe"):
        name = kb.cwe_title_from_text(f.get("cwe"), entry["cwe"]) or ""
    if not name:
        name = _humanize_rule(rule_id) or (title[:90] + ("..." if len(title) > 90 else "")) or "Security Finding"

    # ---- description / impact / solution (AI > knowledge base > generic)
    ai_desc, ai_impact = _mask(_first(f, "ai_description")), _mask(_first(f, "ai_impact"))
    ai_fix = _mask(_first(f, "ai_remediation", "ai_solution", "ai_fix", "remediation", "solution"))
    about, about_src = (ai_desc, "ai") if ai_desc else ((entry.get("description", ""), "kb") if entry.get("description") else (found, "scanner"))
    impact, impact_src = (ai_impact, "ai") if ai_impact else ((entry.get("impact", ""), "kb") if entry.get("impact") else (
        "Not assessed: no impact information is available for this rule yet.", "generic"))
    fix, fix_src = (ai_fix, "ai") if ai_fix else ((entry.get("solution", ""), "kb") if entry.get("solution") else (
        "Review the flagged code and apply the recommendation in the scanner message above.", "generic"))
    if about == found and about_src == "scanner":
        found = ""                                   # avoid showing the same text twice

    # ---- CWE / OWASP / CVSS / references
    cwe_items = []
    for num in kb.cwe_numbers(f.get("cwe")) or ([entry["cwe"]] if entry.get("cwe") else []):
        title_txt = kb.CWE_KB.get(num, {}).get("name") or kb.cwe_title_from_text(f.get("cwe"), num) or ""
        cwe_items.append({"num": num, "label": "CWE-%s%s" % (num, (": " + title_txt) if title_txt else ""), "url": kb.cwe_url(num),
                          "inferred": not kb.cwe_numbers(f.get("cwe"))})
    owasp = kb.owasp_info(f.get("owasp"))
    owasp_out = None
    if owasp:
        owasp_out = {"id": owasp["id"], "label": owasp["label"], "url": owasp["url"], "inferred": False}
    elif entry.get("owasp"):
        o = kb.owasp_info(entry["owasp"])
        if o:
            owasp_out = {"id": o["id"], "label": o["label"], "url": o["url"], "inferred": True}
    cvss = _cvss_for(f, entry)
    refs: List[Dict[str, str]] = [{"kind": "cwe", "label": c["label"], "url": c["url"]} for c in cwe_items]
    if owasp_out:
        refs.append({"kind": "owasp", "label": owasp_out["label"], "url": owasp_out["url"]})
    for cve in cves:
        refs.append({"kind": "cve", "label": cve, "url": kb.nvd_url(cve)})
    if cvss and cvss["vector"]:
        refs.append({"kind": "cvss", "label": "CVSS calculator", "url": cvss["url"]})

    # ---- code snippet
    line = 0
    try:
        line = int(f.get("line") or 0)
    except (TypeError, ValueError):
        pass
    snippet = parse_snippet(_mask(str(f.get("evidence") or "")[:MAX_EVIDENCE_CHARS]), line)

    # ---- AI analysis
    raw_verdict = str(f.get("ai_verdict") or "NOT_REVIEWED").upper()
    verdict = raw_verdict if raw_verdict in KNOWN_VERDICTS else "NEEDS_REVIEW"
    reason = _mask(str(f.get("ai_reason") or "")).strip()
    skipped = verdict == "NOT_REVIEWED" or reason.lower().startswith("ai skipped")
    pct, conf_label = _parse_confidence(f.get("ai_confidence"))
    score = f.get("ai_confidence_score")          # numeric 0-1 from the validator: more precise than HIGH/MEDIUM/LOW
    try:
        if score not in (None, "", "N/A"):
            pct, conf_label = max(0.0, min(100.0, float(score) * 100.0)), ""
    except (TypeError, ValueError):
        pass
    ai_model = _first(f, "ai_model", "llm_model")
    if ai_model.lower() in ("whitelist", "n/a"):
        ai_model = ""
    dup_count = f.get("duplicate_count") or 1
    locations = []
    for l in (f.get("duplicate_locations") or []):
        if isinstance(l, dict):
            locations.append({"path": _display_path(l.get("path", ""), project_path), "line": l.get("line", 0)})

    return {
        "id": str(f.get("finding_id") or ""), "stable_id": str(f.get("stable_id") or f.get("finding_id") or ""),
        "sev": sev, "scanner_sev": scanner_sev, "name": name,
        "tools": [str(t) for t in (f.get("tools") or [f.get("tool")]) if t], "file": _display_path(f.get("relative_path") or f.get("absolute_path"), project_path),
        "line": line, "column": int(f.get("column") or 0) if str(f.get("column") or "0").isdigit() else 0,
        "lang": str(f.get("language") or ""), "tool": str(f.get("tool") or ""), "rule_id": rule_id,
        "scanner_conf": str(f.get("confidence") or ""),
        "cwe": cwe_items, "owasp": owasp_out, "cvss": cvss,
        "controls": str(f.get("controls") or ""),
        "found": ((str(f.get("revalidation_note")) + "\n\n") if f.get("revalidation_note") else "") + found, "about": about, "about_src": about_src, "impact": impact, "impact_src": impact_src,
        "fix": fix, "fix_src": fix_src, "snippet": snippet,
        "ai": {"verdict": verdict, "conf_pct": pct, "conf_label": conf_label, "reason": reason,
               "model": ai_model, "skipped": skipped,
               "evidence": _mask(_first(f, "ai_evidence"))[:1500], "status": str(f.get("ai_review_status") or ""),
               "skip_reason": reason or "The AI did not review this finding."},
        "verdict": verdict,
        "status": str(f.get("report_status") or ""),
        "dups": {"count": int(dup_count) if str(dup_count).isdigit() else 1, "locations": locations},
        "refs": refs, "first_seen": str(f.get("first_seen") or ""), "scan_status": str(f.get("status") or ""),
    }


def _portal_record(p: Dict[str, Any]) -> Dict[str, Any]:
    """One finding in the format the AppSec Dashboard imports. Mirrors portalRecord() in the HTML."""
    desc = [x for x in (p["found"], p["about"]) if x]
    if len(desc) == 2 and desc[0] == desc[1]:
        desc = [desc[0]]
    snip = p["snippet"]
    hit = next((l for l in snip["lines"] if l.get("hit")), None)
    ai = p["ai"]
    if ai["conf_pct"] is not None:
        ai_conf: Any = int(ai["conf_pct"] + 0.5) / 100.0
    else:
        ai_conf = ai["conf_label"] or None
    cvss = p["cvss"]
    return {
        "finding_id": p["id"], "stable_id": p["stable_id"], "vulnerability_name": p["name"], "title": p["name"],
        "severity": p["sev"], "file": p["file"], "line": p["line"], "column": p["column"], "language": p["lang"],
        "engine": p["tool"], "rule_id": p["rule_id"],
        "cwe": "; ".join(c["label"] for c in p["cwe"]) or "Unknown",
        "owasp": p["owasp"]["label"] if p["owasp"] else "Unknown",
        "cvss_score": cvss["score"] if cvss else None, "cvss_severity": cvss["severity"] if cvss else None,
        "cvss_vector": cvss["vector"] if cvss else None, "cvss_source": cvss["source"] if cvss else None,
        "scanner_confidence": p["scanner_conf"], "description": "\n\n".join(desc), "impact": p["impact"],
        "remediation": p["fix"], "code_snippet": snip["plain"], "issue_line": p["line"],
        "issue_code": hit["t"] if hit else "", "snippet_start_line": snip["start"] or None,
        "ai_verdict": ai["verdict"], "ai_confidence": ai_conf, "ai_reason": "" if ai["skipped"] else ai["reason"],
        "ai_model": ai["model"], "triage_verdict": p["verdict"],
        "scanner_found": p["found"], "about": p["about"], "ai_evidence": "" if ai["skipped"] else ai["evidence"],
        "ai_review_status": ai["status"], "scanner_confidence_label": p["scanner_conf"],
        "references": [r["url"] for r in p["refs"]], "duplicates": p["dups"]["locations"],
        "first_seen": p["first_seen"] or None, "status": p.get("status") or "",
    }


class ReportGenerator:
    @staticmethod
    def generate(scan_data: Dict, output_dir: str, prefix: str = "report"):
        Path(output_dir).mkdir(exist_ok=True)
        now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        base_path = Path(output_dir) / f"{prefix}_{now}"
        base_path.mkdir(exist_ok=True)

        meta, prepared = ReportGenerator._prepare(scan_data)

        # raw scan data (unchanged: other commands read this file)
        with open(base_path / "findings.json", 'w', encoding='utf-8') as f:
            json.dump(scan_data, f, indent=2, default=str)

        # clean JSON for the AppSec Dashboard portal
        portal = ReportGenerator._build_portal(meta, prepared)
        with open(base_path / "dashboard_upload.json", 'w', encoding='utf-8') as f:
            json.dump(portal, f, indent=2, ensure_ascii=False, default=str)

        with open(base_path / "findings.csv", 'w', encoding='utf-8', newline="") as f:
            f.write("Finding ID,Severity,Status,File,Line,Rule,Message,Vulnerability,CWE,CVSS\n")
            for p in prepared:
                msg = (p["found"] or p["about"]).replace('"', '""').replace('\n', ' ')
                cells = [p["id"], p["sev"], "False Positive" if p["verdict"] == "FALSE_POSITIVE" else "Not Fixed",
                    p["file"], p["line"], p["rule_id"], msg, p["name"],
                    "; ".join(c["label"] for c in p["cwe"]), p["cvss"]["score"] if p["cvss"] else ""]
                out = []
                for c in cells:
                    s = str(c).replace('"', '""')
                    if s[:1] in ("=", "+", "-", "@"):
                        s = "'" + s
                    out.append('"%s"' % s)
                f.write(",".join(out) + "\n")

        with open(base_path / "index.html", 'w', encoding='utf-8') as f:
            f.write(ReportGenerator._render_html(meta, prepared))

        logger.info(f"Reports generated: {base_path}")
        logger.info(f"  HTML report            : {base_path / 'index.html'}")
        logger.info(f"  Upload to dashboard    : {base_path / 'dashboard_upload.json'}")
        return str(base_path)

    @staticmethod
    def _esc(s):
        return html_lib.escape(str(s or ""), quote=True)

    # ------------------------------------------------------------------ data preparation
    @staticmethod
    def _prepare(scan_data: Dict) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        scan_info = scan_data.get("scan_info", {}) or {}
        smart = scan_data.get("smart_review", {}) or {}
        ai_mode = scan_data.get("ai_mode", {}) or {}
        project_path = str(scan_info.get("project_path") or "")

        include_sev = {str(s).upper() for s in smart.get("report_include_severities", ["CRITICAL", "HIGH", "MEDIUM"])} | \
                      {str(s).upper() for s in smart.get("dockerfile_include_severities") or []}   # already filtered per lane
        findings = [f for f in (scan_data.get("findings", []) or []) if str(f.get("severity", "")).upper() in include_sev]
        model = str(scan_info.get("model_name") or "")
        prepared = []
        for f in findings:
            p = _prepare_finding(f, project_path)
            if not p["ai"]["model"] and not p["ai"]["skipped"]:
                p["ai"]["model"] = model.split(",")[0].strip()
            prepared.append(p)
        prepared.sort(key=lambda p: (SEV_ORDER.index(p["sev"]), -(p["cvss"]["score"] if p["cvss"] else 0), p["file"], p["line"]))

        not_reviewed = sum(1 for p in prepared if p["ai"]["skipped"])
        reviewer_on = bool(ai_mode.get("finding_reviewer"))
        meta = {
            "project": Path(project_path).name if project_path else "", "project_path": project_path,
            "scan_id": str(scan_info.get("scan_id") or ""), "scan_time": str(scan_info.get("started_at") or ""),
            "files_scanned": scan_info.get("files_scanned"),
            "tools": ", ".join(sorted({p["tool"] for p in prepared if p["tool"]})),      # kept in the dashboard JSON only
            "model": model, "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "delta": scan_data.get("delta") or {},
            "sca_link": str(scan_info.get("sca_report_link") or scan_data.get("sca_report_link") or ""),
        }
        rv = scan_data.get("revalidation") or {}
        if rv.get("results"):
            res = rv["results"]
            meta["revalidation"] = True
            meta["note"] = (f"Revalidation of {len(res)} finding id(s): "
                            f"{sum(1 for r in res if r['result'] == 'FIXED')} fixed, "
                            f"{sum(1 for r in res if r['result'] == 'NOT_FIXED')} not fixed"
                            + (f", {sum(1 for r in res if r['result'] == 'UNKNOWN')} unknown id(s)"
                               if any(r['result'] == 'UNKNOWN' for r in res) else ""))
            meta["sca_link"] = ""
            meta["delta"] = {}                       # project history totals do not belong in a revalidation report
        elif rv.get("severities"):
            meta["revalidation"] = True
            meta["note"] = "Revalidation: only " + ", ".join(s.title() for s in rv["severities"]) + " findings checked"
            meta["delta"] = {}
        return meta, prepared

    @staticmethod
    def _build_portal(meta: Dict, prepared: List[Dict]) -> Dict[str, Any]:
        return {
            "schema": "appsec-dashboard/1",
            "project": meta["project"] or "default", "project_path": meta["project_path"],
            "scan_id": meta["scan_id"], "generated_at": meta["generated_at"],
            "scanner": {"models": meta["model"], "files_scanned": meta["files_scanned"], "tools": meta["tools"]},
            "summary": {s.lower(): sum(1 for p in prepared if p["sev"] == s) for s in SEV_ORDER} | {"total": len(prepared)},
            "findings": [_portal_record(p) for p in prepared],
        }

    # ------------------------------------------------------------------ HTML
    @staticmethod
    def _render_html(meta: Dict, prepared: List[Dict]) -> str:
        # The HTML report shows a status (Not Fixed / Fixed / False Positive / Accepted Risk), not AI verdicts or
        # confidence: only the reviewer's explanation (when there is one) goes into the page.
        html_findings = []
        for p in prepared:
            q = dict(p)
            ai = p.get("ai") or {}
            q["verdict"] = "FALSE_POSITIVE" if p.get("verdict") == "FALSE_POSITIVE" else "OPEN"
            real_review = not ai.get("skipped") and ai.get("reason") and ai.get("model") and \
                not re.match(r"(?i)\s*(ai\b|not reviewed|reviewer disabled|skipped)", str(ai.get("reason")))
            q["ai"] = ({"reason": ai.get("reason", ""), "evidence": ai.get("evidence", ""), "skipped": False}
                       if real_review else {"skipped": True})
            q.pop("scanner_conf", None)
            html_findings.append(q)
        data = json.dumps({"meta": meta, "findings": html_findings}, ensure_ascii=False, default=str)
        # keep the JSON safe inside <script>: no closing tags / comment openers / JS line separators
        data = (data.replace("</", "<\\/").replace("<!--", "<\\!--")
                .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))
        title = html_lib.escape("Code Security Report - %s" % (meta.get("project") or "scan"), quote=True)
        return _TEMPLATE.replace("__TITLE__", title).replace("__REPORT_DATA__", data)

    @staticmethod
    def _build_html(scan_data: Dict) -> str:
        """Kept for backward compatibility: scan_data -> full HTML string."""
        meta, prepared = ReportGenerator._prepare(scan_data)
        return ReportGenerator._render_html(meta, prepared)


# ============================================================================ HTML TEMPLATE
_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>__TITLE__</title>
<style>
:root{
  --bg:#f4f6fb; --card:#fff; --line:#e3e8ef; --text:#1f2937; --muted:#6b7280; --brand:#4f46e5;
  --crit:#b91c1c; --high:#ea580c; --med:#ca8a04; --low:#2563eb; --info:#6b7280;
  --ok:#059669; --code-bg:#0f172a; --code-fg:#e2e8f0;
}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:20px;font-size:14px}
.container{max-width:1700px;margin:0 auto}
h1{margin:0 0 4px;font-size:1.5rem}
.meta{color:var(--muted);font-size:.85rem;display:flex;flex-wrap:wrap;gap:6px 18px;margin-bottom:14px}
.meta b{color:var(--text);font-weight:600}
.banner{display:none;background:#eef2ff;border:1px solid #c7d2fe;color:#3730a3;padding:10px 14px;border-radius:10px;margin-bottom:14px;font-size:.88rem}
.banner.show{display:block}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin-bottom:14px}
.stat-card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px;text-align:center;cursor:pointer;transition:box-shadow .15s,border-color .15s}
.stat-card:hover{box-shadow:0 2px 8px rgba(0,0,0,.08)}
.stat-card.active{border-color:var(--brand);box-shadow:0 0 0 2px rgba(79,70,229,.25)}
.stat-card h3{margin:0;font-size:1.6rem}
.stat-card p{margin:3px 0 0;color:var(--muted);font-size:.78rem}
.charts{display:grid;grid-template-columns:minmax(260px,1fr) 1.3fr 1.3fr;gap:12px;margin-bottom:14px}
@media(max-width:1000px){.charts{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.card h3{margin:0 0 10px;font-size:.92rem}
.donut-wrap{display:flex;align-items:center;gap:16px}
.legend{display:flex;flex-direction:column;gap:5px;font-size:.84rem}
.legend button{background:none;border:0;padding:2px 4px;text-align:left;cursor:pointer;display:flex;align-items:center;gap:7px;border-radius:5px;font:inherit}
.legend button:hover{background:#f3f4f6}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.bars{display:flex;flex-direction:column;gap:7px}
.bar-row{display:grid;grid-template-columns:minmax(90px,38%) 1fr 28px;align-items:center;gap:8px;font-size:.82rem;cursor:pointer}
.bar-row:hover .bar-label{color:var(--brand)}
.bar-label{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bar-track{height:10px;background:#eef0f4;border-radius:6px;overflow:hidden}
.bar-fill{height:100%;background:var(--brand);border-radius:6px}
.bar-n{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.empty{color:var(--muted);font-size:.85rem}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 12px;padding:10px 12px;background:var(--card);border:1px solid var(--line);border-radius:12px}
.toolbar button,.toolbar select,.toolbar input[type=text]{padding:7px 11px;border-radius:8px;border:1px solid #d1d5db;background:#fff;font-size:.85rem;font-family:inherit}
.toolbar button{cursor:pointer;font-weight:500}
.toolbar button:hover{background:#f3f4f6}
.toolbar .primary{background:var(--brand);color:#fff;border-color:var(--brand)}
.toolbar .success{background:#059669;color:#fff;border-color:#059669}
.toolbar .danger{background:#dc2626;color:#fff;border-color:#dc2626}
.toolbar .warning{background:#ea580c;color:#fff;border-color:#ea580c}
.toolbar .primary:hover,.toolbar .success:hover,.toolbar .danger:hover,.toolbar .warning:hover{opacity:.9;background:inherit}
.toolbar .sp{flex:1}
.toolbar label{font-size:.82rem;color:var(--muted);display:flex;align-items:center;gap:5px}
.tbl-wrap{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:auto}
table{width:100%;border-collapse:collapse}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f9fafb;font-size:.74rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);position:sticky;top:0;z-index:2;white-space:nowrap}
tr.frow{cursor:pointer}
tr.frow:hover{background:#f8faff}
tr.frow.is-hidden-item{opacity:.5}
.c-num{width:42px;color:var(--muted);font-weight:600}
.c-sev{width:96px}
.c-verdict{width:158px}
.c-ai{width:120px}
.c-cvss{width:92px}
.c-act{width:110px;white-space:nowrap}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:.72rem;font-weight:700;letter-spacing:.03em;color:#fff;text-transform:uppercase}
.sev-CRITICAL{background:var(--crit)}.sev-HIGH{background:var(--high)}.sev-MEDIUM{background:var(--med)}.sev-LOW{background:var(--low)}.sev-INFO{background:var(--info)}
.vname{font-weight:600;font-size:.95rem}
.vloc{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.78rem;color:#374151;margin-top:3px;word-break:break-all}
.vloc .ln{color:#b91c1c;font-weight:700}
.vmeta{margin-top:4px;display:flex;flex-wrap:wrap;gap:5px;align-items:center}
.chip{display:inline-flex;align-items:center;gap:4px;padding:1px 8px;border-radius:999px;font-size:.72rem;font-weight:600;border:1px solid var(--line);background:#f9fafb;color:#374151;text-decoration:none}
a.chip:hover{background:#eef2ff;border-color:#c7d2fe}
.chip.warn{background:#fffbeb;border-color:#fde68a;color:#92400e}
.chip.man{background:#fff7ed;border-color:#fed7aa;color:#9a3412}
.vid{font-family:ui-monospace,monospace;font-size:.72rem;color:var(--muted)}
.verdict-select{width:100%;padding:5px 6px;border-radius:7px;border:1px solid #d1d5db;font-size:.78rem;background:#fff}
.verdict-select:disabled{background:#f9fafb;color:#374151;opacity:1}
.mini{height:6px;background:#eef0f4;border-radius:5px;overflow:hidden;margin-top:4px}
.mini>i{display:block;height:100%;background:var(--ok)}
.small{font-size:.78rem;color:var(--muted)}
.cvss{display:inline-block;min-width:42px;text-align:center;padding:2px 7px;border-radius:7px;font-weight:700;font-size:.8rem;color:#fff}
.cv-CRITICAL{background:var(--crit)}.cv-HIGH{background:var(--high)}.cv-MEDIUM{background:var(--med)}.cv-LOW{background:var(--low)}.cv-NONE{background:var(--info)}
.btn-sm{padding:4px 9px;border-radius:7px;border:1px solid #d1d5db;background:#fff;cursor:pointer;font-size:.78rem}
.btn-sm:hover{background:#f3f4f6}
.btn-view{background:var(--brand);color:#fff;border-color:var(--brand)}
.btn-view:hover{background:#4338ca}
.print-only{display:none}
.dup-list{font-size:.8rem;margin:6px 0 0;padding-left:18px}
.hint{color:var(--muted);font-size:.8rem;margin:8px 2px}

/* drawer */
#drawer-backdrop{display:none;position:fixed;inset:0;background:rgba(15,23,42,.45);z-index:900}
#drawer-backdrop.show{display:block}
#drawer{position:fixed;top:0;right:0;height:100%;width:min(820px,100%);background:#fff;z-index:910;box-shadow:-8px 0 30px rgba(0,0,0,.2);transform:translateX(102%);transition:transform .2s ease;display:flex;flex-direction:column}
#drawer.show{transform:none}
.dr-head{padding:14px 18px;border-bottom:1px solid var(--line);display:flex;gap:10px;align-items:flex-start}
.dr-head h2{margin:0;font-size:1.1rem;line-height:1.3}
.dr-head .sub{color:var(--muted);font-size:.78rem;margin-top:3px;font-family:ui-monospace,monospace}
.dr-nav{margin-left:auto;display:flex;gap:6px;flex-shrink:0}
.dr-body{padding:16px 18px 30px;overflow-y:auto;flex:1}
.sec{margin-bottom:18px}
.sec>h4{margin:0 0 6px;font-size:.78rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);display:flex;align-items:center;gap:8px}
.sec .txt{white-space:pre-wrap;word-break:break-word;line-height:1.55}
.src{font-size:.66rem;font-weight:600;letter-spacing:.03em;padding:1px 7px;border-radius:999px;text-transform:none}
.src-ai{background:#ede9fe;color:#5b21b6}.src-kb{background:#e0f2fe;color:#075985}.src-scanner{background:#f3f4f6;color:#374151}.src-manual{background:#fff7ed;color:#9a3412}.src-generic{background:#f3f4f6;color:#6b7280}
.box{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#fafafa}
.box.fix{background:#ecfdf5;border-color:#a7f3d0}
.box.risk{background:#fef2f2;border-color:#fecaca}
.box.ai{background:#f5f3ff;border-color:#ddd6fe}
.where{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;margin-bottom:8px;font-size:.85rem}
.where code{background:#f3f4f6;padding:2px 6px;border-radius:5px;font-size:.8rem;word-break:break-all}
.code{background:var(--code-bg);color:var(--code-fg);border-radius:10px;overflow:hidden;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.8rem}
.code-top{display:flex;justify-content:space-between;align-items:center;padding:6px 12px;background:#1e293b;color:#94a3b8;font-size:.72rem}
.code-top button{background:#334155;color:#e2e8f0;border:0;border-radius:6px;padding:3px 9px;cursor:pointer;font-size:.72rem}
.code-top button:hover{background:#475569}
.code-scroll{overflow:auto;max-height:420px;padding:6px 0}
.cl{display:flex;min-width:max-content}
.cl .n{flex:0 0 52px;text-align:right;padding:0 12px 0 0;color:#64748b;user-select:none}
.cl .t{white-space:pre;padding-right:16px}
.cl.hit{background:rgba(239,68,68,.22);box-shadow:inset 3px 0 0 #ef4444}
.cl.hit .n{color:#fca5a5;font-weight:700}
.cl.hit .n::before{content:"\25B6 ";font-size:.6rem}
.tk-k{color:#c4b5fd}.tk-s{color:#86efac}.tk-c{color:#64748b;font-style:italic}.tk-n{color:#fdba74}.tk-f{color:#7dd3fc}.tk-t{color:#fde68a}
.pre-plain{margin:0;padding:12px;white-space:pre-wrap;word-break:break-word}
.kv{display:grid;grid-template-columns:130px 1fr;gap:6px 12px;font-size:.86rem}
.kv dt{color:var(--muted)}.kv dd{margin:0}
.meter{height:8px;background:#e5e7eb;border-radius:6px;overflow:hidden;width:180px;display:inline-block;vertical-align:middle;margin-right:8px}
.meter>i{display:block;height:100%;background:#7c3aed}
.score-row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.score-big{font-size:1.6rem;font-weight:800;color:#fff;border-radius:10px;padding:4px 14px}
.vec{font-family:ui-monospace,monospace;font-size:.76rem;color:#374151;word-break:break-all}
.dr-foot{border-top:1px solid var(--line);padding:10px 18px;display:flex;gap:10px;align-items:center;background:#f9fafb;flex-wrap:wrap}

/* modal */
.modal-backdrop{display:none;position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:1000;align-items:flex-start;justify-content:center;overflow-y:auto;padding:30px 20px}
.modal-backdrop.show{display:flex}
.modal{background:#fff;max-width:860px;width:100%;border-radius:12px;padding:22px;box-shadow:0 8px 32px rgba(0,0,0,.25)}
.modal h2{margin-top:0}
.modal label{display:block;font-weight:600;font-size:.82rem;margin:12px 0 4px}
.modal input,.modal select,.modal textarea{width:100%;padding:8px 10px;border:1px solid #d1d5db;border-radius:8px;font-size:.9rem;font-family:inherit}
.modal textarea{resize:vertical;min-height:60px}
.modal textarea.codefield{font-family:ui-monospace,monospace;font-size:.82rem}
.modal .row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.modal .row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
.modal-actions{display:flex;gap:10px;justify-content:flex-end;margin-top:18px}
.modal-actions button{padding:9px 18px;border-radius:8px;border:1px solid #d1d5db;cursor:pointer;font-size:.9rem;background:#fff}
.modal-actions .save{background:#059669;color:#fff;border-color:#059669}

.editable{outline:none;border-bottom:1px dashed transparent;cursor:text}
.editable:hover,.editable:focus{border-bottom-color:#9ca3af;background:#f9fafb}
.reval-tag{display:none;font-size:.55em;vertical-align:middle;background:#fef3c7;color:#92400e;border:1px solid #fcd34d;border-radius:8px;padding:3px 10px;margin-left:6px;letter-spacing:.04em;text-transform:uppercase}
.reval-tag.on{display:inline-block}
.bulkbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:8px 12px;margin:-4px 0 10px}
.bulkbar label{display:inline-flex;gap:6px;align-items:center;font-weight:600;font-size:.85rem}
.btn-sm.danger{border-color:#fecaca;color:#b91c1c}
.c-chk{width:34px;text-align:center}
.st-OPEN{border-left:4px solid #dc2626}.st-FIXED{border-left:4px solid #059669}.st-FALSE_POSITIVE{border-left:4px solid #6b7280}.st-ACCEPTED_RISK{border-left:4px solid #d97706}
tr.frow.is-FIXED .vname{text-decoration:line-through;color:#059669}
tr.frow.is-FALSE_POSITIVE{opacity:.6}
tr.frow.sel{background:#eff6ff}
@media print{
  body{background:#fff;padding:0;font-size:10pt}
  .toolbar,.no-print,.c-act,#drawer,#drawer-backdrop,.charts,.stats-grid,.banner,.hint{display:none!important}
  .tbl-wrap{border:0;overflow:visible}
  tr.is-hidden-item{display:none!important}
  tr.frow{page-break-inside:avoid}
  .print-only{display:block;margin-top:8px;font-size:9pt}
  .print-only h5{margin:6px 0 2px;font-size:8.5pt;text-transform:uppercase;color:#555}
  .print-only p{margin:0;white-space:pre-wrap}
  .print-only pre{background:#f3f4f6;color:#111;padding:6px;border-radius:4px;white-space:pre-wrap;font-size:8pt;margin:2px 0}
  .verdict-select{border:0;background:transparent;font-weight:700;appearance:none}
  .editable{border:0!important;background:none!important}
  .bulkbar,.c-chk{display:none!important}
  .badge,.cvss{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  th{position:static;background:#ddd!important}
}
</style>
</head>
<body>
<div class="container">
  <h1>&#128737;&#65039; <span id="rep-title" class="editable" contenteditable="true" spellcheck="false" title="Click to change the heading">Code Security Report</span> <span id="rep-reval" class="reval-tag">Revalidation</span></h1>
  <div class="meta" id="meta"></div>
  <div class="banner" id="ai-banner"></div>

  <div class="stats-grid" id="stats"></div>

  <div class="charts no-print">
    <div class="card"><h3>Findings by severity</h3><div class="donut-wrap"><svg id="donut" width="130" height="130" viewBox="0 0 42 42" aria-label="Findings by severity"></svg><div class="legend" id="legend"></div></div></div>
    <div class="card"><h3>Top vulnerability types <span class="small">(click to filter)</span></h3><div class="bars" id="chart-types"></div></div>
    <div class="card"><h3>Most affected files <span class="small">(click to filter)</span></h3><div class="bars" id="chart-files"></div></div>
  </div>

  <div class="toolbar no-print">
    <strong>Filters:</strong>
    <select id="filter-sev">
      <option value="">All severities</option>
      <option value="CRITICAL">Critical only</option>
      <option value="HIGH">High only</option>
      <option value="MEDIUM">Medium only</option>
      <option value="LOW">Low only</option>
      <option value="INFO">Info only</option>
    </select>
    <select id="filter-status">
      <option value="!FALSE_POSITIVE" selected>All except false positives</option>
      <option value="">All statuses</option>
      <option value="OPEN">Not Fixed</option>
      <option value="FIXED">Fixed</option>
      <option value="FALSE_POSITIVE">False Positive</option>
      <option value="ACCEPTED_RISK">Accepted Risk</option>
    </select>
    <select id="filter-type" title="Vulnerability type"><option value="">All types</option></select>
    <input type="text" id="search-box" placeholder="&#128269; Search name, file, CWE, rule...">
    <select id="sort-by" title="Sort">
      <option value="sev">Sort: Severity</option>
      <option value="cvss">Sort: CVSS</option>
      <option value="file">Sort: File</option>
    </select>
    <span class="sp"></span>
    <button class="warning" id="btn-add-manual">&#10133; Add Finding</button>
    <button id="btn-reval" title="Show / hide the word Revalidation next to the heading">Revalidation: OFF</button>
    <button class="success" id="btn-pdf">&#128229; PDF</button>
    <button class="primary" id="btn-csv">&#128202; CSV</button>
    <button class="success" id="btn-save" title="Download this report as a new HTML file with your changes (status, removed findings, heading, project name). Send that file to the developer.">&#128190; Save report (with my edits)</button>
    <button class="danger" id="btn-reset" title="Undo every change made in this report">&#128260; Undo all changes</button>
  </div>
  <div class="bulkbar no-print">
    <label><input type="checkbox" id="sel-all"> Select all shown</label>
    <span id="sel-count" class="small">0 selected</span>
    <span class="small">Mark selected as:</span>
    <button class="btn-sm" data-bulk="OPEN">Not Fixed</button>
    <button class="btn-sm" data-bulk="FIXED">Fixed</button>
    <button class="btn-sm" data-bulk="FALSE_POSITIVE">False Positive</button>
    <button class="btn-sm" data-bulk="ACCEPTED_RISK">Accepted Risk</button>
    <button class="btn-sm danger" data-bulk="REMOVE">&#128465; Remove from report</button>
    <span id="removed-info" class="small"></span>
  </div>
  <div class="hint no-print">Click any row to open the full details: code, description, impact and fix. Use the filters, tick the rows (or <b>Select all shown</b>) and mark them in one go. The heading and the project name can be edited by clicking on them. <b>Save report</b> writes a new HTML file with your changes.</div>

  <div class="tbl-wrap">
    <table>
      <thead><tr>
        <th class="c-chk no-print"></th>
        <th class="c-num">#</th>
        <th class="c-sev">Severity</th>
        <th>Vulnerability / Location</th>
        <th class="c-verdict">Status</th>
        <th class="c-cvss">CVSS</th>
        <th class="c-act no-print">Actions</th>
      </tr></thead>
      <tbody id="findings-body"></tbody>
    </table>
  </div>
</div>

<div id="drawer-backdrop"></div>
<aside id="drawer" aria-hidden="true">
  <div class="dr-head">
    <div style="min-width:0"><div id="dr-sev"></div><h2 id="dr-title"></h2><div class="sub" id="dr-sub"></div></div>
    <div class="dr-nav">
      <button class="btn-sm" id="dr-prev" title="Previous (&larr;)">&larr;</button>
      <button class="btn-sm" id="dr-next" title="Next (&rarr;)">&rarr;</button>
      <button class="btn-sm" id="dr-close" title="Close (Esc)">&#10005;</button>
    </div>
  </div>
  <div class="dr-body" id="dr-body"></div>
  <div class="dr-foot" id="dr-foot"></div>
</aside>

<div class="modal-backdrop" id="modal-backdrop">
  <div class="modal">
    <h2>&#10133; Add Manual Finding</h2>
    <p class="small" style="margin-top:0">Add something the scanner missed. Only the name is required.</p>
    <div class="row3">
      <div><label>Severity *</label>
        <select id="m-severity"><option value="CRITICAL">CRITICAL</option><option value="HIGH" selected>HIGH</option><option value="MEDIUM">MEDIUM</option><option value="LOW">LOW</option></select></div>
      <div><label>Status</label>
        <select id="m-verdict"><option value="OPEN" selected>Not Fixed</option><option value="FIXED">Fixed</option><option value="FALSE_POSITIVE">False Positive</option><option value="ACCEPTED_RISK">Accepted Risk</option></select></div>
      <div><label>CWE (optional)</label><input type="text" id="m-cwe" placeholder="CWE-89"></div>
    </div>
    <label>Vulnerability Name *</label>
    <input type="text" id="m-title" placeholder="e.g. Hardcoded API key in config.js">
    <div class="row">
      <div><label>File Path</label><input type="text" id="m-file" placeholder="src/config.js"></div>
      <div><label>Line Number</label><input type="number" id="m-line" placeholder="42" min="1"></div>
    </div>
    <label>Rule ID / Category (optional)</label>
    <input type="text" id="m-rule" placeholder="e.g. custom.manual.hardcoded-key">
    <label>Description</label>
    <textarea id="m-description" placeholder="Explain the vulnerability..."></textarea>
    <label>Impact</label>
    <textarea id="m-impact" placeholder="Business / technical impact..."></textarea>
    <label>Solution</label>
    <textarea id="m-remediation" placeholder="How to fix..."></textarea>
    <label>Code Snippet / Evidence</label>
    <textarea id="m-evidence" class="codefield" rows="6" placeholder="Paste code snippet here..."></textarea>
    <label>OWASP (optional)</label>
    <input type="text" id="m-owasp" placeholder="e.g. A03:2021 - Injection">
    <div class="modal-actions">
      <button id="btn-modal-cancel">Cancel</button>
      <button class="save" id="btn-modal-save">Save Finding</button>
    </div>
  </div>
</div>

<script type="application/json" id="report-data">__REPORT_DATA__</script>
<script>
(function () {
  'use strict';
  var REPORT = JSON.parse(document.getElementById('report-data').textContent);
  var META = REPORT.meta || {};
  var SERVER = REPORT.findings || [];

  // ---- persisted user state: per report (scan id), so two reports opened in one browser never mix ----
  var KEY = 'scanrep_' + (META.scan_id || 'report') + '_' + (REPORT.edited_at || 'orig') + '_';   // each saved copy has its own state
  var STATUS_KEY = KEY + 'status', DELETED_KEY = KEY + 'removed', MANUAL_KEY = KEY + 'manual', HEAD_KEY = KEY + 'head';
  function load(k, d) { try { var v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } }
  function save(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} }
  // A report saved with "Save report" carries its edits inside the file (REPORT.edits): they are the starting
  // point, so the developer sees exactly what was saved, on any computer. Changes made after opening it are
  // kept in this browser until the next "Save report".
  var EDITS = REPORT.edits || {};
  function legacyStatus(v) { var o = {}; Object.keys(v || {}).forEach(function (k) { if (v[k] === 'FALSE_POSITIVE') o[k] = 'FALSE_POSITIVE'; }); return o; }
  var userStatus = load(STATUS_KEY, null) || EDITS.status || legacyStatus(EDITS.verdicts);
  var deletedIds = new Set(load(DELETED_KEY, []));
  var manualFindings = load(MANUAL_KEY, null) || EDITS.manual || [];
  var HEAD = load(HEAD_KEY, null) || {
    title: EDITS.title || META.title || 'Code Security Report',
    project: EDITS.project || META.project || '',
    revalidation: !!(EDITS.revalidation != null ? EDITS.revalidation : META.revalidation)
  };
  var selected = new Set(), openId = null, shownIds = [];

  var SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  var SEV_COLOR = {CRITICAL: '#b91c1c', HIGH: '#ea580c', MEDIUM: '#ca8a04', LOW: '#2563eb', INFO: '#6b7280'};
  var STATUSES = ['OPEN', 'FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'];
  var STATUS_LABEL = {OPEN: 'Not Fixed', FIXED: 'Fixed', FALSE_POSITIVE: 'False Positive', ACCEPTED_RISK: 'Accepted Risk'};

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function sevRank(s) { var i = SEV_ORDER.indexOf(s); return i < 0 ? 9 : i; }

  // ---- snippet parsing (for manual findings; server findings arrive parsed) ----
  var NUM_LINE = /^(>>>)?\s*(\d+) \| ?(.*)$/;
  function parseSnippet(text, hitLine) {
    var raw = String(text || '').replace(/\r\n?/g, '\n').split('\n');
    var parsed = [], numbered = 0;
    raw.forEach(function (l) { var m = NUM_LINE.exec(l); if (m) numbered++; parsed.push(m); });
    var lines = [];
    if (numbered && numbered >= raw.length / 2) {
      parsed.forEach(function (m, i) {
        if (m) lines.push({n: parseInt(m[2], 10), t: m[3], hit: !!m[1] || (hitLine && parseInt(m[2], 10) === hitLine)});
        else lines.push({n: null, t: raw[i], hit: false});
      });
    } else {
      raw.forEach(function (l) { lines.push({n: null, t: l, hit: false}); });
    }
    return {lines: lines, plain: lines.map(function (l) { return l.t; }).join('\n')};
  }

  // ---- manual finding -> same shape as server findings ----
  function manualToP(m) {
    var cweNum = (/(\d+)/.exec(m.cwe || '') || [])[1];
    var line = parseInt(m.line, 10) || 0;
    var sn = m.evidence ? parseSnippet(m.evidence, line) : {lines: [], plain: ''};
    return {
      id: m.finding_id, stable_id: m.finding_id, manual: true, sev: m.severity, name: m.title,
      file: m.file || '', line: line, column: 0, lang: '', tool: 'manual', rule_id: m.rule_id || 'manual.finding',
      scanner_conf: '', cwe: cweNum ? [{num: cweNum, label: 'CWE-' + cweNum, url: 'https://cwe.mitre.org/data/definitions/' + cweNum + '.html'}] : [],
      owasp: m.owasp ? {label: m.owasp, url: '', inferred: false} : null, cvss: null,
      found: '', about: m.description || '', about_src: 'manual', impact: m.impact || '', impact_src: 'manual',
      fix: m.remediation || '', fix_src: 'manual',
      snippet: {lines: sn.lines, plain: sn.plain, start: sn.lines.length && sn.lines[0].n || 0, hit: line, numbered: sn.lines.some(function (l) { return l.n != null; })},
      ai: {skipped: true},
      status: STATUSES.indexOf(m.verdict) >= 0 ? m.verdict : 'OPEN', dups: {count: 1, locations: []}, refs: [],
      first_seen: m.created_at || '', scan_status: 'MANUAL'
    };
  }

  function allFindings() { return SERVER.concat(manualFindings.map(manualToP)); }
  function effStatus(p) {
    var s = userStatus[p.id] || p.status;
    if (STATUSES.indexOf(s) >= 0) return s;
    return p.verdict === 'FALSE_POSITIVE' ? 'FALSE_POSITIVE' : 'OPEN';
  }
  function isRemoved(p) { return deletedIds.has(p.id); }

  // ---- filtering / sorting ----
  function currentList() {
    var sev = $('filter-sev').value, st = $('filter-status').value, ty = $('filter-type').value;
    var q = $('search-box').value.toLowerCase().trim(), sortBy = $('sort-by').value;
    var list = allFindings().filter(function (p) {
      if (isRemoved(p)) return false;
      if (sev && p.sev !== sev) return false;
      if (st && (st.charAt(0) === '!' ? effStatus(p) === st.slice(1) : effStatus(p) !== st)) return false;
      if (ty && p.name !== ty) return false;
      if (q) {
        var hay = [p.name, p.file, p.rule_id, p.id, p.tool, p.found, p.cwe.map(function (c) { return c.label; }).join(' ')].join(' ').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
    list.sort(function (a, b) {
      if (sortBy === 'cvss') return ((b.cvss && b.cvss.score) || 0) - ((a.cvss && a.cvss.score) || 0) || sevRank(a.sev) - sevRank(b.sev);
      if (sortBy === 'file') return String(a.file).localeCompare(String(b.file)) || (a.line - b.line);
      return sevRank(a.sev) - sevRank(b.sev) || (((b.cvss && b.cvss.score) || 0) - ((a.cvss && a.cvss.score) || 0)) || String(a.file).localeCompare(String(b.file)) || (a.line - b.line);
    });
    return list;
  }

  // ---- table ----
  function statusSelect(p) {
    var cur = effStatus(p);
    var o = STATUSES.map(function (v) { return '<option value="' + v + '"' + (v === cur ? ' selected' : '') + '>' + esc(STATUS_LABEL[v]) + '</option>'; }).join('');
    return '<select class="verdict-select st-' + esc(cur) + '" data-fid="' + esc(p.id) + '">' + o + '</select>';
  }
  function cvssChip(p) {
    if (!p.cvss) return '<span class="small">&ndash;</span>';
    return '<span class="cvss cv-' + esc(p.cvss.severity) + '" title="CVSS v3.1 ' + esc(p.cvss.source) + '">' + p.cvss.score.toFixed(1) + '</span>' +
           '<div class="small">' + esc(p.cvss.source === 'estimated' ? 'estimated' : 'reported') + '</div>';
  }
  function cweChips(p) {
    return p.cwe.map(function (c) { return '<a class="chip" href="' + esc(c.url) + '" target="_blank" rel="noopener noreferrer" data-stop="1" title="Open on MITRE">' + esc('CWE-' + c.num) + '</a>'; }).join('');
  }
  function printBlock(p) {
    var out = '<div class="print-only">';
    if (p.found) out += '<h5>What was found</h5><p>' + esc(p.found) + '</p>';
    if (p.about) out += '<h5>Description</h5><p>' + esc(p.about) + '</p>';
    if (p.impact) out += '<h5>Impact</h5><p>' + esc(p.impact) + '</p>';
    if (p.fix) out += '<h5>Solution</h5><p>' + esc(p.fix) + '</p>';
    if (p.snippet && p.snippet.lines.length) {
      out += '<h5>Code</h5><pre>' + esc(p.snippet.lines.map(function (l) { return (l.hit ? '>> ' : '   ') + (l.n != null ? String(l.n) + ' | ' : '') + l.t; }).join('\n')) + '</pre>';
    }
    return out + '</div>';
  }
  function rowHtml(p, idx) {
    var loc = p.file ? esc(p.file) + (p.line ? ' : <span class="ln">' + p.line + '</span>' : '') : '&ndash;';
    var meta = cweChips(p);
    if (p.manual) meta += '<span class="chip man">manual</span>';
    if (p.dups && p.dups.count > 1) meta += '<span class="chip warn" title="Same rule, same file: click Details to see every line">&#9888; ' + p.dups.count + ' in this file</span>';
    var st = effStatus(p), on = selected.has(p.id);
    return '<tr class="frow is-' + esc(st) + (on ? ' sel' : '') + '" data-fid="' + esc(p.id) + '">' +
      '<td class="c-chk no-print"><input type="checkbox" class="rowchk" data-fid="' + esc(p.id) + '"' + (on ? ' checked' : '') + ' title="Select"></td>' +
      '<td class="c-num">' + idx + '</td>' +
      '<td class="c-sev"><span class="badge sev-' + esc(p.sev) + '">' + esc(p.sev) + '</span></td>' +
      '<td><div class="vname">' + esc(p.name) + '</div><div class="vloc">' + loc + '</div>' +
        '<div class="vmeta">' + meta + '<span class="vid">' + esc(p.id) + ' &middot; ' + esc(p.rule_id) + '</span></div>' + printBlock(p) + '</td>' +
      '<td class="c-verdict">' + statusSelect(p) + '</td>' +
      '<td class="c-cvss">' + cvssChip(p) + '</td>' +
      '<td class="c-act no-print"><button class="btn-sm btn-view" data-act="view" data-fid="' + esc(p.id) + '">Details</button> ' +
        '<button class="btn-sm" data-act="remove" data-fid="' + esc(p.id) + '" title="Remove from report">&#128465;</button></td></tr>';
  }

  // ---- stats + charts ----
  function statCard(id, val, label, color, filterKey, filterVal) {
    return '<div class="stat-card" data-fk="' + (filterKey || '') + '" data-fv="' + (filterVal || '') + '"><h3 id="' + id + '"' + (color ? ' style="color:' + color + '"' : '') + '>' + val + '</h3><p>' + label + '</p></div>';
  }
  function renderStats(list) {
    var vis = allFindings().filter(function (p) { return !isRemoved(p); });
    function cnt(s) { return vis.filter(function (p) { return p.sev === s && effStatus(p) !== 'FALSE_POSITIVE'; }).length; }
    function cs(v) { return vis.filter(function (p) { return effStatus(p) === v; }).length; }
    $('stats').innerHTML =
      statCard('stat-shown', list.length, 'Shown', '', '', '') +
      statCard('stat-crit', cnt('CRITICAL'), 'Critical', SEV_COLOR.CRITICAL, 'sev', 'CRITICAL') +
      statCard('stat-high', cnt('HIGH'), 'High', SEV_COLOR.HIGH, 'sev', 'HIGH') +
      statCard('stat-med', cnt('MEDIUM'), 'Medium', SEV_COLOR.MEDIUM, 'sev', 'MEDIUM') +
      statCard('stat-low', cnt('LOW'), 'Low', SEV_COLOR.LOW, 'sev', 'LOW') +
      statCard('stat-open', cs('OPEN'), 'Not Fixed', '#b91c1c', 'status', 'OPEN') +
      statCard('stat-fixed', cs('FIXED'), 'Fixed', '#059669', 'status', 'FIXED') +
      statCard('stat-fp', cs('FALSE_POSITIVE'), 'False Positive', '#6b7280', 'status', 'FALSE_POSITIVE') +
      (cs('ACCEPTED_RISK') ? statCard('stat-ar', cs('ACCEPTED_RISK'), 'Accepted Risk', '#d97706', 'status', 'ACCEPTED_RISK') : '') +
      (manualFindings.length ? statCard('stat-manual', manualFindings.length, 'Added by hand', '#ea580c', '', '') : '');
    var s = $('filter-sev').value, v = $('filter-status').value;
    Array.prototype.forEach.call(document.querySelectorAll('.stat-card'), function (c) {
      var fk = c.getAttribute('data-fk'), fv = c.getAttribute('data-fv');
      c.classList.toggle('active', (fk === 'sev' && s === fv) || (fk === 'status' && v === fv));
    });
    var n = allFindings().length - vis.length;
    $('removed-info').textContent = n ? n + ' removed from the report (Undo all changes brings them back)' : '';
    $('sel-count').textContent = selected.size + ' selected';
    $('sel-all').checked = list.length > 0 && list.every(function (p) { return selected.has(p.id); });
  }
  function fillTypes() {
    var cur = $('filter-type').value, m = {};
    allFindings().forEach(function (p) { if (!isRemoved(p)) m[p.name] = (m[p.name] || 0) + 1; });
    var names = Object.keys(m).sort(function (a, b) { return m[b] - m[a] || a.localeCompare(b); });
    $('filter-type').innerHTML = '<option value="">All types</option>' + names.map(function (n) {
      return '<option value="' + esc(n) + '"' + (n === cur ? ' selected' : '') + '>' + esc(n) + ' (' + m[n] + ')</option>';
    }).join('');
  }
  function renderDonut(vis) {
    var total = vis.length, svg = $('donut'), legend = $('legend');
    var C = 2 * Math.PI * 15.9155, off = 0, html = '<circle cx="21" cy="21" r="15.9155" fill="none" stroke="#eef0f4" stroke-width="6"></circle>';
    var lg = '';
    SEV_ORDER.forEach(function (s) {
      var n = vis.filter(function (p) { return p.sev === s; }).length;
      if (!n && s === 'INFO') return;
      if (n) {
        var len = n / total * C;
        html += '<circle cx="21" cy="21" r="15.9155" fill="none" stroke="' + SEV_COLOR[s] + '" stroke-width="6" stroke-dasharray="' + len + ' ' + (C - len) + '" stroke-dashoffset="' + (-off) + '" transform="rotate(-90 21 21)"></circle>';
        off += len;
      }
      lg += '<button data-sev="' + s + '"><span class="dot" style="background:' + SEV_COLOR[s] + '"></span>' + s.charAt(0) + s.slice(1).toLowerCase() + ' <b>' + n + '</b></button>';
    });
    html += '<text x="21" y="22.5" text-anchor="middle" font-size="8" font-weight="700" fill="#1f2937">' + total + '</text>';
    svg.innerHTML = html;
    legend.innerHTML = lg;
  }
  function renderBars(el, rows, kind) {
    if (!rows.length) { el.innerHTML = '<div class="empty">No data</div>'; return; }
    var max = rows[0][1];
    el.innerHTML = rows.map(function (r) {
      return '<div class="bar-row" data-q="' + esc(r[0]) + '" title="' + esc(r[0]) + '"><div class="bar-label">' + esc(r[0]) + '</div><div class="bar-track"><div class="bar-fill" style="width:' + (r[1] / max * 100) + '%"></div></div><div class="bar-n">' + r[1] + '</div></div>';
    }).join('');
  }
  function topCounts(vis, keyFn) {
    var m = {};
    vis.forEach(function (p) { var k = keyFn(p); if (k) m[k] = (m[k] || 0) + 1; });
    return Object.keys(m).map(function (k) { return [k, m[k]]; }).sort(function (a, b) { return b[1] - a[1] || a[0].localeCompare(b[0]); }).slice(0, 6);
  }
  function renderCharts() {
    var vis = allFindings().filter(function (p) { return !isRemoved(p) && effStatus(p) !== 'FALSE_POSITIVE'; });
    renderDonut(vis);
    renderBars($('chart-types'), topCounts(vis, function (p) { return p.name; }));
    renderBars($('chart-files'), topCounts(vis, function (p) { return p.file; }));
  }

  function render() {
    fillTypes();
    var list = currentList();
    shownIds = list.map(function (p) { return p.id; });
    $('findings-body').innerHTML = list.length ? list.map(function (p, i) { return rowHtml(p, i + 1); }).join('') :
      '<tr><td colspan="7" style="text-align:center;color:#6b7280;padding:24px">No findings match the current filters.</td></tr>';
    renderStats(list);
    renderCharts();
  }

  // ---- syntax highlighting (tiny, dependency-free) ----
  var KW = {
    c: 'if else for while do switch case break continue return goto sizeof typedef struct union enum static const volatile extern void int long short char float double unsigned signed',
    cs: 'abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using var virtual void volatile while async await get set value yield',
    java: 'abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for goto if implements import instanceof int interface long native new null package private protected public return short static strictfp super switch synchronized this throw throws transient true false try var void volatile while',
    js: 'async await break case catch class const continue debugger default delete do else export extends false finally for from function if import in instanceof let new null of return static super switch this throw true try typeof undefined var void while with yield interface type enum implements private public protected readonly',
    py: 'and as assert async await break class continue def del elif else except False finally for from global if import in is lambda None nonlocal not or pass raise return True try while with yield',
    sql: 'select from where insert into values update set delete create alter drop table index view join left right inner outer on group by order having union all distinct as and or not null is in like between exists case when then else end declare begin commit rollback exec execute procedure function return if while',
    docker: 'FROM RUN CMD LABEL EXPOSE ENV ADD COPY ENTRYPOINT VOLUME USER WORKDIR ARG ONBUILD STOPSIGNAL HEALTHCHECK SHELL AS',
    xml: ''
  };
  var KWSET = {};
  Object.keys(KW).forEach(function (k) { KWSET[k] = {}; KW[k].split(' ').forEach(function (w) { if (w) KWSET[k][k === 'sql' ? w.toLowerCase() : w] = 1; }); });
  var EXT = {cs: 'cs', java: 'java', js: 'js', jsx: 'js', mjs: 'js', cjs: 'js', ts: 'js', tsx: 'js', vue: 'js', py: 'py', sql: 'sql', esql: 'sql', xml: 'xml', html: 'xml', config: 'xml', csproj: 'xml', c: 'c', cpp: 'c', h: 'c', go: 'c', php: 'c', json: 'js', yml: 'py', yaml: 'py'};
  function langOf(file) {
    var f = String(file || '').split('/').pop().toLowerCase();
    if (f === 'dockerfile' || f.indexOf('dockerfile') === 0) return 'docker';
    var e = f.indexOf('.') >= 0 ? f.split('.').pop() : '';
    return EXT[e] || 'c';
  }
  function buildRe(lang) {
    var com = (lang === 'py' || lang === 'docker') ? '#.*' : (lang === 'sql' ? '--.*|\\/\\*.*?(?:\\*\\/|$)' : (lang === 'xml' ? '<!--.*?(?:-->|$)' : '\\/\\/.*|\\/\\*.*?(?:\\*\\/|$)'));
    var str = '@?"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\'' + (lang === 'js' ? '|`(?:\\\\.|[^`\\\\])*`' : '');
    return new RegExp('(' + com + ')|(' + str + ')|(\\b\\d[\\d_]*(?:\\.\\d+)?(?:[xX][0-9a-fA-F]+)?[fFdDlLmMuU]*\\b)|([A-Za-z_$][\\w$]*)', 'g');
  }
  var RE_CACHE = {};
  function hlLine(s, lang, st) {
    var prefix = '';
    if (st.blk) {
      var e = s.indexOf('*/');
      if (e < 0) return '<span class="tk-c">' + esc(s) + '</span>';
      prefix = '<span class="tk-c">' + esc(s.slice(0, e + 2)) + '</span>';
      s = s.slice(e + 2); st.blk = false;
    }
    var re = RE_CACHE[lang] || (RE_CACHE[lang] = buildRe(lang));
    re.lastIndex = 0;
    var out = prefix, last = 0, m, kws = KWSET[lang] || {};
    while ((m = re.exec(s)) !== null) {
      if (m.index > last) out += esc(s.slice(last, m.index));
      var t = m[0];
      if (m[1]) {
        out += '<span class="tk-c">' + esc(t) + '</span>';
        if (t.indexOf('/*') === 0 && t.indexOf('*/', 2) < 0) st.blk = true;
      } else if (m[2]) out += '<span class="tk-s">' + esc(t) + '</span>';
      else if (m[3]) out += '<span class="tk-n">' + esc(t) + '</span>';
      else {
        var key = lang === 'sql' ? t.toLowerCase() : t;
        var after = s.charAt(re.lastIndex);
        if (kws[key]) out += '<span class="tk-k">' + esc(t) + '</span>';
        else if (after === '(') out += '<span class="tk-f">' + esc(t) + '</span>';
        else if (/^[A-Z][a-z]/.test(t)) out += '<span class="tk-t">' + esc(t) + '</span>';
        else out += esc(t);
      }
      last = re.lastIndex;
      if (m[0].length === 0) re.lastIndex++;
    }
    return out + esc(s.slice(last));
  }
  function codeHtml(p) {
    var sn = p.snippet;
    if (!sn || !sn.lines || !sn.lines.length) return '<div class="empty">No code snippet was captured for this finding.</div>';
    var lang = langOf(p.file), st = {blk: false};
    var rows = sn.lines.map(function (l) {
      return '<div class="cl' + (l.hit ? ' hit' : '') + '"><span class="n">' + (l.n != null ? l.n : '') + '</span><span class="t">' + (l.t === '' ? ' ' : hlLine(l.t, lang, st)) + '</span></div>';
    }).join('');
    return '<div class="code"><div class="code-top"><span>' + esc(p.file || 'snippet') + (p.line ? ' &middot; line ' + p.line : '') + '</span><button data-copy="code">Copy code</button></div><div class="code-scroll">' + rows + '</div></div>';
  }

  // ---- details drawer ----
  function srcTag(src) {
    var map = {ai: ['AI written', 'src-ai'], kb: ['Built-in knowledge base', 'src-kb'], scanner: ['Scanner', 'src-scanner'], manual: ['Added manually', 'src-manual'], generic: ['Generic guidance', 'src-generic']};
    var m = map[src]; return m ? '<span class="src ' + m[1] + '">' + m[0] + '</span>' : '';
  }
  function section(title, bodyHtml, src) { return '<div class="sec"><h4>' + title + ' ' + srcTag(src) + '</h4>' + bodyHtml + '</div>'; }
  function analysisHtml(p) {
    // the reviewer's explanation only (when there is one); no verdict / confidence labels
    var a = p.ai || {};
    if (a.skipped || !a.reason) return '';
    var h = '<div class="txt">' + esc(a.reason) + '</div>';
    if (a.evidence) h += '<div class="small" style="margin-top:10px"><b>Lines quoted as evidence</b></div><pre class="pre-plain" style="background:#0f172a;color:#e2e8f0;border-radius:8px;margin:4px 0 0;font-size:.78rem">' + esc(a.evidence) + '</pre>';
    return '<div class="box ai">' + h + '</div>';
  }
  function scoreHtml(p) {
    var h = '<div class="box">';
    if (p.cvss) {
      h += '<div class="score-row"><span class="score-big cv-' + esc(p.cvss.severity) + '">' + p.cvss.score.toFixed(1) + '</span><div><b>CVSS v3.1 &middot; ' + esc(p.cvss.severity) + '</b>' +
           '<div class="small">' + (p.cvss.source === 'estimated' ? 'Estimated: typical worst-case score for this weakness class, not measured on your system. Your real score depends on your environment.' : 'Reported by the scanner.') + '</div></div></div>' +
           '<div class="vec" style="margin-top:8px">' + esc(p.cvss.vector) + ' &middot; <a href="' + esc(p.cvss.url) + '" target="_blank" rel="noopener noreferrer">open calculator</a></div>';
    } else h += '<div class="small">No CVSS score available for this finding.</div>';
    h += '<dl class="kv" style="margin-top:10px">';
    var ssev = p.scanner_sev || p.sev;
    h += '<dt>Scanner severity</dt><dd><span class="badge sev-' + esc(ssev) + '">' + esc(ssev) + '</span>' + (ssev !== p.sev ? ' <span class="small">&rarr; adjusted to ' + esc(p.sev) + '</span>' : '') + '</dd>';
    if (p.tools && p.tools.length > 1) h += '<dt>Reported by</dt><dd>' + p.tools.map(function (t) { return '<span class="chip">' + esc(t) + '</span>'; }).join(' ') + ' <span class="small">(independent scanners agree)</span></dd>';
    if (p.controls) h += '<dt>Controls</dt><dd class="small">' + esc(p.controls) + '</dd>';
    if (p.cwe.length) h += '<dt>CWE</dt><dd>' + p.cwe.map(function (c) { return '<a class="chip" href="' + esc(c.url) + '" target="_blank" rel="noopener noreferrer">' + esc(c.label) + ' &#8599;</a>' + (c.inferred ? ' <span class="small">(inferred from the rule name)</span>' : ''); }).join(' ') + '</dd>';
    if (p.owasp) h += '<dt>OWASP Top 10</dt><dd>' + (p.owasp.url ? '<a class="chip" href="' + esc(p.owasp.url) + '" target="_blank" rel="noopener noreferrer">' + esc(p.owasp.label) + ' &#8599;</a>' : esc(p.owasp.label)) + (p.owasp.inferred ? ' <span class="small">(mapped from CWE)</span>' : '') + '</dd>';
    (p.refs || []).filter(function (r) { return r.kind === 'cve'; }).forEach(function (r) { h += '<dt>CVE</dt><dd><a class="chip" href="' + esc(r.url) + '" target="_blank" rel="noopener noreferrer">' + esc(r.label) + ' &#8599;</a></dd>'; });
    return h + '</dl></div>';
  }
  function drawerHtml(p) {
    var h = '';
    var where = '<div class="where"><span>&#128205;</span><code>' + esc(p.file || 'unknown file') + '</code>' +
      (p.line ? '<span><b>line ' + p.line + '</b>' + (p.column ? ', col ' + p.column : '') + '</span>' : '') +
      '<span class="chip">' + esc(p.tool) + '</span><span class="chip">' + esc(p.rule_id) + '</span></div>';
    h += section('Where is the issue', where + codeHtml(p), '');
    if (p.found) h += section('What the scanner found', '<div class="box"><div class="txt">' + esc(p.found) + '</div></div>', 'scanner');
    if (p.about) h += section('Description', '<div class="txt">' + esc(p.about) + '</div>', p.about_src);
    if (p.impact) h += section('Impact (risk)', '<div class="box risk"><div class="txt">' + esc(p.impact) + '</div></div>', p.impact_src);
    if (p.fix) h += section('Solution (how to fix)', '<div class="box fix"><div class="txt">' + esc(p.fix) + '</div></div>', p.fix_src);
    var an = analysisHtml(p);
    if (an) h += section('Analysis', an, '');
    h += section('Risk score &amp; references', scoreHtml(p), '');
    if (p.dups && p.dups.count > 1 && p.dups.locations && p.dups.locations.length) {
      h += section('Also found in ' + p.dups.count + ' places', '<ul class="dup-list">' + p.dups.locations.map(function (l) { return '<li><code>' + esc(l.path) + '</code> : line ' + esc(l.line) + '</li>'; }).join('') + '</ul>', '');
    }
    return h;
  }
  function openDrawer(fid) {
    var p = allFindings().filter(function (x) { return x.id === fid; })[0];
    if (!p) return;
    openId = fid;
    $('dr-sev').innerHTML = '<span class="badge sev-' + esc(p.sev) + '">' + esc(p.sev) + '</span>' + (p.manual ? ' <span class="chip man">manual</span>' : '');
    $('dr-title').textContent = p.name;
    $('dr-sub').textContent = p.id + (p.first_seen ? '  ·  first seen ' + String(p.first_seen).slice(0, 10) : '');
    $('dr-body').innerHTML = drawerHtml(p);
    $('dr-body').scrollTop = 0;
    var hit = $('dr-body').querySelector('.cl.hit');
    if (hit && hit.scrollIntoView) { var sc = $('dr-body').querySelector('.code-scroll'); if (sc) sc.scrollTop = Math.max(0, hit.offsetTop - 80); }
    $('dr-foot').innerHTML = '<span class="small">Status:</span> ' + statusSelect(p) +
      '<button class="btn-sm danger" data-act="remove" data-fid="' + esc(p.id) + '">&#128465; Remove from report</button>';
    $('drawer').classList.add('show'); $('drawer-backdrop').classList.add('show');
    $('drawer').setAttribute('aria-hidden', 'false');
  }
  function closeDrawer() {
    openId = null;
    $('drawer').classList.remove('show'); $('drawer-backdrop').classList.remove('show');
    $('drawer').setAttribute('aria-hidden', 'true');
  }
  function step(d) {
    if (!openId) return;
    var i = shownIds.indexOf(openId);
    if (i < 0) return;
    var n = shownIds[i + d];
    if (n) openDrawer(n);
  }

  // ---- exports ----
  function download(name, text, type) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type: type}));
    a.download = name; document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function cweString(p) { return p.cwe.map(function (c) { return c.label; }).join('; ') || 'Unknown'; }
  function exportCsv() {
    var rows = [['Finding ID', 'Severity', 'Status', 'Vulnerability', 'File', 'Line', 'Rule', 'CWE', 'CVSS', 'Description']];
    currentList().forEach(function (p) {
      rows.push([p.id, p.sev, STATUS_LABEL[effStatus(p)], p.name, p.file, p.line, p.rule_id, cweString(p), p.cvss ? p.cvss.score : '',
        (p.found || p.about || '').replace(/\s+/g, ' ')]);
    });
    var csv = rows.map(function (r) { return r.map(function (c) {
      var s = String(c == null ? '' : c);
      if (/^[=+\-@]/.test(s)) s = "'" + s;
      return '"' + s.replace(/"/g, '""') + '"';
    }).join(','); }).join('\n');
    download(fileBase() + '.csv', csv, 'text/csv');
  }
  function fileBase() {
    var M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], d = new Date();
    var name = (HEAD.project || META.scan_id || 'report').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'report';
    return name + (HEAD.revalidation ? '_Revalidation' : '') + '_' + ('0' + d.getDate()).slice(-2) + '-' + M[d.getMonth()] + '-' + d.getFullYear();
  }

  // ---- changes ----
  function setStatus(ids, st) {
    ids.forEach(function (id) { userStatus[id] = st; });
    save(STATUS_KEY, userStatus);
  }
  function removeIds(ids) {
    ids.forEach(function (id) { deletedIds.add(id); selected['delete'](id); });
    save(DELETED_KEY, Array.from(deletedIds));
  }
  function applyFilterFromCard(card) {
    var fk = card.getAttribute('data-fk'), fv = card.getAttribute('data-fv');
    if (!fk) return;
    var sel = $(fk === 'sev' ? 'filter-sev' : 'filter-status');
    sel.value = sel.value === fv ? (fk === 'status' ? '' : '') : fv;
    render();
  }
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (t.closest('[data-stop]')) return;
    var copy = t.closest('[data-copy]');
    if (copy) {
      var p = allFindings().filter(function (x) { return x.id === openId; })[0];
      if (p) {
        var txt = p.snippet.plain, done = function () { copy.textContent = 'Copied'; setTimeout(function () { copy.textContent = 'Copy code'; }, 1200); };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(done, done);
        else { var ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (x) {} ta.remove(); done(); }
      }
      return;
    }
    var bulk = t.closest('[data-bulk]');
    if (bulk) {
      var ids = Array.from(selected), what = bulk.getAttribute('data-bulk');
      if (!ids.length) { alert('Tick the rows first (or "Select all shown").'); return; }
      if (what === 'REMOVE') {
        if (!confirm('Remove ' + ids.length + ' finding(s) from the report?')) return;
        removeIds(ids); closeDrawer();
      } else setStatus(ids, what);
      selected.clear(); render(); return;
    }
    var act = t.closest('[data-act]');
    if (act) {
      var fid = act.getAttribute('data-fid'), a = act.getAttribute('data-act');
      if (a === 'view') openDrawer(fid);
      if (a === 'remove') { removeIds([fid]); if (openId === fid) closeDrawer(); render(); }
      return;
    }
    var card = t.closest('.stat-card'); if (card) { applyFilterFromCard(card); return; }
    var lg = t.closest('#legend button'); if (lg) { var s = $('filter-sev'); s.value = s.value === lg.getAttribute('data-sev') ? '' : lg.getAttribute('data-sev'); render(); return; }
    var bar = t.closest('.bar-row'); if (bar) { var sb = $('search-box'); sb.value = sb.value === bar.getAttribute('data-q') ? '' : bar.getAttribute('data-q'); render(); return; }
    if (t.closest('select, input, a, button, .editable')) return;
    var row = t.closest('tr.frow'); if (row) openDrawer(row.getAttribute('data-fid'));
  });
  document.addEventListener('change', function (e) {
    var t = e.target;
    if (t.classList && t.classList.contains('rowchk')) {
      var id = t.getAttribute('data-fid');
      if (t.checked) selected.add(id); else selected['delete'](id);
      render(); return;
    }
    if (t.id === 'sel-all') {
      currentList().forEach(function (p) { if (t.checked) selected.add(p.id); else selected['delete'](p.id); });
      render(); return;
    }
    var sel = t.closest ? t.closest('.verdict-select') : null;
    if (!sel) return;
    setStatus([sel.getAttribute('data-fid')], sel.value);
    render(); if (openId) openDrawer(openId);
  });
  ['filter-sev', 'filter-status', 'filter-type', 'sort-by'].forEach(function (id) { $(id).addEventListener('change', function () { selected.clear(); render(); }); });
  $('search-box').addEventListener('input', function () { selected.clear(); render(); });
  $('drawer-backdrop').addEventListener('click', closeDrawer);
  $('dr-close').addEventListener('click', closeDrawer);
  $('dr-prev').addEventListener('click', function () { step(-1); });
  $('dr-next').addEventListener('click', function () { step(1); });
  document.addEventListener('keydown', function (e) {
    var tag = (e.target.tagName || '').toLowerCase();
    if (e.key === 'Escape') { if ($('modal-backdrop').classList.contains('show')) $('modal-backdrop').classList.remove('show'); else closeDrawer(); }
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target.isContentEditable)) {
      if (e.key === 'Enter' && e.target.isContentEditable) { e.preventDefault(); e.target.blur(); }
      return;
    }
    if (e.key === 'ArrowRight') step(1);
    if (e.key === 'ArrowLeft') step(-1);
  });
  $('btn-pdf').addEventListener('click', function () { window.print(); });
  $('btn-csv').addEventListener('click', exportCsv);
  $('btn-save').addEventListener('click', saveReport);
  $('btn-reval').addEventListener('click', function () { HEAD.revalidation = !HEAD.revalidation; save(HEAD_KEY, HEAD); header(); });
  function saveReport() {
    // removed findings are dropped from the file itself; status, heading, project and added findings go inside it
    var data = JSON.parse(JSON.stringify(REPORT));
    data.findings = SERVER.filter(function (p) { return !isRemoved(p); });
    var keep = {};
    data.findings.forEach(function (p) { keep[p.id] = 1; });
    var st = {};
    Object.keys(userStatus).forEach(function (k) { if (keep[k] || k.indexOf('MANUAL-') === 0) st[k] = userStatus[k]; });
    data.edits = {
      status: st,
      manual: manualFindings.filter(function (m) { return !deletedIds.has(m.finding_id); }),
      title: HEAD.title, project: HEAD.project, revalidation: HEAD.revalidation
    };
    data.meta = data.meta || {};
    data.meta.project = HEAD.project; data.meta.title = HEAD.title; data.meta.revalidation = HEAD.revalidation;
    data.edited_at = new Date().toISOString();
    var clone = document.documentElement.cloneNode(true);
    var json = JSON.stringify(data).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
    clone.querySelector('#report-data').textContent = json;
    clone.querySelector('#findings-body').innerHTML = '';
    var name = fileBase() + '.html';
    download(name, '<!DOCTYPE html>\n' + clone.outerHTML, 'text/html');
    alert('Saved ' + name + '\nFindings in this file: ' + (data.findings.length + data.edits.manual.length) + '. Send this file to the developer.');
  }
  $('btn-reset').addEventListener('click', function () {
    if (!confirm('Undo every change made in this report (status, removed findings, added findings, heading)?')) return;
    try { [STATUS_KEY, DELETED_KEY, MANUAL_KEY, HEAD_KEY].forEach(function (k) { localStorage.removeItem(k); }); } catch (x) {}
    userStatus = EDITS.status || legacyStatus(EDITS.verdicts); deletedIds.clear(); manualFindings = EDITS.manual || [];
    HEAD = {title: EDITS.title || META.title || 'Code Security Report', project: EDITS.project || META.project || '',
            revalidation: !!(EDITS.revalidation != null ? EDITS.revalidation : META.revalidation)};
    selected.clear(); closeDrawer(); header(); render();
  });

  // ---- add finding modal ----
  var modal = $('modal-backdrop');
  $('btn-add-manual').addEventListener('click', function () {
    ['m-title', 'm-file', 'm-line', 'm-rule', 'm-description', 'm-impact', 'm-remediation', 'm-evidence', 'm-cwe', 'm-owasp'].forEach(function (id) { $(id).value = ''; });
    $('m-severity').value = 'HIGH'; $('m-verdict').value = 'OPEN';
    modal.classList.add('show');
  });
  $('btn-modal-cancel').addEventListener('click', function () { modal.classList.remove('show'); });
  modal.addEventListener('click', function (e) { if (e.target === modal) modal.classList.remove('show'); });
  $('btn-modal-save').addEventListener('click', function () {
    var title = $('m-title').value.trim();
    if (!title) { alert('Vulnerability Name required'); return; }
    manualFindings.push({
      finding_id: 'MANUAL-' + Date.now().toString(36).toUpperCase(), severity: $('m-severity').value, verdict: $('m-verdict').value, title: title,
      file: $('m-file').value.trim(), line: $('m-line').value.trim(), rule_id: $('m-rule').value.trim() || 'manual.finding',
      description: $('m-description').value.trim(), impact: $('m-impact').value.trim(), remediation: $('m-remediation').value.trim(),
      evidence: $('m-evidence').value, cwe: $('m-cwe').value.trim(), owasp: $('m-owasp').value.trim(), created_at: new Date().toISOString()
    });
    save(MANUAL_KEY, manualFindings); modal.classList.remove('show'); render();
  });

  // ---- header: heading, project name (both editable in place), Revalidation tag ----
  function header() {
    var parts = [];
    function add(k, v) { if (v) parts.push('<span>' + k + ' <b>' + esc(v) + '</b></span>'); }
    parts.push('<span>Project <b id="rep-project" class="editable" contenteditable="true" spellcheck="false" title="Click to change the project name">' + esc(HEAD.project || 'Project') + '</b></span>');
    add('Scan', META.scan_id); add('Scanned', META.scan_time); add('Files', META.files_scanned);
    var D = META.delta || {};
    if (D.new != null && (D.new || D.persisting || D.potentially_fixed || D.resolved))
      parts.push('<span>Since last scan <b>' + D.new + ' new</b> &middot; <b>' + ((D.potentially_fixed || 0) + (D.resolved || 0)) + ' fixed</b> &middot; ' + (D.persisting || 0) + ' still open</span>');
    if (META.sca_link) parts.push('<span><a href="' + esc(META.sca_link) + '">Dependency (SCA) report &rarr;</a></span>');
    if (META.note) parts.push('<span>' + esc(META.note) + '</span>');
    $('meta').innerHTML = parts.join('');
    $('rep-title').textContent = HEAD.title || 'Code Security Report';
    $('rep-reval').classList.toggle('on', !!HEAD.revalidation);
    $('btn-reval').textContent = 'Revalidation: ' + (HEAD.revalidation ? 'ON' : 'OFF');
    document.title = (HEAD.revalidation ? 'Revalidation - ' : '') + (HEAD.title || 'Code Security Report') + (HEAD.project ? ' - ' + HEAD.project : '');
    $('rep-project').addEventListener('input', function (e) { HEAD.project = e.target.textContent.trim(); save(HEAD_KEY, HEAD); });
    $('rep-project').addEventListener('blur', header);
    if (META.banner) { $('ai-banner').textContent = META.banner; $('ai-banner').classList.add('show'); }
  }
  $('rep-title').addEventListener('input', function (e) { HEAD.title = e.target.textContent.trim(); save(HEAD_KEY, HEAD); });
  $('rep-title').addEventListener('blur', header);

  header();
  render();
})();
</script>
</body>
</html>
"""
