"""A short report in plain words: SUMMARY.txt next to index.html, and the same text (shortened) in the terminal.

It answers four questions: how bad is it, what are the worst code problems and where, which libraries are
vulnerable or outdated and what to upgrade to, and did every scanner run. The HTML reports stay as they are.
"""

import re
from datetime import datetime
from typing import Dict, List, Tuple

from sca_reporter import group_by_package

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
OUTDATED_ID = "OUTDATED-COMPONENT"


def _sev_counts(findings: List[Dict]) -> str:
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[str(f.get("severity", "")).upper()] = counts.get(str(f.get("severity", "")).upper(), 0) + 1
    parts = [f"{counts[s]} {s.title()}" for s in SEV_ORDER if counts.get(s)]
    return ", ".join(parts) if parts else "none"


def _what_to_do(f: Dict) -> str:
    text = re.sub(r"\s*\[Confirmed by bytecode analysis[^\]]*\]", "", str(f.get("message") or "")).strip()
    text = re.sub(r"\s+", " ", text)
    return text if len(text) <= 230 else text[:227].rsplit(" ", 1)[0] + "..."


def _where(f: Dict) -> str:
    path = str(f.get("relative_path") or f.get("file") or "")
    line = int(f.get("line") or 0)
    return f"{path}:{line}" if line else path


def build(project: str, scan_id: str, code: List[Dict], sca: List[Dict], scanner_state: Dict[str, str],
          max_code: int = 25) -> Tuple[str, str]:
    """(full text for SUMMARY.txt, short text for the terminal)."""
    code = sorted(code, key=lambda f: (SEV_ORDER.index(str(f.get("severity", "")).upper())
                                       if str(f.get("severity", "")).upper() in SEV_ORDER else 9,
                                       str(f.get("relative_path")), int(f.get("line") or 0)))
    pkgs = group_by_package(sca)
    vulnerable = [p for p in pkgs if any(v["id"] != OUTDATED_ID for v in p["vulns"])]
    outdated = [p for p in pkgs if all(v["id"] == OUTDATED_ID for v in p["vulns"])]
    sev_rank = {s: i for i, s in enumerate(SEV_ORDER)}
    vulnerable.sort(key=lambda p: (sev_rank.get(p["worst"], 9), -len(p["vulns"]), p["name"]))

    out: List[str] = []
    out.append(f"SECURITY SCAN SUMMARY - {project}")
    out.append(f"Scan {scan_id}   {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    out.append("=" * 72)
    out.append("")
    out.append("IN SHORT")
    out.append(f"  Code problems          : {len(code)}   ({_sev_counts(code)})")
    out.append(f"  Vulnerable libraries   : {len(vulnerable)}   (known CVEs: "
               f"{sum(1 for p in vulnerable for v in p['vulns'] if v['id'] != OUTDATED_ID)})")
    out.append(f"  Outdated libraries     : {len(outdated)}   (no known CVE, but far behind the latest release)")
    out.append("")

    out.append(f"1. CODE PROBLEMS  (most serious first, {min(len(code), max_code)} of {len(code)} shown)")
    if not code:
        out.append("   None found.")
    for n, f in enumerate(code[:max_code], 1):
        sure = " - confirmed by 2 scanners" if f.get("confirmed_by") else ""
        out.append(f"   {n:>2}. [{str(f.get('severity', '')).upper()}] {f.get('vulnerability_name') or f.get('rule_id')}{sure}")
        out.append(f"       Where : {_where(f)}")
        why = _what_to_do(f)
        if why:
            out.append(f"       About : {why}")
    if len(code) > max_code:
        out.append(f"   ... and {len(code) - max_code} more - open index.html for all of them.")
    out.append("")

    out.append(f"2. VULNERABLE LIBRARIES  ({len(vulnerable)})  - upgrade these")
    if not vulnerable:
        out.append("   None found.")
    for p in vulnerable[:30]:
        real = [v for v in p["vulns"] if v["id"] != OUTDATED_ID]
        top = ", ".join(v["id"] for v in real[:3]) + (f" +{len(real) - 3} more" if len(real) > 3 else "")
        upgrade = f"upgrade to {p['recommended']}" if p["recommended"] else "no fixed version yet"
        out.append(f"   [{p['worst']}] {p['name']} {p['version']}  ->  {upgrade}")
        out.append(f"       Problems: {len(real)}  ({top})")
        out.append(f"       Found in: {', '.join(p['manifests'][:2]) or '-'}")
    if len(vulnerable) > 30:
        out.append(f"   ... and {len(vulnerable) - 30} more - open sca_report.html.")
    out.append("")

    out.append(f"3. OUTDATED LIBRARIES  ({len(outdated)})  - no known CVE yet, but plan an upgrade")
    if not outdated:
        out.append("   None found.")
    for p in sorted(outdated, key=lambda p: p["name"])[:30]:
        out.append(f"   {p['name']} {p['version']}  ->  latest {p['recommended'] or '?'}    ({', '.join(p['manifests'][:1]) or '-'})")
    out.append("")

    out.append("4. DID EVERY SCANNER RUN?")
    for name, state in scanner_state.items():
        out.append(f"   {name:<9} {state}")
    out.append("")
    out.append("Files: index.html (code problems), sca_report.html (libraries), dashboard_upload.json (for the dashboard).")
    full = "\n".join(out) + "\n"

    short = [ln for ln in out[:3 + 6]]
    short.append("")
    short.append(f"TOP CODE PROBLEMS")
    for n, f in enumerate(code[:5], 1):
        short.append(f"   {n}. [{str(f.get('severity', '')).upper()}] {f.get('vulnerability_name') or f.get('rule_id')}  "
                     f"({_where(f)})")
    if len(code) > 5:
        short.append(f"   ... {len(code) - 5} more in SUMMARY.txt")
    if vulnerable:
        short.append("TOP VULNERABLE LIBRARIES")
        for p in vulnerable[:5]:
            short.append(f"   [{p['worst']}] {p['name']} {p['version']} -> "
                         f"{p['recommended'] or 'no fix yet'}")
    if outdated:
        short.append(f"OUTDATED LIBRARIES: {len(outdated)} (see SUMMARY.txt)")
    return full, "\n".join(short)
