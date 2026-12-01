#!/usr/bin/env python3
"""SCA Reporter - the dependency (Software Composition Analysis) report, separate from the code-security report.

Used two ways
  * by the scanner:   build_sca_report(findings, project, out_dir)   (findings come from TrivyEngine, no 2nd Trivy run)
  * standalone:       python sca_reporter.py <project-dir> [--name X] [--out DIR]

Output: sca_report.html (grouped per package, with an upgrade plan), sca_findings.json, sca_report.csv
"""
import argparse
import csv
import html
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "UNKNOWN": 1}
esc = lambda v: html.escape(str(v if v is not None else ""), quote=True)


# ───────────────────────────── version helpers
def _vt(v: str) -> Tuple:
    nums = re.findall(r"\d+", str(v).split("-")[0].split("+")[0])
    return tuple(int(n) for n in nums[:4]) or (0,)


def best_fix(installed: str, fixed_field: str) -> str:
    """Trivy lists one fixed version per release branch ('4.17.21, 5.0.0'). Prefer the same major version
    (smallest upgrade risk), otherwise the lowest."""
    opts = [x.strip() for x in str(fixed_field or "").split(",") if x.strip()]
    if not opts:
        return ""
    same_major = [o for o in opts if _vt(o)[:1] == _vt(installed)[:1] and _vt(o) > _vt(installed)]
    pool = same_major or opts
    return sorted(pool, key=_vt)[0]


# ───────────────────────────── grouping
def group_by_package(findings: List[Dict]) -> List[Dict]:
    pk: Dict[Tuple, Dict] = {}
    seen = set()
    for f in findings:
        key = (f.get("package_name") or "?", f.get("installed_version") or "")
        vid = f.get("rule_id", "")
        p = pk.setdefault(key, {"name": key[0], "version": key[1], "ecosystem": f.get("ecosystem") or f.get("language", ""),
                                "manifests": set(), "relationship": "", "dev": True, "vulns": []})
        p["manifests"].add(f.get("manifest") or f.get("relative_path", ""))
        p["relationship"] = p["relationship"] or f.get("relationship", "")
        p["dev"] = p["dev"] and bool(f.get("dev_dependency"))
        if (key, vid) in seen:                                   # same CVE found via several lock files
            continue
        seen.add((key, vid))
        p["vulns"].append({
            "id": vid, "severity": str(f.get("severity", "UNKNOWN")).upper(),
            "title": f.get("advisory_title") or f.get("message", ""),
            "description": f.get("advisory_description", ""), "cvss": f.get("cvss_score"),
            "fixed_field": f.get("fixed_version", ""), "fix": best_fix(key[1], f.get("fixed_version", "")),
            "published": f.get("published", ""), "refs": f.get("references") or [], "url": f.get("primary_url", ""),
            "cwe": f.get("cwe", ""),
        })
    out = []
    for p in pk.values():
        p["vulns"].sort(key=lambda v: (-SEV_RANK.get(v["severity"], 0), v["id"]))
        fixes = [v["fix"] for v in p["vulns"] if v["fix"]]
        p["recommended"] = max(fixes, key=_vt) if fixes else ""
        p["unfixable"] = sum(1 for v in p["vulns"] if not v["fix"])
        p["worst"] = p["vulns"][0]["severity"] if p["vulns"] else "UNKNOWN"
        p["manifests"] = sorted(m for m in p["manifests"] if m)
        out.append(p)
    out.sort(key=lambda p: (-SEV_RANK.get(p["worst"], 0), p["dev"], -len(p["vulns"]), p["name"].lower()))
    return out


# ───────────────────────────── HTML
_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1f2933;--mute:#6b7785;--line:#e3e7ec;--accent:#2563eb;
--crit:#7f1d1d;--high:#dc2626;--med:#ea580c;--low:#ca8a04;--unk:#8896a5}
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink);margin:0;padding:20px}
.wrap{max-width:1500px;margin:0 auto}h1{font-size:1.4rem;margin:0 0 4px}h2{font-size:1.05rem;margin:26px 0 10px}
.sub{color:var(--mute);margin-bottom:18px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;text-align:center}
.card b{display:block;font-size:1.6rem}.card span{color:var(--mute);font-size:.8rem}
.panel{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 14px 14px;overflow-x:auto}
table{width:100%;border-collapse:collapse}th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font-size:.75rem;text-transform:uppercase;color:var(--mute);letter-spacing:.04em}
code{background:#eef2f6;padding:1px 6px;border-radius:4px;font-size:.85em}
.b{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:.7rem;font-weight:700}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.UNKNOWN{background:var(--unk)}
.tag{font-size:.72rem;color:var(--mute);border:1px solid var(--line);border-radius:10px;padding:0 7px;margin-left:4px}
.up{color:#166534;font-weight:700}.none{color:#b45309}.bar{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
.bar input,.bar select,.bar button{padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:#fff;font-size:.85rem}
.bar button{cursor:pointer}details>summary{cursor:pointer;color:var(--accent);font-weight:600}
.v{border-left:4px solid var(--line);padding:8px 12px;margin:8px 0;background:#fafbfc;border-radius:4px}
.v.CRITICAL{border-color:var(--crit)}.v.HIGH{border-color:var(--high)}.v.MEDIUM{border-color:var(--med)}.v.LOW{border-color:var(--low)}
.v p{margin:4px 0;color:#3e4c59;font-size:.85rem}.v a{color:var(--accent);text-decoration:none;font-size:.82rem}
.warn{background:#fff7e6;border:1px solid #f5c26b;color:#7a4b00;border-radius:8px;padding:10px 14px;margin:0 0 12px}\n.cov{margin:0 0 6px}.cov summary{cursor:pointer;color:var(--accent);font-weight:600;margin-bottom:8px}\n.hidden{display:none}@media print{.bar{display:none}details>*{display:block!important}body{background:#fff}}
"""

_JS = """
(function(){const rows=[...document.querySelectorAll('tr.pkg')];
function f(){const q=document.getElementById('q').value.toLowerCase(),s=document.getElementById('s').value,
x=document.getElementById('x').value,p=document.getElementById('p').checked;
rows.forEach(r=>{let ok=true;if(q&&!r.innerText.toLowerCase().includes(q))ok=false;
if(s&&!(r.dataset.sev||'').split(',').includes(s))ok=false;
if(x==='fix'&&r.dataset.fix!=='1')ok=false;if(x==='nofix'&&r.dataset.fix==='1')ok=false;
if(p&&r.dataset.dev==='1')ok=false;r.classList.toggle('hidden',!ok);});}
['q','s','x','p'].forEach(i=>document.getElementById(i).addEventListener('input',f));
window.openAll=o=>document.querySelectorAll('tr.pkg details').forEach(d=>d.open=o);})();
"""


def _badge(sev: str) -> str:
    return f'<span class="b {esc(sev)}">{esc(sev)}</span>'


def build_html(pkgs: List[Dict], project: str, counts: Dict, meta: Optional[Dict] = None) -> str:
    plan_rows = ""
    for p in [p for p in pkgs if p["recommended"]][:15]:
        plan_rows += (f'<tr><td><b>{esc(p["name"])}</b>{"<span class=tag>dev</span>" if p["dev"] else ""}'
                      f'{"<span class=tag>"+esc(p["relationship"])+"</span>" if p["relationship"] else ""}</td>'
                      f'<td><code>{esc(p["version"])}</code> → <span class="up">{esc(p["recommended"])}</span></td>'
                      f'<td>{len(p["vulns"]) - p["unfixable"]} of {len(p["vulns"])}</td><td>{_badge(p["worst"])}</td>'
                      f'<td>{esc(", ".join(p["manifests"][:2]))}</td></tr>')
    plan = (f'<h2>Upgrade plan (fix the most with the fewest changes)</h2><div class="panel"><table><thead><tr><th>Package</th>'
            f'<th>Upgrade</th><th>CVEs fixed</th><th>Worst</th><th>Manifest</th></tr></thead><tbody>{plan_rows}</tbody></table></div>'
            if plan_rows else "")

    rows = ""
    for p in pkgs:
        cards = ""
        for v in p["vulns"]:
            refs = "".join(f'<li><a href="{esc(r)}" target="_blank" rel="noopener noreferrer">{esc(r[:100])}</a></li>' for r in v["refs"][:8])
            cards += (f'<div class="v {esc(v["severity"])}"><div>{_badge(v["severity"])} <b>{esc(v["id"])}</b>'
                      f'{" · CVSS "+esc(v["cvss"]) if v["cvss"] else ""}{" · "+esc(v["published"]) if v["published"] else ""}'
                      f'{" · "+esc(v["cwe"]) if v["cwe"] not in ("", "Unknown") else ""}'
                      f'{" · <a href="+chr(34)+esc(v["url"])+chr(34)+" target=_blank rel=noopener>advisory</a>" if v["url"] else ""}</div>'
                      f'<p><b>{esc(v["title"])}</b></p><p>{esc(v["description"])}</p>'
                      f'<p>Installed <code>{esc(p["version"])}</code> → fixed in '
                      f'{"<span class=up>"+esc(v["fixed_field"])+"</span>" if v["fix"] else "<span class=none>no fix published</span>"}</p>'
                      f'{"<details><summary>References</summary><ul>"+refs+"</ul></details>" if refs else ""}</div>')
        sevs = sorted({v["severity"] for v in p["vulns"]}, key=lambda s: -SEV_RANK.get(s, 0))
        rows += (f'<tr class="pkg" data-sev="{",".join(sevs)}" data-fix="{1 if p["recommended"] else 0}" data-dev="{1 if p["dev"] else 0}">'
                 f'<td><b>{esc(p["name"])}</b>{"<br><span class=tag>"+esc(p["ecosystem"])+"</span>" if p["ecosystem"] else ""}'
                 f'{"<span class=tag>dev</span>" if p["dev"] else ""}{"<span class=tag>"+esc(p["relationship"])+"</span>" if p["relationship"] else ""}</td>'
                 f'<td><code>{esc(p["version"])}</code></td><td>{" ".join(_badge(s) for s in sevs)}</td>'
                 f'<td>{"<span class=up>"+esc(p["recommended"])+"</span>" if p["recommended"] else "<span class=none>none yet</span>"}</td>'
                 f'<td><code>{esc(", ".join(p["manifests"][:2]))}</code></td>'
                 f'<td><details><summary>{len(p["vulns"])} advisor{"y" if len(p["vulns"])==1 else "ies"}</summary>{cards}</details></td></tr>')
    meta = meta or {}
    cov = meta.get("coverage") or []
    analysed = sum(c.get("packages", 0) for c in cov)
    if not rows:
        if cov and analysed:
            msg = f"No known vulnerabilities in the {analysed} dependencies that were analysed."
        elif cov:
            msg = "Dependency files were found but Trivy could not read any packages from them (see warnings above)."
        else:
            msg = "No supported dependency files were found (package-lock.json, yarn.lock, pom.xml, *.csproj, requirements.txt ...)."
        rows = f'<tr><td colspan="6" style="text-align:center;padding:30px;color:#6b7785">{esc(msg)}</td></tr>'
    cards = "".join(f'<div class="card"><b{style}>{v}</b><span>{k}</span></div>' for k, v, style in [
        ("Packages", counts["packages"], ""), ("Advisories", counts["vulns"], ""),
        ("Critical", counts["CRITICAL"], ' style="color:var(--crit)"'), ("High", counts["HIGH"], ' style="color:var(--high)"'),
        ("Medium", counts["MEDIUM"], ' style="color:var(--med)"'), ("Low", counts["LOW"], ' style="color:var(--low)"'),
        ("With a fix", counts["fixable"], ' style="color:#166534"')])
    warn_html = "".join(f'<div class="warn">⚠ {esc(w)}</div>' for w in (meta.get("warnings") or []))
    cov_rows = "".join(f'<tr><td><code>{esc(c.get("target"))}</code></td><td>{esc(c.get("type"))}</td><td>{esc(c.get("packages"))}</td>'
                       f'<td>{esc(c.get("vulnerabilities"))}</td></tr>' for c in cov)
    cov_html = (f'<details class="cov"><summary>What was analysed ({len(cov)} dependency file(s), {analysed} packages)</summary>'
                f'<div class="panel"><table><thead><tr><th>File</th><th>Type</th><th>Packages</th><th>Advisories</th></tr></thead>'
                f'<tbody>{cov_rows}</tbody></table></div></details>') if cov else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SCA Report - {esc(project)}</title><style>{_CSS}</style></head><body><div class="wrap">
<h1>Dependency (SCA) Report</h1><div class="sub">{esc(project)} · vulnerable and outdated components found in package.json, lock files, pom.xml, *.csproj and similar manifests</div>
{warn_html}<div class="cards">{cards}</div>{cov_html}{plan}
<h2>All affected packages</h2>
<div class="bar"><input id="q" placeholder="Search package / CVE / version"><select id="s"><option value="">All severities</option>
<option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select>
<select id="x"><option value="">Fix: any</option><option value="fix">Fix available</option><option value="nofix">No fix yet</option></select>
<label style="padding:7px"><input type="checkbox" id="p"> production only</label>
<button onclick="openAll(true)">Expand all</button><button onclick="openAll(false)">Collapse all</button><button onclick="window.print()">Print / PDF</button></div>
<div class="panel"><table><thead><tr><th>Package</th><th>Installed</th><th>Severity</th><th>Upgrade to</th><th>Manifest</th><th>Advisories</th></tr></thead>
<tbody>{rows}</tbody></table></div></div><script>{_JS}</script></body></html>"""


# ───────────────────────────── public API
def build_sca_report(findings: List[Dict], project: str, out_dir, meta: Optional[Dict] = None) -> Optional[Path]:
    """Write sca_report.html / sca_findings.json / sca_report.csv into out_dir. Returns the HTML path."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pkgs = group_by_package(findings)
    counts = {"packages": len(pkgs), "vulns": sum(len(p["vulns"]) for p in pkgs), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
              "fixable": sum(1 for p in pkgs if p["recommended"])}
    for p in pkgs:
        for v in p["vulns"]:
            if v["severity"] in counts:
                counts[v["severity"]] += 1
    (out / "sca_report.html").write_text(build_html(pkgs, project, counts, meta), encoding="utf-8")
    (out / "sca_findings.json").write_text(json.dumps({"project": project, "summary": counts, "packages": pkgs, "coverage": (meta or {}).get("coverage", []),
                                                       "warnings": (meta or {}).get("warnings", [])},
                                                      indent=2, default=list), encoding="utf-8")
    with open(out / "sca_report.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["package", "installed", "advisory", "severity", "cvss", "fixed_in", "recommended_upgrade", "dev", "manifest"])
        for p in pkgs:
            for v in p["vulns"]:
                w.writerow([p["name"], p["version"], v["id"], v["severity"], v["cvss"] or "", v["fixed_field"],
                            p["recommended"], p["dev"], ";".join(p["manifests"])])
    return out / "sca_report.html"


# ───────────────────────────── standalone CLI
def main():
    ap = argparse.ArgumentParser(description="SCA Reporter (standalone)")
    ap.add_argument("target", help="Project folder")
    ap.add_argument("--name", default="")
    ap.add_argument("--severity", default="CRITICAL,HIGH,MEDIUM,LOW")
    ap.add_argument("--out", default="./sca_reports")
    a = ap.parse_args()
    target = Path(a.target).resolve()
    if not target.exists():
        sys.exit(f"Target not found: {target}")
    from engines.trivy_engine import TrivyEngine
    eng = TrivyEngine(str(target), {"trivy": {"sca": {"severity_filter": a.severity.upper().split(",")}}})
    ok, findings = eng._run_sca()
    if not ok:
        sys.exit("Trivy SCA failed (is trivy installed and its DB downloaded?)")
    path = build_sca_report(findings, a.name or target.name, Path(a.out) / f"sca_{datetime.now():%Y-%m-%d_%H-%M-%S}")
    print(f"SCA report: {path}")


if __name__ == "__main__":
    main()
