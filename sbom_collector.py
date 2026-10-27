#!/usr/bin/env python3
"""
SBOM Collector — Trivy se SBOM + vulnerabilities collect karo.
Usage:
    python sbom_collector.py /path/to/project
    python sbom_collector.py /path/to/project --format cyclonedx
    python sbom_collector.py /path/to/project --severity CRITICAL,HIGH,MEDIUM
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime


def run(cmd, timeout=900):
    print(f"  $ {' '.join(cmd[:4])}...")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except FileNotFoundError:
        return -1, "", f"{cmd[0]} not found"


def check_trivy():
    rc, _, _ = run(["trivy", "--version"], timeout=10)
    if rc != 0:
        print("❌ Trivy not installed. Install: https://trivy.dev/")
        sys.exit(1)


def collect_sbom(target: str, fmt: str, out_dir: Path) -> Path:
    """Generate SBOM file via Trivy."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ext = "spdx.json" if "spdx" in fmt else "cdx.json"
    out_file = out_dir / f"sbom.{ext}"
    print(f"\n📦 [1/3] Collecting SBOM ({fmt})...")
    rc, _, err = run(["trivy", "fs",
                      "--format", fmt,
                      "--output", str(out_file),
                      "--quiet", target])
    if rc not in (0, 1) or not out_file.exists():
        print(f"❌ SBOM generation failed: {err[:300]}")
        sys.exit(1)
    size_kb = out_file.stat().st_size / 1024
    print(f"   ✅ SBOM saved: {out_file} ({size_kb:.1f} KB)")
    return out_file


def collect_vulns(target: str, severities: list, out_dir: Path) -> dict:
    """Get vulnerability report via Trivy."""
    print(f"\n🔎 [2/3] Scanning vulnerabilities (severity: {','.join(severities)})...")
    out_file = out_dir / "vulnerabilities.json"
    rc, stdout, err = run(["trivy", "fs",
                           "--scanners", "vuln",
                           "--severity", ",".join(severities),
                           "--format", "json",
                           "--quiet", target])
    if rc not in (0, 1):
        print(f"⚠️  Vulnerability scan issue: {err[:200]}")
        return {"Results": []}
    out_file.write_text(stdout or "{}")
    data = json.loads(stdout or "{}")
    total = sum(len(r.get("Vulnerabilities", []) or [])
                for r in data.get("Results", []))
    print(f"   ✅ Found {total} vulnerabilities")
    return data


def build_view(vuln_data: dict, sbom_data: dict, out_dir: Path, target: str, fmt: str, project_name: str = "") -> Path:
    """Build rich HTML view."""
    print(f"\n📊 [3/3] Building HTML view...")

    # Index vulnerabilities by package
    pkg_vulns = {}
    for r in vuln_data.get("Results", []):
        for v in r.get("Vulnerabilities", []) or []:
            key = f"{v.get('PkgName','')}@{v.get('InstalledVersion','')}"
            pkg_vulns.setdefault(key, {
                "name": v.get("PkgName", ""),
                "version": v.get("InstalledVersion", ""),
                "type": r.get("Type", ""),
                "target": r.get("Target", ""),
                "vulns": []
            })["vulns"].append({
                "id": v.get("VulnerabilityID", ""),
                "severity": (v.get("Severity") or "UNKNOWN").upper(),
                "title": v.get("Title", ""),
                "description": (v.get("Description") or "")[:400],
                "fixed_version": v.get("FixedVersion", "N/A"),
                "cvss": (v.get("CVSS") or {}).get("nvd", {}).get("V3Score") or
                        (v.get("CVSS") or {}).get("redhat", {}).get("V3Score"),
                "references": (v.get("References") or [])[:3],
                "published": v.get("PublishedDate", ""),
            })

    # SBOM packages (SPDX or CycloneDX)
    all_packages = []
    if "packages" in sbom_data:  # SPDX
        for p in sbom_data.get("packages", []):
            all_packages.append({
                "name": p.get("name", ""),
                "version": p.get("versionInfo", ""),
                "license": p.get("licenseConcluded", "N/A"),
                "supplier": p.get("supplier", ""),
                "type": "spdx",
            })
    elif "components" in sbom_data:  # CycloneDX
        for c in sbom_data.get("components", []):
            all_packages.append({
                "name": c.get("name", ""),
                "version": c.get("version", ""),
                "license": (c.get("licenses") or [{}])[0].get("license", {}).get("id", "N/A")
                            if c.get("licenses") else "N/A",
                "supplier": (c.get("supplier") or {}).get("name", ""),
                "type": "cdx",
            })

    # Merge: packages with vulns
    merged = {}
    for p in all_packages:
        key = f"{p['name']}@{p['version']}"
        merged[key] = {
            "name": p["name"],
            "version": p["version"],
            "license": p["license"],
            "supplier": p["supplier"],
            "vulns": pkg_vulns.get(key, {}).get("vulns", []),
        }

    # Add vuln-only packages (not in SBOM)
    for key, data in pkg_vulns.items():
        if key not in merged:
            merged[key] = {
                "name": data["name"],
                "version": data["version"],
                "license": "N/A",
                "supplier": "",
                "vulns": data["vulns"],
            }

    packages = sorted(merged.values(), key=lambda x: (len(x["vulns"]) == 0, x["name"].lower()))

    # Stats
    stats = {
        "total_packages": len(packages),
        "packages_with_vulns": sum(1 for p in packages if p["vulns"]),
        "total_vulns": sum(len(p["vulns"]) for p in packages),
        "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0,
    }
    for p in packages:
        for v in p["vulns"]:
            sev = v["severity"].lower()
            if sev in stats: stats[sev] += 1
            else: stats["unknown"] += 1

    # Build rows
    rows = []
    for p in packages:
        vuln_badge = ""
        if p["vulns"]:
            sevs = sorted(set(v["severity"] for v in p["vulns"]),
                          key=lambda s: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"UNKNOWN":4}.get(s, 5))
            vuln_badge = " ".join(
                f'<span class="badge {s.lower()}">{s}</span>' for s in sevs
            )
        else:
            vuln_badge = '<span class="badge clean">✅ Clean</span>'

        vuln_details = ""
        for v in p["vulns"]:
            refs = "".join(
                f'<li><a href="{r}" target="_blank">{r[:80]}</a></li>'
                for r in v.get("references", [])
            )
            vuln_details += f"""
                <div class="vuln-card {v['severity'].lower()}">
                    <div class="vuln-header">
                        <span class="badge {v['severity'].lower()}">{v['severity']}</span>
                        <strong>{v['id']}</strong>
                        {f'<span class="cvss">CVSS: {v["cvss"]}</span>' if v.get('cvss') else ''}
                    </div>
                    <p class="vuln-title">{v['title'] or 'No title'}</p>
                    <p class="vuln-desc">{v['description'] or 'No description'}</p>
                    <p class="vuln-fix">🔧 <strong>Fixed in:</strong> <code>{v['fixed_version']}</code></p>
                    {f'<details><summary>References</summary><ul>{refs}</ul></details>' if refs else ''}
                </div>
            """

        rows.append(f"""
            <tr class="pkg-row" data-sev-count="{len(p['vulns'])}">
                <td><strong>{p['name']}</strong></td>
                <td><code>{p['version'] or 'N/A'}</code></td>
                <td>{p['license'] or 'N/A'}</td>
                <td>{vuln_badge}</td>
                <td class="vuln-count">{len(p['vulns'])}</td>
                <td>
                    {f'<details><summary>Show {len(p["vulns"])} vulnerabilities</summary>{vuln_details}</details>' if p['vulns'] else '—'}
                </td>
            </tr>
        """)

    rows_html = "\n".join(rows)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SBOM & Vulnerability Report</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                background: #f8f9fa; color: #212529; margin: 0; padding: 20px; }}
        .container {{ max-width: 1600px; margin: 0 auto; background: #fff; padding: 24px;
                      border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ margin-top: 0; }}
        .meta {{ color: #6c757d; font-size: 0.9rem; margin-bottom: 20px; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
                       gap: 12px; margin-bottom: 20px; }}
        .stat-card {{ background: #f8f9fa; padding: 14px; border-radius: 8px; text-align: center;
                      border: 1px solid #dee2e6; }}
        .stat-card h3 {{ margin: 0; font-size: 1.8rem; }}
        .stat-card p {{ margin: 4px 0 0; color: #6c757d; font-size: 0.82rem; }}
        .toolbar {{ display: flex; gap: 10px; flex-wrap: wrap; align-items: center;
                    padding: 12px; background: #f1f3f5; border-radius: 8px; margin-bottom: 16px; }}
        .toolbar button {{ padding: 8px 14px; border-radius: 6px; border: 1px solid #ced4da;
                           background: #fff; cursor: pointer; font-size: 0.88rem; font-weight: 500; }}
        .toolbar button:hover {{ background: #e9ecef; }}
        .toolbar button.primary {{ background: #0d6efd; color: #fff; border-color: #0d6efd; }}
        .toolbar button.success {{ background: #198754; color: #fff; border-color: #198754; }}
        .toolbar input {{ padding: 7px 10px; border-radius: 6px; border: 1px solid #ced4da;
                           font-size: 0.88rem; min-width: 220px; }}
        .toolbar select {{ padding: 7px 10px; border-radius: 6px; border: 1px solid #ced4da;
                            font-size: 0.88rem; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #dee2e6;
                  vertical-align: top; font-size: 0.9rem; }}
        th {{ background: #e9ecef; font-weight: 600; position: sticky; top: 0; z-index: 5; }}
        td code {{ background: #f1f3f5; padding: 2px 6px; border-radius: 3px; font-size: 0.85rem; }}
        .badge {{ padding: 3px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 700;
                  text-transform: uppercase; display: inline-block; margin-right: 3px; }}
        .critical {{ background: #842029; color: #fff; }}
        .high {{ background: #dc3545; color: #fff; }}
        .medium {{ background: #fd7e14; color: #fff; }}
        .low {{ background: #ffc107; color: #000; }}
        .unknown, .clean {{ background: #d1e7dd; color: #0f5132; }}
        .vuln-card {{ border-left: 4px solid #dee2e6; background: #f8f9fa;
                       padding: 10px 14px; margin: 8px 0; border-radius: 4px; }}
        .vuln-card.critical {{ border-left-color: #842029; background: #f8d7da30; }}
        .vuln-card.high {{ border-left-color: #dc3545; background: #f8d7da20; }}
        .vuln-card.medium {{ border-left-color: #fd7e14; background: #fff3cd20; }}
        .vuln-card.low {{ border-left-color: #ffc107; background: #fff3cd10; }}
        .vuln-header {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
                         margin-bottom: 6px; }}
        .vuln-header strong {{ font-family: monospace; font-size: 0.9rem; }}
        .cvss {{ background: #495057; color: #fff; padding: 2px 6px; border-radius: 3px;
                 font-size: 0.72rem; font-weight: 600; }}
        .vuln-title {{ margin: 4px 0; font-weight: 600; font-size: 0.9rem; }}
        .vuln-desc {{ margin: 4px 0; color: #495057; font-size: 0.85rem; line-height: 1.4; }}
        .vuln-fix {{ margin: 6px 0 4px; font-size: 0.85rem; color: #0f5132; }}
        .vuln-fix code {{ background: #d1e7dd; padding: 2px 6px; border-radius: 3px; }}
        details {{ margin-top: 6px; }}
        details summary {{ cursor: pointer; font-weight: 600; font-size: 0.85rem;
                            color: #0d6efd; user-select: none; }}
        details ul {{ margin: 6px 0; padding-left: 20px; font-size: 0.8rem; }}
        details ul li {{ margin: 3px 0; }}
        details ul li a {{ color: #0d6efd; text-decoration: none; word-break: break-all; }}
        tr.no-vuln td {{ color: #adb5bd; }}
        tr.no-vuln td strong, tr.no-vuln td code {{ color: #6c757d; }}
        .sortable {{ cursor: pointer; user-select: none; }}
        .sortable:hover {{ background: #dee2e6; }}
        .sortable::after {{ content: " ⇅"; opacity: 0.4; }}
        @media print {{
            body {{ background: #fff; padding: 0; }}
            .container {{ box-shadow: none; padding: 10px; max-width: 100%; }}
            .toolbar {{ display: none; }}
            details {{ display: block; }}
            details > summary {{ display: none; }}
            details > * {{ display: block !important; }}
            th, td {{ font-size: 9pt; padding: 5px; }}
            .vuln-card {{ page-break-inside: avoid; }}
        }}
    </style>
</head>
<body>
<div class="container">
    <h1>📦 SBOM & Vulnerability Report</h1>
    <p class="meta">
        Target: <strong>{project_name or target}</strong> |
        Generated: <strong>{generated}</strong> |
        Format: <strong>{fmt}</strong>
    </p>

    <div class="stats-grid">
        <div class="stat-card"><h3>{stats['total_packages']}</h3><p>Total Packages</p></div>
        <div class="stat-card"><h3 style="color:#dc3545">{stats['packages_with_vulns']}</h3><p>Packages with CVEs</p></div>
        <div class="stat-card"><h3>{stats['total_vulns']}</h3><p>Total Vulnerabilities</p></div>
        <div class="stat-card"><h3 style="color:#842029">{stats['critical']}</h3><p>Critical</p></div>
        <div class="stat-card"><h3 style="color:#dc3545">{stats['high']}</h3><p>High</p></div>
        <div class="stat-card"><h3 style="color:#fd7e14">{stats['medium']}</h3><p>Medium</p></div>
        <div class="stat-card"><h3 style="color:#ffc107">{stats['low']}</h3><p>Low</p></div>
    </div>

    <div class="toolbar">
        <input type="text" id="search" placeholder="🔍 Search package / CVE / version...">
        <select id="filter">
            <option value="">All packages</option>
            <option value="vuln">Only with vulnerabilities</option>
            <option value="clean">Only clean packages</option>
        </select>
        <select id="severity-filter">
            <option value="">All severities</option>
            <option value="CRITICAL">Has Critical</option>
            <option value="HIGH">Has High</option>
            <option value="MEDIUM">Has Medium</option>
            <option value="LOW">Has Low</option>
        </select>
        <button class="primary" onclick="expandAll()">📂 Expand All</button>
        <button class="primary" onclick="collapseAll()">📁 Collapse All</button>
        <button class="success" onclick="window.print()">📥 Download PDF</button>
    </div>

    <table>
        <thead>
            <tr>
                <th class="sortable" data-sort="name">Package</th>
                <th class="sortable" data-sort="version">Version</th>
                <th>License</th>
                <th>Severity</th>
                <th class="sortable" data-sort="count"># CVEs</th>
                <th>Details</th>
            </tr>
        </thead>
        <tbody id="tbody">
            {rows_html}
        </tbody>
    </table>
</div>

<script>
(function() {{
    const tbody = document.getElementById('tbody');
    const rows = Array.from(tbody.querySelectorAll('tr.pkg-row'));
    let sortKey = 'count';
    let sortAsc = false;

    function getVal(row, key) {{
        if (key === 'name') return row.cells[0].innerText.toLowerCase();
        if (key === 'version') return row.cells[1].innerText.toLowerCase();
        if (key === 'count') return parseInt(row.dataset.sevCount || '0', 10);
        return '';
    }}

    function applyFilters() {{
        const q = document.getElementById('search').value.toLowerCase();
        const filter = document.getElementById('filter').value;
        const sevFilter = document.getElementById('severity-filter').value;

        rows.forEach(row => {{
            const count = parseInt(row.dataset.sevCount || '0', 10);
            let show = true;
            if (q && !row.innerText.toLowerCase().includes(q)) show = false;
            if (filter === 'vuln' && count === 0) show = false;
            if (filter === 'clean' && count > 0) show = false;
            if (sevFilter) {{
                const badges = row.querySelectorAll('.badge');
                const hasSev = Array.from(badges).some(b => b.textContent.trim().toUpperCase() === sevFilter);
                if (!hasSev) show = false;
            }}
            row.style.display = show ? '' : 'none';
        }});
    }}

    function applySort() {{
        const sorted = rows.slice().sort((a, b) => {{
            const va = getVal(a, sortKey), vb = getVal(b, sortKey);
            if (va < vb) return sortAsc ? -1 : 1;
            if (va > vb) return sortAsc ? 1 : -1;
            return 0;
        }});
        sorted.forEach(r => tbody.appendChild(r));
    }}

    document.querySelectorAll('.sortable').forEach(th => {{
        th.addEventListener('click', () => {{
            const key = th.dataset.sort;
            if (sortKey === key) sortAsc = !sortAsc;
            else {{ sortKey = key; sortAsc = true; }}
            applySort();
        }});
    }});

    document.getElementById('search').addEventListener('input', applyFilters);
    document.getElementById('filter').addEventListener('change', applyFilters);
    document.getElementById('severity-filter').addEventListener('change', applyFilters);

    window.expandAll = () => document.querySelectorAll('details').forEach(d => d.open = true);
    window.collapseAll = () => document.querySelectorAll('details').forEach(d => d.open = false);

    applySort();
}})();
</script>
</body>
</html>"""

    out_file = out_dir / "sbom_view.html"
    out_file.write_text(html, encoding="utf-8")
    print(f"   ✅ HTML view saved: {out_file}")
    return out_file


def main():
    ap = argparse.ArgumentParser(description="SBOM Collector + Viewer")
    ap.add_argument("target", help="Project folder ya file path")
    ap.add_argument("--format", default="spdx-json",
                    choices=["spdx-json", "cyclonedx"],
                    help="SBOM format (default: spdx-json)")
    ap.add_argument("--severity", default="CRITICAL,HIGH,MEDIUM,LOW",
                    help="Comma-separated severities to include")
    ap.add_argument("--out", default="./sbom_reports",
                    help="Output directory")
    ap.add_argument("--name", default="",
                    help="Project/Client name to show in report (default: target path)")
    args = ap.parse_args()

    target = str(Path(args.target).resolve())
    if not Path(target).exists():
        print(f"❌ Target not found: {target}")
        sys.exit(1)

    out_dir = Path(args.out) / f"sbom_{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}"
    severities = [s.strip().upper() for s in args.severity.split(",") if s.strip()]

    print(f"\n{'='*60}")
    print(f"  SBOM Collector — Target: {target}")
    print(f"  Output: {out_dir}")
    print(f"{'='*60}\n")

    check_trivy()
    sbom_file = collect_sbom(target, args.format, out_dir)
    vuln_data = collect_vulns(target, severities, out_dir)

    try:
        sbom_data = json.loads(sbom_file.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"⚠️  Could not parse SBOM: {e}")
        sbom_data = {}

    view = build_view(vuln_data, sbom_data, out_dir, target, args.format, project_name=args.name)

    print(f"\n{'='*60}")
    print(f"  ✅ DONE")
    print(f"{'='*60}")
    print(f"  📄 HTML report: {view}")
    print(f"  📦 SBOM file:   {sbom_file}")
    print(f"  🔎 Vulnerabilities: {out_dir / 'vulnerabilities.json'}")
    print(f"\n  Open in browser: file://{view.absolute()}")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
