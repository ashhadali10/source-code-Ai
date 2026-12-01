"""OWASP Secure Coding Practices checklist, checked against the scan.

For each checklist section the scanner counts the findings whose CWE belongs to that section. A section with findings
shows "issues found" (with the findings listed); a section without findings shows "no automated issue found" - the
items still need a manual review, because a scanner cannot prove most checklist items from code alone.
Output: checklist.html in the report folder, plus a short block for SUMMARY.txt.
"""
import html
import re
from pathlib import Path
from typing import Dict, List, Tuple

import yaml

APP_DIR = Path(__file__).resolve().parent.parent
CHECKLIST = APP_DIR / "rules" / "compliance" / "secure_coding_checklist.yml"
_CWE_RE = re.compile(r"CWE-(\d+)")


def _text(item) -> str:
    """YAML reads an item containing ': ' as a mapping: turn it back into one line of text."""
    if isinstance(item, dict):
        return ": ".join(f"{k}: {v}" if v not in (None, "") else str(k) for k, v in item.items())
    return str(item)


def _load() -> List[Dict]:
    secs = (yaml.safe_load(CHECKLIST.read_text(encoding="utf-8")) or {}).get("sections") or []
    for sec in secs:
        sec["items"] = [_text(i) for i in sec.get("items", [])]
    return secs


def evaluate(findings: List[Dict]) -> List[Dict]:
    """-> one dict per section: {id, title, items, status, hits: [finding rows]}"""
    sections = _load()
    out = []
    for sec in sections:
        cwes = {str(c) for c in sec.get("cwe", [])}
        hits = []
        for f in findings:
            m = _CWE_RE.search(str(f.get("cwe", "")))
            if m and m.group(1) in cwes:
                hits.append(f)
        out.append({"id": sec["id"], "title": sec["title"], "items": sec.get("items", []), "hits": hits,
                    "status": "issues found" if hits else "no automated issue found"})
    return out


def write_html(results: List[Dict], out_dir: Path, project: str, scan_id: str) -> Path:
    e = html.escape
    rows = []
    for r in results:
        badge = ("<span class='bad'>issues found: %d</span>" % len(r["hits"])) if r["hits"] else \
                "<span class='ok'>no automated issue found</span>"
        hits = "".join(f"<li>{e(str(h.get('title') or h.get('rule') or ''))} - "
                       f"<code>{e(str(h.get('file') or h.get('relative_path') or ''))}:{e(str(h.get('line') or ''))}</code> "
                       f"({e(str(h.get('severity') or ''))})</li>" for h in r["hits"][:50])
        if len(r["hits"]) > 50:
            hits += f"<li>... and {len(r['hits']) - 50} more (see the code report)</li>"
        items = "".join(f"<li>{e(i)}</li>" for i in r["items"])
        rows.append(f"""<section><h2>{e(r['title'])} {badge}</h2>
          {'<ul class="hits">' + hits + '</ul>' if hits else ''}
          <details><summary>Checklist items ({len(r['items'])}) - manual review where no automated check exists</summary>
          <ul>{items}</ul></details></section>""")
    total_hits = sum(len(r["hits"]) for r in results)
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Secure Coding Checklist - {e(project)}</title>
<style>body{{font-family:Arial,sans-serif;margin:24px;color:#1f2937}}h1{{color:#15804f}}
section{{border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;margin:12px 0}}h2{{font-size:17px;margin:4px 0 8px}}
.bad{{background:#fee2e2;color:#991b1b;border-radius:6px;padding:2px 8px;font-size:12px;margin-left:8px}}
.ok{{background:#dcfce7;color:#166534;border-radius:6px;padding:2px 8px;font-size:12px;margin-left:8px}}
details summary{{cursor:pointer;color:#374151;margin:6px 0}}li{{margin:3px 0;font-size:13px}}code{{font-size:12px}}</style>
</head><body><h1>OWASP Secure Coding Practices - checklist</h1>
<p>Project: <b>{e(project)}</b> &middot; scan {e(scan_id)} &middot; findings mapped to the checklist: <b>{total_hits}</b></p>
<p style="font-size:13px;color:#6b7280">The checklist has items a scanner cannot prove from code. "No automated issue found" does not mean the item is met;
it means the review of that item is still needed. Source: OWASP Secure Coding Practices Quick Reference Guide.</p>
{''.join(rows)}</body></html>"""
    path = out_dir / "checklist.html"
    path.write_text(page, encoding="utf-8")
    return path


def summary_block(results: List[Dict]) -> str:
    lines = ["", "SECURE CODING CHECKLIST (OWASP Secure Coding Practices)", "-" * 60]
    for r in results:
        mark = f"{len(r['hits'])} issue(s)" if r["hits"] else "no automated issue"
        lines.append(f"  {r['title']:<42} {mark}")
    lines.append("  Full checklist with items: checklist.html")
    return "\n".join(lines)
