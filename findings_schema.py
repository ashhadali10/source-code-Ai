"""One schema for every scanner finding (Semgrep, Gitleaks, Hadolint, Trivy).

Every finding that leaves a scanner job goes through normalize_findings() before triage, the database and the
reports, so later code can rely on these fields and types:

    tool            str   lower case, e.g. "semgrep"
    rule_id         str   non-empty
    severity        str   CRITICAL | HIGH | MEDIUM | LOW | INFO
    confidence      str   HIGH | MEDIUM | LOW
    relative_path   str   non-empty (display path)
    absolute_path   str   non-empty
    line, column    int   >= 0      end_line int >= line
    message         str
    cwe, owasp      str   "Unknown" when the scanner gave none
    language        str

Findings without a tool, rule id or path cannot be stored or tracked - they are dropped and counted.
All other keys a scanner adds (package_name, evidence, lane, ...) are kept unchanged.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_ALIASES = {"ERROR": "HIGH", "WARNING": "MEDIUM", "WARN": "MEDIUM", "MODERATE": "MEDIUM", "NOTE": "LOW",
                "UNKNOWN": "LOW", "NEGLIGIBLE": "INFO", "NONE": "INFO", "INFORMATIONAL": "INFO", "CRIT": "CRITICAL",
                "IMPORTANT": "HIGH", "MINOR": "LOW", "MAJOR": "HIGH", "STYLE": "INFO"}
_CONFIDENCES = ("HIGH", "MEDIUM", "LOW")


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        value = next((v for v in value if v not in (None, "")), default)
    value = str(value).strip()
    return value or default


def _int(value: Any, default: int = 0) -> int:
    try:
        n = int(float(value))
    except (TypeError, ValueError):
        return default
    return n if n >= 0 else default


def normalize_severity(value: Any) -> str:
    sev = _text(value).upper()
    sev = _SEV_ALIASES.get(sev, sev)
    return sev if sev in SEVERITIES else "MEDIUM"


def normalize_finding(f: Any) -> Optional[Dict]:
    """The finding in the common schema, or None when it cannot be used."""
    if not isinstance(f, dict):
        return None
    tool = _text(f.get("tool")).lower()
    rule = _text(f.get("rule_id"))
    rel = _text(f.get("relative_path")) or _text(f.get("absolute_path"))
    if not tool or not rule or not rel:
        return None
    out = dict(f)
    out["tool"] = tool
    out["rule_id"] = rule
    out["relative_path"] = rel
    out["absolute_path"] = _text(f.get("absolute_path")) or rel
    out["line"] = _int(f.get("line"))
    out["column"] = _int(f.get("column"))
    if "end_line" in f:
        out["end_line"] = max(_int(f.get("end_line"), out["line"]), out["line"])
    out["severity"] = normalize_severity(f.get("severity"))
    conf = _text(f.get("confidence"), "MEDIUM").upper()
    out["confidence"] = conf if conf in _CONFIDENCES else "MEDIUM"
    out["message"] = _text(f.get("message"), rule)
    out["cwe"] = _text(f.get("cwe"), "Unknown")
    out["owasp"] = _text(f.get("owasp"), "Unknown")
    out["language"] = _text(f.get("language"), "unknown")
    return out


def normalize_findings(items: Any, source: str = "") -> Tuple[List[Dict], int]:
    """(valid findings, number dropped). Never raises."""
    if not isinstance(items, list):
        if items:
            logger.warning(f"{source or 'scanner'}: result is not a list ({type(items).__name__}) - ignored")
        return [], 0
    good: List[Dict] = []
    dropped = 0
    for f in items:
        try:
            n = normalize_finding(f)
        except Exception as e:                                  # defensive: odd objects from a broken scanner
            logger.debug(f"{source}: finding could not be normalized: {e}")
            n = None
        if n is None:
            dropped += 1
        else:
            good.append(n)
    if dropped:
        logger.warning(f"{source or 'scanner'}: {dropped} malformed finding(s) dropped (no tool / rule id / path)")
    return good, dropped
