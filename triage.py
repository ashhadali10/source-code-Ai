# secscanner/triage.py
"""Decides HOW each finding is triaged, and in what order.

Lanes
  sca     dependency CVEs (Trivy etc.)         -> never sent to the LLM: the vulnerable version is a database fact
  secret  Gitleaks / CWE-798-family findings   -> deterministic checks on the flagged line, never sent to the LLM
  config  Dockerfile misconfig (Trivy/Hadolint) -> deterministic: the flagged instruction is a fact, no LLM
  code    Semgrep                              -> LLM review (most important first, within a time/count budget)
"""

import re
from typing import Dict, List, Tuple

SEV_WEIGHT = {"CRITICAL": 100, "HIGH": 70, "MEDIUM": 40, "LOW": 15, "INFO": 3}

_LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pom.xml", "build.gradle", "gradle.lockfile",
              "packages.lock.json", "packages.config", "composer.lock", "requirements.txt", "poetry.lock",
              "gemfile.lock", "go.sum", "go.mod", "cargo.lock", "package.json")
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z-]{14,})\b", re.I)
_PLACEHOLDER = re.compile(
    r"(your[_-]?|example|changeme|change[_-]me|dummy|sample|placeholder|xxxx+|\*{4,}|<[^>]+>|\$\{[^}]+\}|"
    r"process\.env|getenv|fake|test[_-]?(key|secret|password|token)|password123|secret123)", re.I)
_SECRET_CWE = re.compile(r"CWE-(798|259|321|547)\b", re.I)
_FLAGGED = re.compile(r"^>>>\s*\d+\s*\|\s?(.*)$", re.M)
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|mocks?|fixtures?|samples?|examples?|docs?)(/|$)|"
                        r"\.(test|spec)\.[a-z]+$", re.I)
# CWE families that are usually exploitable and worth the LLM time first
_CWE_BOOST = {"89": 30, "78": 30, "79": 20, "22": 20, "918": 25, "502": 30, "611": 20, "639": 15, "287": 15,
              "798": 10, "327": 5, "601": 10, "94": 30, "434": 20}


def _blob(f: Dict) -> str:
    return " ".join(str(f.get(k, "")) for k in ("tool", "rule_id", "message", "title")).lower()


def flagged_text(f: Dict) -> str:
    """Code of the flagged line from the numbered evidence ('>>>   12 | code'), or '' if unknown."""
    m = _FLAGGED.search(str(f.get("evidence") or ""))
    return m.group(1).strip() if m else ""


def lane_of(f: Dict) -> str:
    if f.get("lane") in ("sca", "secret", "config", "code"):
        return f["lane"]
    tool = str(f.get("tool", "")).lower()
    rule = str(f.get("rule_id", ""))
    if tool in ("gixy", "config-review", "shellcheck", "mobile-review"):   # config / script / app-setting checks
        return "config"
    path = str(f.get("relative_path") or f.get("file_path") or "").replace("\\", "/").lower()
    if tool in ("trivy", "grype", "osv-scanner", "dependency-check", "trivy-sca") and \
            (_CVE_RE.search(rule) or _CVE_RE.search(str(f.get("message", ""))) or path.rsplit("/", 1)[-1] in _LOCKFILES):
        return "sca"
    if _CVE_RE.match(rule) or (path.rsplit("/", 1)[-1] in _LOCKFILES and tool != "semgrep"):
        return "sca"
    if tool == "gitleaks" or _SECRET_CWE.search(str(f.get("cwe", ""))):
        return "secret"
    if tool in ("trivy", "hadolint", "docker-review") and \
            str(f.get("language", "")).lower() in ("dockerfile", "docker", "docker-compose"):
        return "config"
    return "code"


def triage_sca(f: Dict) -> Dict:
    """Deterministic verdict for a dependency CVE (no LLM)."""
    pkg = f.get("package_name") or ""
    inst = f.get("installed_version") or ""
    fixed = f.get("fixed_version") or ""
    fix_txt = f"Upgrade to {fixed}." if fixed else "No fixed version published yet - monitor or replace the package."
    dev = bool(f.get("dev_dependency"))
    return {
        "ai_verdict": "TRUE_POSITIVE" if not dev else "NEEDS_REVIEW",
        "ai_confidence": "HIGH" if not dev else "MEDIUM",
        "ai_confidence_score": 0.9 if not dev else 0.6,
        "ai_reason": (f"Known vulnerable version{(' of ' + pkg) if pkg else ''}{(' ' + inst) if inst else ''} "
                      f"(advisory database match). Reachability from your code was not assessed. {fix_txt}"
                      + (" Dev-only dependency: lower risk in production." if dev else "")),
        "ai_remediation": fix_txt,
        "ai_review_status": "SCA_RULE", "llm_model": "trivy-db",
    }


def triage_secret(f: Dict) -> Dict:
    """Deterministic verdict for a secret finding: placeholder / test path / low entropy -> NEEDS_REVIEW,
    else TRUE_POSITIVE. Only the FLAGGED line is checked (a neighbouring `process.env` proves nothing)."""
    path = str(f.get("relative_path") or "").replace("\\", "/")
    text = flagged_text(f) or " ".join(str(f.get(k, "")) for k in ("code", "match"))
    why = None
    try:
        entropy = float(f.get("secret_entropy")) if f.get("secret_entropy") is not None else None
    except (TypeError, ValueError):
        entropy = None
    if text and _PLACEHOLDER.search(text):
        why = "value looks like a placeholder / environment lookup"
    elif _TEST_PATH.search(path):
        why = "located in a test/example/docs path"
    elif entropy is not None and entropy < 3.0 and "generic" in str(f.get("rule_id", "")).lower():
        why = f"generic rule with low entropy ({entropy:.1f})"
    if why:
        return {"ai_verdict": "NEEDS_REVIEW", "ai_confidence": "MEDIUM", "ai_confidence_score": 0.5,
                "ai_reason": f"Possible secret, but {why}. Confirm manually and rotate if real.",
                "ai_review_status": "SECRET_RULE", "llm_model": "secret-rules"}
    return {"ai_verdict": "TRUE_POSITIVE", "ai_confidence": "HIGH", "ai_confidence_score": 0.9,
            "ai_reason": "Secret detector match with a realistic value outside test paths. Rotate the credential and move it to a vault/env.",
            "ai_remediation": "Rotate the secret, remove it from source and history, load it from a secret store.",
            "ai_review_status": "SECRET_RULE", "llm_model": "secret-rules"}


def triage_config(f: Dict) -> Dict:
    """Dockerfile misconfiguration: the checker matched a concrete instruction -> TRUE_POSITIVE without an LLM."""
    hint = str(f.get("remediation_hint") or "").strip()
    return {"ai_verdict": "TRUE_POSITIVE", "ai_confidence": "HIGH", "ai_confidence_score": 0.85,
            "ai_reason": f"{f.get('tool', 'checker')} matched this Dockerfile instruction ({f.get('rule_id', '')}).",
            "ai_remediation": hint, "ai_review_status": "CONFIG_RULE", "llm_model": "config-rules"}


def priority(f: Dict) -> float:
    """Higher = review first."""
    score = SEV_WEIGHT.get(str(f.get("severity", "")).upper(), 5)
    cwe = re.findall(r"\d+", str(f.get("cwe", "")))
    if cwe:
        score += _CWE_BOOST.get(cwe[0], 0)
    path = str(f.get("relative_path") or "").replace("\\", "/")
    if _TEST_PATH.search(path):
        score -= 40
    elif re.search(r"(controller|handler|route|api|servlet|endpoint|resource|service)", path, re.I):
        score += 10
    score += min(10, int(f.get("duplicate_count", 1) or 1))          # widespread patterns matter a bit more
    if len(f.get("tools") or []) > 1:
        score += 15                                                   # independent scanners agree
    if f.get("trace_lines"):
        score += 10                                                   # Semgrep taint engine found a path
    if str(f.get("confidence", "")).upper() == "LOW":
        score -= 10
    return float(score)


def route(findings: List[Dict]) -> Tuple[List[Dict], List[Dict], List[Dict]]:
    """-> (sca, rule_based, code). Stamps f['lane'] and applies deterministic verdicts to sca / secret / config.
    rule_based = secret + config findings (both decided without the LLM)."""
    sca, sec, code = [], [], []
    for f in findings:
        lane = lane_of(f)
        f["lane"] = lane
        if lane == "sca":
            f.update(triage_sca(f)); sca.append(f)
        elif lane == "secret":
            f.update(triage_secret(f)); sec.append(f)
        elif lane == "config":
            f.update(triage_config(f)); sec.append(f)
        else:
            code.append(f)
    return sca, sec, code


def order_for_ai(candidates: List[Dict]) -> List[Dict]:
    return sorted(candidates, key=lambda f: (-priority(f), str(f.get("relative_path", "")), int(f.get("line") or 0)))
