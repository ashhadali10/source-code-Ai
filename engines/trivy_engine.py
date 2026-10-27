# secscanner/engines/trivy_engine.py
"""Trivy - Dockerfile misconfig + SCA (dependency CVEs) + SBOM.

* SCA runs once for the whole project and keeps everything the SCA report needs (CVSS, references, fixed version,
  direct/indirect, dev dependency, manifest file). Those findings are routed to the separate SCA report.
* Misconfig runs only on real Dockerfiles (never .dockerignore), in parallel.
* SBOM is generated at the same time as SCA instead of afterwards.
* ``self.ok`` is True only when every enabled step finished (used by the result cache).
"""

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional

from utils import (
    run_command, tool_installed, get_dockerfiles, scan_exclude_dirs,
    _TRIVY_MISCONFIG_ENABLED, _TRIVY_SCA_ENABLED, _TRIVY_SBOM_ENABLED,
)

logger = logging.getLogger(__name__)


def _cvss(v: Dict) -> Optional[float]:
    for src in ("nvd", "ghsa", "redhat", "bitnami"):
        data = (v.get("CVSS") or {}).get(src) or {}
        score = data.get("V3Score") or data.get("V2Score")
        if score:
            return float(score)
    return None


class TrivyEngine:
    def __init__(self, target_dir: str, config: Dict = None):
        self.target_dir = target_dir
        self.config = config or {}
        trivy_cfg = self.config.get("trivy") or {}
        sca_cfg = trivy_cfg.get("sca", {}) or {}
        self.severity = sca_cfg.get("severity_filter") or trivy_cfg.get("severity") or ["CRITICAL", "HIGH", "MEDIUM"]
        self.ignore_unfixed = bool(sca_cfg.get("ignore_unfixed", False))
        self.skip_db_update = bool(trivy_cfg.get("skip_db_update", False))
        self.sbom_format = trivy_cfg.get("sbom", {}).get("format", "spdx-json")
        self.sbom_output_dir = trivy_cfg.get("sbom", {}).get("output_dir", "./reports/sbom")
        self.timeout = int(trivy_cfg.get("timeout", 600))
        self.ok = False
        self.sbom_path: Optional[str] = None

    # ─────────────────────────────────────────────
    def run(self) -> List[Dict]:
        if not tool_installed("trivy"):
            logger.warning("[!] Trivy not installed. Skipping.")
            self.ok = True
            return []

        findings: List[Dict] = []
        steps_ok: List[bool] = []
        with ThreadPoolExecutor(max_workers=3) as ex:
            jobs = {}
            if _TRIVY_MISCONFIG_ENABLED:
                jobs["misconfig"] = ex.submit(self._run_misconfig_dockerfiles)
            if _TRIVY_SCA_ENABLED:
                jobs["sca"] = ex.submit(self._run_sca)
            if _TRIVY_SBOM_ENABLED:
                jobs["sbom"] = ex.submit(self._run_sbom)
            for name, fut in jobs.items():
                try:
                    res = fut.result()
                except Exception as e:
                    logger.error(f"Trivy {name} crashed: {e}")
                    steps_ok.append(False)
                    continue
                if name == "sbom":
                    steps_ok.append(bool(res))
                else:
                    ok, items = res
                    steps_ok.append(ok)
                    findings.extend(items)
        self.ok = all(steps_ok)
        return findings

    def _common_args(self) -> List[str]:
        args: List[str] = []
        for d in scan_exclude_dirs():
            args += ["--skip-dirs", f"**/{d}"]
        if self.skip_db_update:
            args += ["--skip-db-update", "--skip-java-db-update"]
        return args

    # ─────────────────────────────────────────────
    def _misconfig_one(self, df: Path, root: Path):
        result = run_command(["trivy", "config", "--scanners", "misconfig", "--format", "json", "--quiet", str(df)],
                             timeout=self.timeout, low_priority=True)
        if not result or result["returncode"] not in (0, 1):
            return False, []
        out: List[Dict] = []
        try:
            for res in json.loads(result["stdout"] or "{}").get("Results", []) or []:
                for m in res.get("Misconfigurations", []) or []:
                    cause = m.get("CauseMetadata", {}) or {}
                    lines = cause.get("Lines", []) or []
                    line = lines[0].get("Number", 0) if lines else cause.get("StartLine", 0)
                    try:
                        rel = str(df.resolve().relative_to(root))
                    except ValueError:
                        rel = str(df)
                    out.append({
                        "tool": "trivy", "language": "dockerfile", "relative_path": rel,
                        "absolute_path": str(df.resolve()), "line": line, "column": 0,
                        "rule_id": m.get("ID", "TRIVY-MISC"), "vulnerability_name": m.get("Title", "Misconfiguration"),
                        "severity": str(m.get("Severity", "MEDIUM")).upper(), "confidence": "MEDIUM",
                        "message": m.get("Title", "Misconfiguration"),
                        "remediation_hint": m.get("Resolution", ""),
                        "cwe": (m.get("CweIDs") or ["Unknown"])[0], "owasp": "Unknown",
                    })
        except json.JSONDecodeError:
            return False, []
        return True, out

    def _run_misconfig_dockerfiles(self):
        dockerfiles = get_dockerfiles(self.target_dir)
        if not dockerfiles:
            logger.info("Running Trivy (misconfig): no Dockerfiles found - skipped.")
            return True, []
        logger.info(f"Running Trivy (misconfig on {len(dockerfiles)} Dockerfile(s): "
                    f"{', '.join(d.name for d in dockerfiles[:6])}{'...' if len(dockerfiles) > 6 else ''})")
        root = Path(self.target_dir).resolve()
        findings: List[Dict] = []
        ok = True
        with ThreadPoolExecutor(max_workers=min(4, len(dockerfiles))) as ex:
            for good, items in ex.map(lambda d: self._misconfig_one(d, root), dockerfiles):
                ok &= good
                findings.extend(items)
        logger.info(f"  → Misconfig findings: {len(findings)}")
        return ok, findings

    # ─────────────────────────────────────────────
    def _run_sca(self):
        """Dependency CVEs for the whole project (package.json / lock files, pom.xml, *.csproj, ...)."""
        logger.info(f"Running Trivy (SCA on {self.target_dir})...")
        cmd = ["trivy", "fs", "--scanners", "vuln", "--severity", ",".join(self.severity),
               "--list-all-pkgs", "--format", "json", "--quiet"] + self._common_args()
        if self.ignore_unfixed:
            cmd.append("--ignore-unfixed")
        cmd.append(self.target_dir)
        result = run_command(cmd, timeout=self.timeout, low_priority=True)
        if not result or result["returncode"] not in (0, 1):
            logger.warning(f"Trivy SCA scan failed: {(result or {}).get('stderr', 'timeout')[:300]}")
            return False, []
        try:
            data = json.loads(result["stdout"] or "{}")
        except json.JSONDecodeError:
            logger.warning("Trivy SCA: JSON parse error")
            return False, []

        root = Path(self.target_dir).resolve()
        findings: List[Dict] = []
        for res in data.get("Results", []) or []:
            target = res.get("Target", "")
            target_path = Path(target) if Path(target).is_absolute() else root / target
            pkg_info = {}
            for p in res.get("Packages", []) or []:
                pkg_info[(p.get("Name"), p.get("Version"))] = p
            for v in res.get("Vulnerabilities", []) or []:
                name, ver = v.get("PkgName", ""), v.get("InstalledVersion", "")
                meta = pkg_info.get((name, ver), {})
                rel = meta.get("Relationship") or ("indirect" if meta.get("Indirect") else "")
                vid = v.get("VulnerabilityID", "TRIVY-SCA")
                refs = list(v.get("References") or [])
                primary = v.get("PrimaryURL") or (f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.startswith("CVE-") else
                                                  f"https://github.com/advisories/{vid}" if vid.startswith("GHSA-") else "")
                findings.append({
                    "tool": "trivy",
                    "lane": "sca",
                    "language": res.get("Type", "dependency"),
                    "relative_path": target,
                    "absolute_path": str(target_path.resolve()),
                    "line": 1, "column": 0,
                    "rule_id": vid,
                    "vulnerability_name": f"Vulnerable Dependency: {name}",
                    "severity": str(v.get("Severity") or "MEDIUM").upper(),
                    "confidence": "HIGH",
                    "message": f"{name}@{ver} - {v.get('Title') or vid}. Fixed in: {v.get('FixedVersion') or 'N/A'}",
                    "cwe": (v.get("CweIDs") or ["Unknown"])[0],
                    "owasp": "A06:2021",
                    "package_name": name,
                    "installed_version": ver,
                    "fixed_version": v.get("FixedVersion") or "",
                    "ecosystem": res.get("Type", ""),
                    "manifest": target,
                    "relationship": rel,
                    "dev_dependency": bool(meta.get("Dev")),
                    "cvss_score": _cvss(v),
                    "advisory_title": v.get("Title", ""),
                    "advisory_description": (v.get("Description") or "")[:800],
                    "published": (v.get("PublishedDate") or "")[:10],
                    "primary_url": primary,
                    "references": ([primary] if primary and primary not in refs else []) + refs[:8],
                })
        logger.info(f"  → SCA findings: {len(findings)}")
        return True, findings

    # ─────────────────────────────────────────────
    def _run_sbom(self) -> bool:
        try:
            out_dir = Path(self.sbom_output_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            ext = "spdx.json" if "spdx" in self.sbom_format else "cdx.json"
            out_file = out_dir / f"sbom-{Path(self.target_dir).resolve().name}.{ext}"
            logger.info(f"Running Trivy (SBOM → {out_file.name})...")
            result = run_command(["trivy", "fs", "--format", self.sbom_format, "--output", str(out_file), "--quiet"]
                                 + self._common_args() + [self.target_dir], timeout=self.timeout, low_priority=True)
            if result and result["returncode"] in (0, 1) and out_file.exists():
                self.sbom_path = str(out_file)
                logger.info(f"  → SBOM saved: {out_file} ({out_file.stat().st_size / 1024:.1f} KB)")
                return True
            logger.warning("  → SBOM generation failed.")
        except Exception as e:
            logger.error(f"SBOM generation error: {e}")
        return False
