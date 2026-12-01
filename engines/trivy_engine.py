# secscanner/engines/trivy_engine.py
"""Trivy - Dockerfile misconfig + SCA (dependency CVEs, incl. libraries inside .jar/.war/.ear) + SBOM.

Air-gapped / offline safe (config.yaml -> trivy):
    airgapped: auto         auto = quick network check once per scan; true = never touch the network; false = online
    offline_scan: true      Trivy does not call Maven Central & co. to resolve dependencies (avoids "429 Too Many Requests")
    skip_db_update: auto    online: DB updated when missing or older than db_max_age_days. Air-gapped: never updated,
                            the local DB is always used (with a warning when it is old)
    db_max_age_days: 7
    cache_dir: ""           default $TRIVY_CACHE_DIR or ~/.cache/trivy - passed to Trivy as --cache-dir, so the
                            scanner and Trivy always look at the same DB

Robust output handling: every Trivy run writes its report to its own temp file (--output), so log lines can never
end up inside the JSON; the report is parsed with utils.read_json_report (tolerates BOM / colour codes / noise) and
validated before use. Only exit code 0 is success (a FATAL error exits 1, which used to be read as "0 findings").
Every step reports OK / PARTIAL / FAILED with the reason (self.steps) and a failed step never stops the others.
"""

import json
import logging
import os
import re
import shutil
import socket
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils import get_dockerfiles, read_json_report, run_command, tool_installed

logger = logging.getLogger(__name__)

_FALLBACK_EXCLUDED = ("node_modules", "target", "build", "dist", "coverage", "vendor", "venv", ".venv", ".git",
                      "__pycache__", ".scanner_cache", ".scanner_data", "reports")
# stderr text that means "Trivy wanted the network and could not get it"
_NETWORK_HINTS = ("failed to download", "oci repository error", "oci artifact error", "dial tcp", "no such host",
                  "network is unreachable", "i/o timeout", "connection refused", "connection reset", "tls handshake",
                  "context deadline", "unexpected eof", "temporary failure in name resolution", "proxyconnect",
                  "server misbehaving", "lookup ")
_RATE_LIMIT_HINTS = ("429", "too many requests")
_MAVEN_HINTS = ("search.maven.org", "repo.maven", "maven central", "repo1.maven")
_ARCHIVE_EXTS = (".jar", ".war", ".ear")
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

_NET_LOCK = threading.Lock()
_NET_STATE: Dict[str, bool] = {}


def network_available(timeout: float = 3.0) -> bool:
    """One TCP check per process against Trivy's DB registries (first answer wins).
    SECSCANNER_OFFLINE=1 forces 'no network'. A wrong 'offline' only means the local DB is used (safe)."""
    if os.environ.get("SECSCANNER_OFFLINE", "").strip().lower() in ("1", "true", "yes"):
        return False
    with _NET_LOCK:
        if "ok" not in _NET_STATE:
            ok = False
            for host in ("mirror.gcr.io", "ghcr.io"):
                try:
                    socket.create_connection((host, 443), timeout=timeout).close()
                    ok = True
                    break
                except OSError:
                    continue
            _NET_STATE["ok"] = ok
        return _NET_STATE["ok"]


def _exclude_dirs() -> List[str]:
    """Excluded directory names (lazy import + fallback: this can never raise NameError / ImportError)."""
    try:
        from utils import scan_exclude_dirs
        dirs = list(scan_exclude_dirs())
        if dirs:
            return dirs
    except Exception as e:                                   # old utils.py, circular import, ...
        logger.debug(f"scan_exclude_dirs unavailable ({e}) - using the default list")
    return sorted(_FALLBACK_EXCLUDED)


def _flag(name: str) -> bool:
    """True if the Trivy sub-step is enabled (read lazily from utils, defaults to True)."""
    try:
        import utils
        return bool(getattr(utils, name, True))
    except Exception:
        return True


def _cvss(v: Dict) -> Optional[float]:
    for src in ("nvd", "ghsa", "redhat", "bitnami"):
        data = ((v.get("CVSS") or {}) if isinstance(v.get("CVSS"), dict) else {}).get(src) or {}
        score = data.get("V3Score") or data.get("V2Score") if isinstance(data, dict) else None
        try:
            if score:
                return float(score)
        except (TypeError, ValueError):
            continue
    return None


def _age_days(meta_file: Path) -> Optional[float]:
    try:
        d = json.loads(meta_file.read_text(encoding="utf-8"))
        ts = d.get("DownloadedAt") or d.get("UpdatedAt")
        dt = datetime.fromisoformat(re.sub(r"\.\d+", "", str(ts)).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400
    except Exception:
        return None


def _list_of_dicts(value: Any) -> List[Dict]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def normalize_report(data: Any) -> Optional[Dict]:
    """Validate a Trivy JSON report and give it one shape: {"Results": [{Target, Type, Class, Packages,
    Vulnerabilities, Misconfigurations}], ...}. None if it is not a Trivy report at all."""
    if not isinstance(data, dict):
        return None
    if "Results" not in data and "SchemaVersion" not in data and "ArtifactName" not in data:
        return None
    results = []
    for r in _list_of_dicts(data.get("Results")):
        r = dict(r)
        r["Target"] = str(r.get("Target") or "")
        r["Type"] = str(r.get("Type") or "")
        r["Packages"] = _list_of_dicts(r.get("Packages"))
        r["Vulnerabilities"] = _list_of_dicts(r.get("Vulnerabilities"))
        r["Misconfigurations"] = _list_of_dicts(r.get("Misconfigurations"))
        results.append(r)
    out = dict(data)
    out["Results"] = results
    return out


class TrivyEngine:
    def __init__(self, target_dir: str, config: Dict = None, project_files: Optional[Dict[str, List[Path]]] = None):
        """project_files: the result of utils.walk_project() (saves walking the tree again)."""
        self.target_dir = target_dir
        self.project_files = project_files
        self.config = config or {}
        t = self.config.get("trivy") or {}
        sca = t.get("sca") or {}
        self.cfg_sca = sca
        sbom = t.get("sbom") or {}
        self.severity = [s for s in (sca.get("severity_filter") or t.get("severity") or ["CRITICAL", "HIGH", "MEDIUM"])
                         if str(s).upper() in _SEVERITIES] or ["CRITICAL", "HIGH", "MEDIUM"]
        self.ignore_unfixed = bool(sca.get("ignore_unfixed", t.get("ignore_unfixed", False)))
        self.offline_scan = bool(t.get("offline_scan", sca.get("offline_scan", True)))          # default ON
        raw_skip = t.get("skip_db_update", "auto")
        self.skip_db_update = raw_skip if raw_skip in (True, False) else "auto"
        raw_air = t.get("airgapped", "auto")
        self._airgapped_cfg = raw_air if raw_air in (True, False) else "auto"
        self._airgapped: Optional[bool] = None
        self.db_max_age_days = float(t.get("db_max_age_days", 7))
        self.scan_jars = bool(sca.get("scan_jars", True))          # libraries inside .jar files (needs the Java DB)
        cache = t.get("cache_dir") or os.environ.get("TRIVY_CACHE_DIR") or Path.home() / ".cache" / "trivy"
        self.cache_dir = str(Path(os.path.expanduser(str(cache))).resolve())
        self.sbom_format = sbom.get("format") or t.get("sbom_format") or "spdx-json"
        self.sbom_output_dir = sbom.get("output_dir") or t.get("sbom_output_dir") or "./reports/sbom"
        self.timeout = int(t.get("timeout", 600))
        self.ok = False
        self.sbom_path: Optional[str] = None
        self.warnings: List[str] = []
        self.sca_coverage: List[Dict] = []             # what Trivy actually analysed: [{target, type, packages}]
        self.steps: Dict[str, str] = {}                # misconfig / sca / jars / sbom -> "OK" | "PARTIAL: .." | "FAILED: .."
        # offline mode cannot resolve Maven (pom.xml) dependencies; when that leaves Maven projects empty, try online once
        self.maven_online_fallback = bool(t.get("maven_online_fallback", True))
        self._sca_raw: Optional[str] = None            # raw JSON of the SCA run: the SBOM is converted from it
        self.incomplete = False                        # True when some results are missing (never cached)
        self._lock = threading.Lock()
        self._air_lock = threading.Lock()
        self._warned_old_db = False

    # ───────────────────────── run
    def run(self) -> List[Dict]:
        if not tool_installed("trivy"):
            msg = "Trivy is not installed - dependency (SCA), jar and Dockerfile checks were skipped"
            logger.warning("[!] " + msg)
            self.warnings.append(msg)
            self.steps["trivy"] = "FAILED: not installed"
            self.incomplete = True
            return []

        findings: List[Dict] = []
        sca_on = _flag("_TRIVY_SCA_ENABLED")
        with ThreadPoolExecutor(max_workers=3) as ex:
            jobs = {}
            if _flag("_TRIVY_MISCONFIG_ENABLED"):
                jobs["misconfig"] = ex.submit(self._run_misconfig_dockerfiles)
            if sca_on:
                jobs["sca"] = ex.submit(self._run_sca)
            if _flag("_TRIVY_SBOM_ENABLED") and not sca_on:
                jobs["sbom"] = ex.submit(self._run_sbom)     # no SCA run to convert from -> analyse the folder
            for name, fut in jobs.items():
                try:
                    res = fut.result()
                except Exception as e:                       # one broken step never stops the others
                    logger.exception(f"Trivy {name} crashed")
                    self._step(name, f"FAILED: internal error {type(e).__name__}: {e}")
                    continue
                if name == "sbom":
                    self._step("sbom", "OK" if res else self.steps.get("sbom", "FAILED: SBOM not written"))
                else:
                    ok, items = res
                    findings.extend(items)
                    if name not in self.steps:
                        self._step(name, "OK" if ok else "FAILED")
        if _flag("_TRIVY_SBOM_ENABLED") and sca_on:
            # one filesystem analysis instead of two: convert the SCA report (it lists all packages) into the SBOM
            try:
                good = self._sbom_from_sca() or self._run_sbom()
            except Exception as e:
                logger.exception("Trivy SBOM crashed")
                good = False
                self.steps["sbom"] = f"FAILED: internal error {e}"
            if "sbom" not in self.steps:
                self._step("sbom", "OK" if good else "FAILED: SBOM not written")
        self.ok = not any(v.startswith("FAILED") for v in self.steps.values())
        if any(not v.startswith("OK") for k, v in self.steps.items() if k != "sbom"):
            self.incomplete = True
        return findings

    def _step(self, name: str, status: str) -> None:
        with self._lock:
            self.steps[name] = status

    def status_text(self) -> str:
        """'scanned' when every step is OK, else 'PARTIAL: ...' / 'FAILED: ...' (the scan summary uses the prefix)."""
        bad = {k: v for k, v in self.steps.items() if not v.startswith("OK")}
        if not bad:
            return "scanned"
        failed_all = all(v.startswith("FAILED") for v in self.steps.values())
        prefix = "FAILED" if failed_all else "PARTIAL"
        return prefix + ": " + "; ".join(f"{k} {v}" for k, v in bad.items())

    def _warn(self, msg: str) -> None:
        logger.warning("Trivy: " + msg)
        with self._lock:
            if msg not in self.warnings:
                self.warnings.append(msg)

    # ───────────────────────── offline / DB handling
    @property
    def airgapped(self) -> bool:
        with self._air_lock:                        # several Trivy steps run in parallel: decide once
            return self._resolve_airgapped()

    def _resolve_airgapped(self) -> bool:
        if self._airgapped is None:
            if self._airgapped_cfg is True:
                self._airgapped = True
            elif self._airgapped_cfg is False:
                self._airgapped = False
            else:
                self._airgapped = not network_available()
            if self._airgapped:
                logger.info("Trivy: no internet (air-gapped) - local databases only, no downloads")
        return self._airgapped

    def _db_state(self) -> Tuple[bool, Optional[float], bool]:
        """(vulnerability DB present, its age in days, Java DB present)"""
        base = Path(self.cache_dir)
        has_db = (base / "db" / "trivy.db").is_file()
        has_java = (base / "java-db" / "trivy-java.db").is_file()
        return has_db, (_age_days(base / "db" / "metadata.json") if has_db else None), has_java

    def _net_args(self, kind: str, force_local: bool = False, online: bool = False) -> List[str]:
        """Flags that keep Trivy away from the network where that is safe.
        kind: 'vuln' (fs/rootfs vulnerability scan), 'sbom', or 'config' (Dockerfile checks)."""
        args: List[str] = []
        local = force_local or self.airgapped
        if kind == "config":
            if local or self.offline_scan or self.skip_db_update is True:
                args.append("--skip-check-update")                 # use the cached / built-in checks
            return args
        if (self.offline_scan or local) and not online:
            args.append("--offline-scan")
        has_db, age, has_java = self._db_state()
        if not has_db:
            return args                                            # Trivy has to download it (only works online)
        fresh = age is None or age <= self.db_max_age_days
        if local or self.skip_db_update is True or (self.skip_db_update == "auto" and fresh):
            args.append("--skip-db-update")
            if has_java:
                args.append("--skip-java-db-update")
            if local and not fresh and age is not None and not self._warned_old_db:
                self._warned_old_db = True
                self._warn(f"the vulnerability DB is {age:.0f} days old and there is no internet - it was used as it is; "
                           f"newer CVEs are missing until the DB is refreshed (install a new update package)")
        elif self.skip_db_update == "auto" and not fresh:
            logger.info(f"Trivy DB is {age:.0f} days old (> {self.db_max_age_days:.0f}) - letting Trivy update it once")
        return args

    def _common_args(self) -> List[str]:
        args = ["--cache-dir", self.cache_dir]
        for d in _exclude_dirs():
            args += ["--skip-dirs", f"**/{d}"]
        return args

    @staticmethod
    def _error_line(err: str) -> str:
        lines = [ln.strip() for ln in (err or "").splitlines() if ln.strip()]
        for ln in lines:
            if "FATAL" in ln or "ERROR" in ln:
                return re.sub(r"^\S+\s+(FATAL|ERROR)\s+", "", ln)[:400]
        return (lines[-1] if lines else "")[:400]

    @staticmethod
    def _is_network_error(err: str) -> bool:
        low = (err or "").lower()
        return any(h in low for h in _NETWORK_HINTS + _RATE_LIMIT_HINTS)

    def _exec(self, sub: str, extra: List[str], targets: List[str], label: str, kind: str,
              fmt: str = "json", out_file: Optional[Path] = None, online: bool = False) -> Tuple[Optional[Dict], str, str]:
        """Run `trivy <sub>` with the report written to a file. Returns (report, error, raw report text).
        report is None on any failure. Never raises."""
        has_db, _age, _java = self._db_state()
        if kind == "vuln" and not has_db and self.airgapped:
            return None, (f"no vulnerability DB in {self.cache_dir}/db and no internet to download it - install the "
                          f"update package (it contains the DB)"), ""
        attempts = [False] if (self.airgapped or online) else [False, True]     # second try: local DB only
        last_err = ""
        for force_local in attempts:
            with tempfile.TemporaryDirectory(prefix="secscan_trivy_") as tmp:
                report = out_file or (Path(tmp) / "report.json")
                cmd = (["trivy", sub, "--format", fmt, "--output", str(report), "--quiet"] + self._common_args()
                       + self._net_args(kind, force_local=force_local, online=online) + extra + targets)
                res = run_command(cmd, timeout=self.timeout, low_priority=True)
                if res is None:
                    return None, f"Trivy did not finish within {self.timeout}s (or could not start)", ""
                err = res.get("stderr") or ""
                if res["returncode"] != 0:
                    last_err = self._error_line(err) or f"exit code {res['returncode']}"
                    if (not force_local and len(attempts) > 1 and self._is_network_error(err) and has_db):
                        logger.warning(f"Trivy {label}: could not reach the internet ({last_err[:120]}) - "
                                       f"retrying with the local databases only")
                        continue
                    if "first run" in err.lower():
                        last_err = (f"the Trivy DB in {self.cache_dir} is incomplete and cannot be downloaded - "
                                    f"install the update package")
                    return None, last_err, ""
                try:
                    raw = report.read_text(encoding="utf-8", errors="replace") if report.is_file() else ""
                except OSError:
                    raw = ""
                if fmt != "json":                                   # SBOM formats: spdx-json / cyclonedx are JSON too
                    doc, perr = read_json_report(report)
                    if not isinstance(doc, dict) or not doc:
                        return None, f"Trivy wrote an invalid or incomplete {fmt} file ({perr or 'empty'})", ""
                    return {}, err, raw
                data, perr = read_json_report(report, res.get("stdout") or "")
                data = normalize_report(data) if data is not None else None
                if data is None:
                    return None, ("Trivy report is invalid or incomplete (" +
                                  (perr or "JSON is not a Trivy report - truncated file?") + ")"), ""
                if not raw:
                    raw = json.dumps(data)
                return data, err, raw
        return None, last_err, ""

    # ───────────────────────── Dockerfile misconfig
    def _misconfig_one(self, df: Path, root: Path) -> Tuple[bool, List[Dict], str]:
        # Trivy recognises a Dockerfile only by its name (Dockerfile, Dockerfile.*, *.dockerfile, Containerfile):
        # Docker, dockerfile-dev, build.docker ... gave 0 results without any error. Every Dockerfile is therefore
        # checked as a copy named "Dockerfile" (same content, same line numbers).
        with tempfile.TemporaryDirectory(prefix="secscan_df_") as tmp:
            copy = Path(tmp) / "Dockerfile"
            try:
                shutil.copyfile(df, copy)
            except OSError as e:
                return False, [], f"{df.name}: {e}"
            data, err, _raw = self._exec("config", [], [str(copy)], f"misconfig({df.name})", kind="config")
        if data is None:
            return False, [], f"{df.name}: {err}"
        out: List[Dict] = []
        try:
            rel = str(df.resolve().relative_to(root))
        except ValueError:
            rel = str(df)
        for r in data["Results"]:
            for m in r["Misconfigurations"]:
                if str(m.get("Status", "FAIL")).upper() == "PASS":
                    continue
                cause = m.get("CauseMetadata") if isinstance(m.get("CauseMetadata"), dict) else {}
                lines = _list_of_dicts((cause.get("Code") or {}).get("Lines") if isinstance(cause.get("Code"), dict) else None)
                line = cause.get("StartLine") or (lines[0].get("Number") if lines else 0) or 0
                try:
                    line = int(line)
                except (TypeError, ValueError):
                    line = 0
                cwes = m.get("CweIDs") if isinstance(m.get("CweIDs"), list) else []
                out.append({
                    "tool": "trivy", "language": "dockerfile", "relative_path": rel,
                    "absolute_path": str(df.resolve()), "line": line, "column": 0,
                    "rule_id": str(m.get("ID") or m.get("AVDID") or "TRIVY-MISC"),
                    "vulnerability_name": str(m.get("Title") or "Misconfiguration"),
                    "severity": str(m.get("Severity") or "MEDIUM").upper(), "confidence": "MEDIUM",
                    "message": str(m.get("Message") or m.get("Title") or "Misconfiguration"),
                    "remediation_hint": str(m.get("Resolution") or ""),
                    "cwe": str(cwes[0]) if cwes else "Unknown", "owasp": "Unknown",
                })
        return True, out, ""

    def _run_misconfig_dockerfiles(self):
        dockerfiles = (self.project_files["dockerfiles"] if self.project_files is not None
                       else get_dockerfiles(self.target_dir))
        if not dockerfiles:
            logger.info("Running Trivy (misconfig): no Dockerfiles found - skipped.")
            self._step("misconfig", "OK")
            return True, []
        logger.info(f"Running Trivy (misconfig on {len(dockerfiles)} Dockerfile(s): "
                    f"{', '.join(d.name for d in dockerfiles[:6])}{'...' if len(dockerfiles) > 6 else ''})")
        root = Path(self.target_dir).resolve()
        findings: List[Dict] = []
        errors: List[str] = []
        with ThreadPoolExecutor(max_workers=min(4, len(dockerfiles))) as ex:
            for good, items, err in ex.map(lambda d: self._misconfig_one(d, root), dockerfiles):
                findings.extend(items)
                if not good:
                    errors.append(err)
        logger.info(f"  → Misconfig findings: {len(findings)}")
        if errors:
            self._warn(f"Dockerfile check failed for {len(errors)} of {len(dockerfiles)} file(s): {errors[0]}")
            self._step("misconfig", ("FAILED: " if len(errors) == len(dockerfiles) else "PARTIAL: ") + errors[0][:200])
            return len(errors) < len(dockerfiles), findings
        self._step("misconfig", "OK")
        return True, findings

    # ───────────────────────── SCA
    def _sca_fetch(self, online: bool = False) -> Tuple[Optional[Dict], str, str]:
        extra = ["--scanners", "vuln", "--severity", ",".join(self.severity), "--list-all-pkgs"]
        if self.ignore_unfixed:
            extra.append("--ignore-unfixed")
        return self._exec("fs", extra, [self.target_dir], "SCA" + (" (online)" if online else ""), kind="vuln",
                          online=online)

    def _check_unresolved_java(self, data: Dict) -> None:
        """Maven deps whose version comes from a BOM / parent POM have NO version when that POM is not in ~/.m2
        (offline mode cannot download it). Trivy cannot match CVEs for them - say so loudly instead of hiding it."""
        java = [p for r in data.get("Results", []) if r.get("Type") in ("pom", "gradle") for p in r.get("Packages", [])]
        missing = [p for p in java if not p.get("Version")]
        if not missing:
            return
        names = ", ".join(sorted({str(p.get("Name", "")).split(":")[-1] for p in missing})[:6])
        if len(missing) <= max(10, len(java) // 100):          # a few leftovers (<=1%): not worth a warning
            logger.info(f"  → {len(missing)} of {len(java)} Maven packages have no version ({names}) - skipped")
            return
        self.incomplete = True
        self._warn(f"Java dependencies NOT fully analysed: {len(missing)} of {len(java)} Maven packages have no version "
                   f"(managed by a BOM/parent POM that is not in ~/.m2, e.g. {names}), and their transitive dependencies "
                   f"are missing too - their CVEs could not be checked. Fix once: install Maven and run "
                   f"`mvn -B -q dependency:resolve` in each service folder, then scan again.")

    def _project_files(self, names: Tuple[str, ...] = (), exts: Tuple[str, ...] = ()) -> List[Path]:
        match = lambda n: n in names or n.lower().endswith(exts) if exts else n in names
        if self.project_files is not None:
            return [p for p in self.project_files.get("all", []) if match(p.name)]
        skip = set(_exclude_dirs())
        out: List[Path] = []
        for root, dirs, files in os.walk(self.target_dir):
            dirs[:] = [d for d in dirs if d not in skip]
            out.extend(Path(root) / f for f in files if match(f))
        return out

    def _has_maven_files(self) -> bool:
        return bool(self._project_files(names=("pom.xml", "build.gradle", "build.gradle.kts")))

    def _project_jars(self) -> List[Path]:
        return self._project_files(exts=_ARCHIVE_EXTS)

    _JS_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")

    def _node_modules_without_lock(self, limit: int = 5) -> List[Path]:
        """node_modules folders whose project has no lock file: the lock file is how `trivy fs` finds npm versions,
        so without it the installed packages are read from node_modules instead."""
        skip = set(_exclude_dirs()) - {"node_modules"}
        out: List[Path] = []
        for cur, dirs, files in os.walk(self.target_dir):
            if "node_modules" in dirs and not any(f in files for f in self._JS_LOCKS) and "package.json" in files:
                out.append(Path(cur) / "node_modules")
                if len(out) >= limit:
                    break
            dirs[:] = [d for d in dirs if d not in skip and d != "node_modules"]
        return out

    def _scan_node_modules(self) -> List[Dict]:
        dirs = self._node_modules_without_lock()
        if not dirs:
            return []
        extra = ["--scanners", "vuln", "--severity", ",".join(self.severity), "--list-all-pkgs"]
        if self.ignore_unfixed:
            extra.append("--ignore-unfixed")
        root = Path(self.target_dir).resolve()
        results: List[Dict] = []
        for d in dirs:
            try:
                rel = str(d.resolve().relative_to(root))
            except ValueError:
                rel = str(d)
            logger.info(f"Running Trivy (installed npm packages in {rel} - the project has no lock file)...")
            data, err, _raw = self._exec("rootfs", extra, [str(d)], f"SCA ({rel})", kind="vuln")
            if data is None:
                self._warn(f"the packages in {rel} could not be checked: {err[:200]}")
                continue
            for r in data["Results"]:
                if r.get("Type") == "node-pkg":
                    r = dict(r)
                    r["Target"] = rel                    # shown as the 'manifest' in the SCA report
                    results.append(r)
        n = sum(len(r.get("Packages") or []) for r in results)
        if results:
            logger.info(f"  → node_modules: {n} installed package(s), "
                        f"{sum(len(r.get('Vulnerabilities') or []) for r in results)} advisories")
        return results

    def _scan_jars(self) -> List[Dict]:
        """Libraries inside .jar/.war/.ear files. `trivy fs` ignores them; `trivy rootfs` identifies them from their
        pom.properties or their SHA-1 in the Trivy Java DB. Jars it cannot identify are the project's own code -
        those are decompiled and scanned by Semgrep instead (jar_decompiler.py)."""
        if not self.scan_jars:
            return []
        jars = self._project_jars()
        if not jars:
            return []
        _has_db, _age, has_java = self._db_state()
        if not has_java and (self.airgapped or self.skip_db_update is True):
            self._warn(f"{len(jars)} .jar/.war/.ear file(s) found but the Trivy Java DB is missing ({self.cache_dir}/java-db) "
                       f"- the libraries inside them were NOT checked for CVEs. Install the update package (it contains "
                       f"the Java DB) or run `trivy image --download-java-db-only` once with internet.")
            self._step("jars", "FAILED: Java DB missing")
            return []
        logger.info(f"Running Trivy (libraries inside {len(jars)} .jar/.war/.ear file(s))...")
        extra = ["--scanners", "vuln", "--severity", ",".join(self.severity), "--list-all-pkgs"]
        if self.ignore_unfixed:
            extra.append("--ignore-unfixed")
        data, err, _raw = self._exec("rootfs", extra, [self.target_dir], "SCA (jar files)", kind="vuln")
        if data is None:
            self._warn(f"the libraries inside {len(jars)} .jar file(s) could not be checked: {err[:250]}")
            self._step("jars", f"FAILED: {err[:200]}")
            return []
        results = [r for r in data["Results"] if r.get("Type") == "jar"]
        pkgs = sum(len(r["Packages"]) for r in results)
        vulns = sum(len(r["Vulnerabilities"]) for r in results)
        logger.info(f"  → jar files: {pkgs} librar{'y' if pkgs == 1 else 'ies'} identified, {vulns} advisories")
        self._step("jars", "OK")
        return results

    @staticmethod
    def _coverage(data: Dict) -> List[Dict]:
        return [{"target": r.get("Target", ""), "type": r.get("Type", ""), "packages": len(r.get("Packages") or []),
                 "vulnerabilities": len(r.get("Vulnerabilities") or [])} for r in (data.get("Results") or [])]

    def _run_sca(self):
        """Dependency CVEs for the whole project (package.json / lock files, pom.xml, *.csproj, jars ...)."""
        mode = "air-gapped" if self.airgapped else ("offline=on" if self.offline_scan else "online")
        logger.info(f"Running Trivy (SCA on {self.target_dir}, {mode})...")
        data, err, raw = self._sca_fetch()
        if data is None:
            self._warn(f"SCA failed: {err}")
            self._step("sca", f"FAILED: {err[:200]}")
            jar_results = self._scan_jars()          # jar libraries may still work (separate Java DB)
            if not jar_results:
                return False, []
            data, raw = {"Results": []}, json.dumps({"SchemaVersion": 2, "Results": []})
        else:
            low = (err or "").lower()
            if any(h in low for h in _RATE_LIMIT_HINTS) and any(h in low for h in _MAVEN_HINTS):
                self.incomplete = True
                self._warn("Maven Central rate-limited this IP (429) - Java dependency results may be incomplete")
            cov = self._coverage(data)
            maven_pkgs = sum(c["packages"] for c in cov if c["type"] in ("pom", "gradle"))
            if maven_pkgs == 0 and self._has_maven_files():
                if self.offline_scan and self.maven_online_fallback and not self.airgapped:
                    logger.warning("Trivy SCA: Maven/Gradle files found but no Java dependencies could be resolved "
                                   "offline - trying once online (Maven Central). Disable with trivy.maven_online_fallback: false")
                    data2, err2, raw2 = self._sca_fetch(online=True)
                    if data2 is not None and sum(c["packages"] for c in self._coverage(data2) if c["type"] in ("pom", "gradle")):
                        data, raw = data2, raw2
                    else:
                        self.incomplete = True
                        self._warn("Java (Maven/Gradle) dependencies could NOT be analysed: offline mode cannot resolve "
                                   "them and the online attempt " + ("was rate-limited (429)" if "429" in (err2 or "") else "failed")
                                   + ". Run `mvn dependency:resolve` once (fills ~/.m2), then scan again.")
                else:
                    self.incomplete = True
                    self._warn("Java (Maven/Gradle) dependencies could NOT be analysed offline (their versions come from "
                               "~/.m2). On a machine with Maven access run `mvn -B -q dependency:resolve` in each service "
                               "folder and copy ~/.m2 to this machine, then scan again.")
            jar_results = self._scan_jars()
            self._step("sca", self.steps.get("sca", "OK"))
        jar_results = (jar_results or []) + self._scan_node_modules()
        if jar_results:                       # .jar / node_modules libraries: added to the SCA findings, coverage and SBOM
            data["Results"] = data["Results"] + jar_results
            try:
                rep = json.loads(raw) if raw else {}
                rep["Results"] = (rep.get("Results") if isinstance(rep.get("Results"), list) else []) + jar_results
                raw = json.dumps(rep)
            except (json.JSONDecodeError, TypeError, AttributeError):
                raw = json.dumps(data)
        self._sca_raw = raw
        self._check_unresolved_java(data)
        cov = self._coverage(data)
        self.sca_coverage = cov
        total = sum(c["packages"] for c in cov)
        logger.info(f"  → Trivy analysed {total} package(s) in {len(cov)} manifest(s)" +
                    (": " + ", ".join(f"{c['type']}:{c['packages']}" for c in cov[:6]) if cov else
                     " - no supported dependency files (package-lock.json, yarn.lock, pom.xml, *.csproj ...) found"))
        findings = self._findings_from(data)
        logger.info(f"  → SCA findings: {len(findings)}")
        if (self.cfg_sca or {}).get("outdated", True):
            old = self._outdated_from(data)
            if old:
                logger.info(f"  → outdated Java libraries (no known CVE, but far behind the latest release): {len(old)}")
                findings += old
        return not self.steps.get("sca", "OK").startswith("FAILED"), findings

    # ── outdated components (Java): the Trivy Java DB lists every released version of a Maven library ──
    @staticmethod
    def _ver_parts(version: str):
        """'2.9.10.Final' -> ((2, 9, 10), '')   '31.1-jre' -> ((31, 1), 'jre')   '3.0.0-RC1' -> ((3, 0, 0), 'rc1')"""
        m = re.match(r"^v?(\d+(?:\.\d+){0,4})(.*)$", str(version).strip())
        if not m:
            return None, ""
        nums = tuple(int(x) for x in m.group(1).split("."))
        tail = re.sub(r"^[.\-_]?(final|release|ga)$", "", m.group(2).strip().lower())
        return nums, tail.lstrip(".-_")

    def _outdated_from(self, data: Dict) -> List[Dict]:
        db_file = Path(self.cache_dir) / "java-db" / "trivy-java.db"
        if not db_file.is_file():
            return []
        vulnerable = {(v.get("PkgName"), v.get("InstalledVersion"))
                      for r in data.get("Results", []) for v in r.get("Vulnerabilities", [])}
        root = Path(self.target_dir).resolve()
        out: List[Dict] = []
        seen = set()
        try:
            import sqlite3
            conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True, timeout=5)
        except Exception as e:
            logger.debug(f"outdated check skipped: {e}")
            return []
        try:
            for res in data.get("Results", []):
                if res.get("Type") not in ("jar", "pom", "gradle"):
                    continue
                for p in res.get("Packages", []):
                    name, ver = str(p.get("Name") or ""), str(p.get("Version") or "")
                    if name.count(":") != 1 or not ver or (name, ver) in vulnerable or (name, ver) in seen:
                        continue
                    seen.add((name, ver))
                    mine, my_tail = self._ver_parts(ver)
                    if not mine:
                        continue
                    group, artifact = name.split(":")
                    rows = conn.execute("SELECT i.version FROM indices i JOIN artifacts a ON a.id = i.artifact_id "
                                        "WHERE a.group_id = ? AND a.artifact_id = ?", (group, artifact)).fetchall()
                    want_tail = my_tail if my_tail in ("jre", "android") else ""
                    best, best_text, newer = mine, ver, 0
                    for (cand,) in rows:
                        nums, tail = self._ver_parts(cand)
                        if not nums or tail != want_tail or nums[0] > 1900:      # date-like versions (20040616)
                            continue
                        if nums > mine:
                            newer += 1
                        if nums > best:
                            best, best_text = nums, cand
                    behind_major = best[0] - mine[0]
                    behind_minor = (best[1] if len(best) > 1 else 0) - (mine[1] if len(mine) > 1 else 0)
                    if not (behind_major >= 1 or (behind_major == 0 and behind_minor >= 5) or newer >= 15):
                        continue
                    target = str(p.get("FilePath") or res.get("Target") or "")
                    try:
                        tp = Path(target) if Path(target).is_absolute() else root / target
                        abs_path = str(tp.resolve())
                    except (OSError, ValueError):
                        abs_path = str(root / target)
                    how = (f"{behind_major} major version(s) behind" if behind_major >= 1 else
                           f"{newer} newer release(s) exist")
                    out.append({
                        "tool": "trivy", "lane": "sca", "language": res.get("Type") or "jar",
                        "relative_path": target, "absolute_path": abs_path, "line": 1, "column": 0,
                        "rule_id": "OUTDATED-COMPONENT", "vulnerability_name": f"Outdated Component: {name}",
                        "severity": "MEDIUM" if behind_major >= 2 else "LOW", "confidence": "HIGH",
                        "message": f"{name}@{ver} is outdated: {how}, latest release is {best_text}. No known CVE "
                                   f"for this version, but old versions stop getting security fixes - plan the upgrade.",
                        "cwe": "CWE-1104", "owasp": "A06:2021",
                        "package_name": name, "installed_version": ver, "fixed_version": best_text,
                        "ecosystem": res.get("Type") or "jar", "manifest": target, "relationship": "",
                        "dev_dependency": False, "cvss_score": None,
                        "advisory_title": f"Outdated component ({how}; latest {best_text})",
                        "advisory_description": "Using components that are far behind the current release "
                                                "(OWASP A06:2021 Vulnerable and Outdated Components, CWE-1104).",
                        "published": "", "primary_url": f"https://mvnrepository.com/artifact/{group}/{artifact}",
                        "references": [f"https://mvnrepository.com/artifact/{group}/{artifact}"],
                    })
        except Exception as e:                                   # never let this optional check break the SCA
            logger.debug(f"outdated check stopped: {e}")
        finally:
            conn.close()
        return out

    def _findings_from(self, data: Dict) -> List[Dict]:
        root = Path(self.target_dir).resolve()
        findings: List[Dict] = []
        for res in data.get("Results", []):
            rtype = res.get("Type") or "dependency"
            pkg_info = {(p.get("Name"), p.get("Version")): p for p in res.get("Packages", [])}
            for v in res.get("Vulnerabilities", []):
                target = res.get("Target", "")
                if rtype == "jar" and v.get("PkgPath"):            # report the .jar file that contains the library
                    target = str(v["PkgPath"])
                try:
                    target_path = Path(target) if Path(target).is_absolute() else root / target
                    abs_path = str(target_path.resolve())
                except (OSError, ValueError):
                    abs_path = str(root / target)
                name, ver = str(v.get("PkgName") or ""), str(v.get("InstalledVersion") or "")
                meta = pkg_info.get((v.get("PkgName"), v.get("InstalledVersion")), {})
                rel = meta.get("Relationship") or ("indirect" if meta.get("Indirect") else "")
                vid = str(v.get("VulnerabilityID") or "TRIVY-SCA")
                refs = [str(r) for r in (v.get("References") or []) if isinstance(r, str)]
                primary = v.get("PrimaryURL") or (f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.startswith("CVE-") else
                                                  f"https://github.com/advisories/{vid}" if vid.startswith("GHSA-") else "")
                sev = str(v.get("Severity") or "MEDIUM").upper()
                cwes = v.get("CweIDs") if isinstance(v.get("CweIDs"), list) else []
                findings.append({
                    "tool": "trivy", "lane": "sca", "language": rtype,
                    "relative_path": target, "absolute_path": abs_path, "line": 1, "column": 0,
                    "rule_id": vid, "vulnerability_name": f"Vulnerable Dependency: {name}",
                    "severity": sev if sev in _SEVERITIES else "MEDIUM", "confidence": "HIGH",
                    "message": f"{name}@{ver} - {v.get('Title') or vid}. Fixed in: {v.get('FixedVersion') or 'N/A'}",
                    "cwe": str(cwes[0]) if cwes else "Unknown", "owasp": "A06:2021",
                    "package_name": name, "installed_version": ver, "fixed_version": str(v.get("FixedVersion") or ""),
                    "ecosystem": rtype, "manifest": target, "relationship": rel,
                    "dev_dependency": bool(meta.get("Dev")), "cvss_score": _cvss(v),
                    "advisory_title": str(v.get("Title") or ""), "advisory_description": str(v.get("Description") or "")[:800],
                    "published": str(v.get("PublishedDate") or "")[:10], "primary_url": primary,
                    "references": ([primary] if primary and primary not in refs else []) + refs[:8],
                })
        return findings

    # ───────────────────────── SBOM
    def _sbom_file(self) -> Path:
        out_dir = Path(self.sbom_output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        ext = "spdx.json" if "spdx" in self.sbom_format else "cdx.json"
        return out_dir / f"sbom-{Path(self.target_dir).resolve().name}.{ext}"

    def _sbom_from_sca(self) -> bool:
        """`trivy convert` the SCA report into the SBOM (no second filesystem analysis, no network).
        The advisory links Trivy adds while converting are removed, so the SBOM equals a direct `trivy fs` SBOM."""
        if not self._sca_raw:
            return False
        try:
            out_file = self._sbom_file()
            with tempfile.TemporaryDirectory(prefix="secscan_sbom_") as tmp:
                rep = Path(tmp) / "sca.json"
                rep.write_text(self._sca_raw, encoding="utf-8")
                res = run_command(["trivy", "convert", "--format", self.sbom_format, "--output", str(out_file),
                                   "--quiet", str(rep)], timeout=self.timeout, low_priority=True)
            if not res or res["returncode"] != 0 or not out_file.is_file():
                logger.info("Trivy SBOM: convert failed - generating it from the folder instead")
                return False
            doc, perr = read_json_report(out_file)
            if not isinstance(doc, dict):
                logger.info(f"Trivy SBOM: convert wrote invalid JSON ({perr}) - generating it from the folder instead")
                return False
            if "spdx" in self.sbom_format:
                for p in doc.get("packages", []) if isinstance(doc.get("packages"), list) else []:
                    if isinstance(p, dict) and "externalRefs" in p:
                        p["externalRefs"] = [r for r in p["externalRefs"]
                                             if isinstance(r, dict) and r.get("referenceCategory") != "SECURITY"]
                        if not p["externalRefs"]:
                            p.pop("externalRefs")
            else:
                doc.pop("vulnerabilities", None)
            out_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            self.sbom_path = str(out_file)
            logger.info(f"  → SBOM saved: {out_file} ({out_file.stat().st_size / 1024:.1f} KB, from the SCA run)")
            return True
        except Exception as e:
            logger.info(f"Trivy SBOM: convert failed ({e}) - generating it from the folder instead")
            return False

    def _run_sbom(self) -> bool:
        try:
            out_file = self._sbom_file()
            logger.info(f"Running Trivy (SBOM → {out_file.name})...")
            data, err, _raw = self._exec("fs", [], [self.target_dir], "SBOM", kind="sbom", fmt=self.sbom_format,
                                         out_file=out_file)
            if data is not None and out_file.is_file():
                self.sbom_path = str(out_file)
                logger.info(f"  → SBOM saved: {out_file} ({out_file.stat().st_size / 1024:.1f} KB)")
                return True
            self._warn(f"SBOM could not be generated: {err[:250]}")
            self._step("sbom", f"FAILED: {err[:200]}")
        except Exception as e:
            logger.error(f"SBOM generation error: {e}")
            self._step("sbom", f"FAILED: {e}")
        return False
