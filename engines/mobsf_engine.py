"""MobSF (Mobile Security Framework, running locally in Docker) as a second opinion on .apk / .ipa files.

The package is sent to the local MobSF REST API (http://127.0.0.1:8000 by default, API key from config or
<install>/mobsf/api_key), the JSON report is read, and the scan is deleted from MobSF again.
Only HIGH results are used, and only for the app's own code:
  * a MobSF result that our own checks already report (debuggable, debug certificate, cleartext, exported provider,
    ATS ...) is NOT added again - the existing finding is marked "confirmed by MobSF" (higher confidence);
  * code results in library packages (androidx, okhttp, Google ...) are dropped;
  * everything else HIGH (native library hardening, weak signing algorithm, own-code issues) becomes a finding.
"""

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent.parent
TOOL = "mobsf"

# MobSF title (lower case) -> our rule ids that report the same thing
SAME_AS = [
    (r"debug certificate", ["android-debug-certificate"]),
    (r"janus", ["android-v1-signature-only"]),
    (r"clear ?text traffic|cleartext", ["android-nsc-cleartext-base", "android-nsc-cleartext-domain",
                                        "android-cleartext-traffic", "android-cleartext-default"]),
    (r"user installed certificates|user certificates", ["android-nsc-user-certificates"]),
    (r"vulnerable unpatched android version|minsdk", ["android-min-sdk-old"]),
    (r"debug enabled|debuggable", ["android-debuggable"]),
    (r"allowbackup|backup", ["android-backup-enabled", "android-backup-default"]),
    (r"content provider", ["android-exported-provider", "android-weak-custom-permission"]),
    (r"\bservice\b", ["android-exported-service", "android-weak-custom-permission"]),
    (r"broadcast receiver|\breceiver\b", ["android-exported-receiver", "android-weak-custom-permission"]),
    (r"\bactivity\b", ["android-exported-activity", "android-exported-activity-filter", "android-weak-custom-permission"]),
    (r"overridepins|override pins|pinning", ["android-nsc-override-pins"]),
    (r"arbitrary loads|app transport security|\bats\b", ["ios-ats-disabled", "ios-ats-web-content",
                                                          "ios-ats-insecure-domain", "ios-ats-weak-tls"]),
    (r"insecure communication to .* allowed|nsexceptionallowsinsecurehttploads|insecure http", ["ios-ats-insecure-domain"]),
    (r"minimumtlsversion|minimum tls|tlsv1\.[01]\b", ["ios-ats-weak-tls"]),
    (r"get-task-allow", ["ios-get-task-allow"]),
    (r"position independent|\bpie\b", ["ios-binary-no-pie"]),
    (r"stack canar|stack smashing", ["ios-binary-no-stack-canary"]),
    (r"automatic reference counting|\barc\b", ["ios-binary-no-arc"]),
]
SEV = {"high": "HIGH", "warning": "MEDIUM", "info": "LOW"}


def api_key(cfg: Dict) -> str:
    if cfg.get("api_key"):
        return str(cfg["api_key"])
    for p in (cfg.get("api_key_file"), APP_DIR.parent / "mobsf" / "api_key", APP_DIR / "webdata" / "mobsf_api_key"):
        if p and Path(p).is_file():
            return Path(p).read_text(encoding="utf-8").strip()
    return ""


class MobSFClient:
    def __init__(self, url: str, key: str, timeout: int):
        self.url, self.key, self.timeout = url.rstrip("/"), key, timeout

    def _req(self, path: str, data: Optional[bytes] = None, ctype: str = "", timeout: Optional[int] = None) -> bytes:
        req = urllib.request.Request(self.url + path, data=data, method="POST" if data is not None else "GET",
                                     headers={"X-Mobsf-Api-Key": self.key, **({"Content-Type": ctype} if ctype else {})})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # never via a proxy: it is local
        with opener.open(req, timeout=timeout or self.timeout) as r:
            return r.read()

    def alive(self) -> bool:
        try:
            self._req("/api/v1/scans?page=1&page_size=1", timeout=10)
            return True
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def upload(self, path: Path) -> str:
        boundary = uuid.uuid4().hex
        head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode()
        body = head + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
        res = json.loads(self._req("/api/v1/upload", body, f"multipart/form-data; boundary={boundary}"))
        return res["hash"]

    def form(self, path: str, **fields) -> bytes:
        return self._req(path, urllib.parse.urlencode(fields).encode(), "application/x-www-form-urlencoded")


class MobSFEngine:
    def __init__(self, files: Iterable[Path], target: str = "", cfg: Optional[Dict] = None,
                 top_package: Optional[Path] = None):
        self.roots = sorted({Path(f).parent for f in files if Path(f).name == "mobile_app.json"})
        self.target = Path(target) if target else None
        self.cfg = cfg or {}
        self.top_package = top_package
        self.ok, self.error = True, ""

    def _rel(self, p: Path) -> str:
        if self.target:
            try:
                return str(p.resolve().relative_to(self.target.resolve()))
            except ValueError:
                pass
        return str(p)

    def _package(self, root: Path, facts: Dict) -> Optional[Path]:
        cands = [facts.get("source"), str(self.top_package) if self.top_package else None,
                 str(root.parent / facts.get("file", ""))]
        for c in cands:
            if c and Path(c).is_file() and Path(c).name.lower() == str(facts.get("file", "")).lower():
                return Path(c)
        return None

    def run(self) -> List[Dict]:
        key = api_key(self.cfg)
        url = str(self.cfg.get("url") or "http://127.0.0.1:8000")
        url_file = APP_DIR.parent / "mobsf" / "url"            # written by the installer (another port if 8000 was busy)
        if url == "http://127.0.0.1:8000" and url_file.is_file():
            url = url_file.read_text(encoding="utf-8").strip() or url
        client = MobSFClient(url, key, int(self.cfg.get("timeout", 1800)))
        if not key or not client.alive():
            self.error = ("MobSF is not running (docker container secscanner-mobsf) - its second opinion is missing"
                          if key else "no MobSF API key configured")
            return []
        out: List[Dict] = []
        for root in self.roots:
            try:
                facts = json.loads((root / "mobile_app.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            pkg = self._package(root, facts)
            if pkg is None:
                self.error = f"{facts.get('file')}: original package not found"
                continue
            t0 = time.time()
            try:
                h = client.upload(pkg)
                client.form("/api/v1/scan", hash=h)
                report = json.loads(client.form("/api/v1/report_json", hash=h))
            except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
                self.error = f"{pkg.name}: MobSF scan failed ({e})"[:300]
                continue
            finally:
                try:
                    if "h" in locals():
                        client.form("/api/v1/delete_scan", hash=h)
                except (urllib.error.URLError, OSError):
                    pass
            found = self._map(report, root, facts)
            logger.info(f"MobSF: {pkg.name} scanned in {time.time() - t0:.0f}s - {len(found)} high result(s) used")
            out += found
        return out

    # ── mapping
    def _f(self, rule: str, title: str, sev: str, path: Path, line: int, msg: str, cwe: str = "", owasp: str = "",
           confirms: Optional[List[str]] = None) -> Dict:
        f = {"tool": TOOL, "rule_id": f"{TOOL}.{rule}", "vulnerability_name": title, "severity": sev,
             "confidence": "HIGH", "relative_path": self._rel(path), "absolute_path": str(path.resolve()),
             "line": int(line or 0), "column": 0, "message": msg, "cwe": cwe or "Unknown", "owasp": owasp or "OWASP MASVS",
             "language": "mobile", "lane": "config", "evidence": msg[:300]}
        if confirms:
            f["mobsf_confirms"] = confirms
            f["mobile_root"] = str(root_of(path))
        return f

    def _map(self, r: Dict, root: Path, facts: Dict) -> List[Dict]:
        from mobile_scan import LIBRARY_PREFIXES, _own_prefixes
        out: List[Dict] = []
        anchor = root / ("AndroidManifest.xml" if facts.get("platform") == "android" else
                         f"{facts.get('app_dir', '')}/Info.plist")
        if not anchor.is_file():
            anchor = root / "mobile_app.json"
        own = _own_prefixes(facts.get("package", ""))
        seen = set()
        # 1. the high summary (manifest / network / certificate / binary / ats sections)
        appsec = r.get("appsec") if isinstance(r.get("appsec"), dict) else {}
        for item in appsec.get("high") or []:
            if not isinstance(item, dict):
                continue
            title, section = str(item.get("title", "")), str(item.get("section", ""))
            if section.lower() in ("code", "binary", "elf", "macho", "so", "dylib", "framework"):
                continue                                   # handled with file / line (code) or per library below
            same = next((ids for rx, ids in SAME_AS if re.search(rx, title.lower())), None)
            rule = re.sub(r"[^a-z0-9]+", "-", f"{section}-{title.lower()}").strip("-")[:80]
            if rule in seen:
                continue
            seen.add(rule)
            out.append(self._f(rule, title, "HIGH", anchor, 1, f"MobSF: {item.get('description', title)}",
                               confirms=same))
        # 2. code findings with HIGH severity in the app's own code
        ca = r.get("code_analysis") if isinstance(r.get("code_analysis"), dict) else {}
        for key, v in (ca.get("findings") or {}).items():
            if not isinstance(v, dict) or not isinstance(v.get("files"), dict):
                continue
            md = v.get("metadata") or {}
            if str(md.get("severity", "")).lower() != "high":
                continue
            for path, lines in (v.get("files") or {}).items():
                rel = str(path).lstrip("/")
                if rel.startswith(LIBRARY_PREFIXES) and not (own and rel.startswith(own)):
                    continue
                src = root / "sources" / rel
                line = int(str(lines).split(",")[0] or 0) if str(lines).split(",")[0].isdigit() else 0
                out.append(self._f(f"code-{key}", md.get("description", key)[:120], "HIGH",
                                   src if src.is_file() else anchor, line if src.is_file() else 1,
                                   f"MobSF ({key}): {md.get('description', '')}", md.get("cwe", ""), md.get("masvs", "")))
        # 3. native code hardening. Android: binary_analysis = list (one entry per .so); iOS: binary_analysis = dict of
        #    findings (imports) + macho_analysis = dict of properties (PIE, canary, ARC ...)
        ba, libs = r.get("binary_analysis"), {}
        if isinstance(ba, list):
            for b in ba:
                if not isinstance(b, dict):
                    continue
                name = Path(str(b.get("name", ""))).name
                for prop, val in b.items():
                    if isinstance(val, dict) and str(val.get("severity", "")).lower() == "high":
                        libs.setdefault((name, prop), val.get("description", prop))
        for (name, prop), desc in sorted(libs.items()):
            out.append(self._f(f"binary-{prop}", f"Native library {name}: {prop.replace('_', ' ')} not hardened", "HIGH",
                               anchor, 1, f"MobSF binary analysis of {name}: {desc}", "CWE-693: Protection Mechanism Failure",
                               "MASVS-CODE-4"))
        if isinstance(ba, dict):
            for title, v in (ba.get("findings") or {}).items():
                if isinstance(v, dict) and str(v.get("severity", "")).lower() == "high":
                    out.append(self._f("binary-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60], title, "HIGH",
                                       anchor, 1, f"MobSF: {v.get('detailed_desc') or title}", v.get("cwe", ""),
                                       v.get("masvs", "")))
        ma = r.get("macho_analysis")
        if isinstance(ma, dict):
            for prop, v in ma.items():
                if not (isinstance(v, dict) and str(v.get("severity", "")).lower() == "high"):
                    continue
                text = f"{prop} {v.get('description', '')}"
                same = next((ids for rx, ids in SAME_AS if re.search(rx, text.lower())), None)
                out.append(self._f(f"macho-{prop}", f"iOS binary: {prop.replace('_', ' ')}", "HIGH", anchor, 1,
                                   f"MobSF: {v.get('description', prop)}", "CWE-693: Protection Mechanism Failure",
                                   "MASVS-CODE-4", confirms=same))
        return out


def root_of(p: Path) -> Path:
    for d in [p] + list(p.parents):
        if (d / "mobile_app.json").is_file():
            return d
    return p.parent


def merge_confirmations(findings: List[Dict]) -> Tuple[List[Dict], int]:
    """A MobSF result that repeats one of our findings is folded into it (confirmed, higher confidence)."""
    ours = [f for f in findings if f.get("tool") != TOOL]
    kept, merged = [], 0
    for f in findings:
        ids = f.get("mobsf_confirms")
        if f.get("tool") != TOOL or not ids:
            kept.append(f)
            continue
        root = f.get("mobile_root", "")
        twins = [o for o in ours if str(o.get("rule_id", "")).rsplit(".", 1)[-1] in ids
                 and str(o.get("absolute_path", "")).startswith(root)]
        if not twins:
            f.pop("mobsf_confirms", None)
            f.pop("mobile_root", None)
            kept.append(f)
            continue
        for o in twins:
            o["confidence"] = "HIGH"
            o["confirmed_by"] = "mobsf"
            if "Also reported by MobSF" not in str(o.get("message", "")):
                o["message"] = str(o.get("message", "")).rstrip() + " [Also reported by MobSF]"
        merged += 1
    return kept, merged
