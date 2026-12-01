"""Android Lint (Google, from the Android SDK command-line tools) on Android SOURCE projects (Java and Kotlin).

Runs without Gradle: the modules (src/main/AndroidManifest.xml + java/kotlin + res, or the old Eclipse layout) are
described in a lint project.xml, so no dependency download is needed (offline). Only a curated list of Security
checks is run - each one is a concrete insecure pattern; informational / style checks are left out.
Tools: tools/android-sdk (cmdline-tools/latest + platforms/android-*) and a Java runtime (tools/jdk or tools/jre).
"""

import logging
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Optional
from xml.sax.saxutils import quoteattr

logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent.parent
TOOL = "android-lint"

# issue id -> (severity, CWE, MASVS)
CHECKS = {
    "TrustAllX509TrustManager": ("HIGH", "CWE-295: Improper Certificate Validation", "MASVS-NETWORK-1"),
    "BadHostnameVerifier": ("HIGH", "CWE-295: Improper Certificate Validation", "MASVS-NETWORK-1"),
    "AllowAllHostnameVerifier": ("HIGH", "CWE-295: Improper Certificate Validation", "MASVS-NETWORK-1"),
    "WebViewClientOnReceivedSslError": ("HIGH", "CWE-295: Improper Certificate Validation", "MASVS-NETWORK-1"),
    "SSLCertificateSocketFactoryGetInsecure": ("HIGH", "CWE-295: Improper Certificate Validation", "MASVS-NETWORK-1"),
    "SSLCertificateSocketFactoryCreateSocket": ("MEDIUM", "CWE-297: Improper Validation of Certificate with Host Mismatch", "MASVS-NETWORK-1"),
    "AcceptsUserCertificates": ("HIGH", "CWE-295: Improper Certificate Validation", "MASVS-NETWORK-1"),
    "InsecureBaseConfiguration": ("MEDIUM", "CWE-319: Cleartext Transmission of Sensitive Information", "MASVS-NETWORK-1"),
    "HardcodedDebugMode": ("HIGH", "CWE-489: Active Debug Code", "MASVS-RESILIENCE-4"),
    "ExportedContentProvider": ("HIGH", "CWE-926: Improper Export of Android Application Components", "MASVS-PLATFORM-1"),
    "ExportedReceiver": ("MEDIUM", "CWE-926: Improper Export of Android Application Components", "MASVS-PLATFORM-1"),
    "ExportedService": ("MEDIUM", "CWE-926: Improper Export of Android Application Components", "MASVS-PLATFORM-1"),
    "ExportedPreferenceActivity": ("HIGH", "CWE-470: Use of Externally-Controlled Input to Select Classes or Code", "MASVS-PLATFORM-1"),
    "GrantAllUris": ("HIGH", "CWE-276: Incorrect Default Permissions", "MASVS-PLATFORM-1"),
    "SetWorldReadable": ("HIGH", "CWE-732: Incorrect Permission Assignment for Critical Resource", "MASVS-STORAGE-2"),
    "SetWorldWritable": ("HIGH", "CWE-732: Incorrect Permission Assignment for Critical Resource", "MASVS-STORAGE-2"),
    "WorldReadableFiles": ("HIGH", "CWE-732: Incorrect Permission Assignment for Critical Resource", "MASVS-STORAGE-2"),
    "WorldWriteableFiles": ("HIGH", "CWE-732: Incorrect Permission Assignment for Critical Resource", "MASVS-STORAGE-2"),
    "PackagedPrivateKey": ("HIGH", "CWE-321: Use of Hard-coded Cryptographic Key", "MASVS-CRYPTO-2"),
    "SecretInSource": ("HIGH", "CWE-798: Use of Hard-coded Credentials", "MASVS-STORAGE-1"),
    "AuthLeak": ("HIGH", "CWE-798: Use of Hard-coded Credentials", "MASVS-STORAGE-1"),
    "UnsafeDynamicallyLoadedCode": ("HIGH", "CWE-94: Improper Control of Generation of Code", "MASVS-CODE-4"),
    "UnsafeNativeCodeLocation": ("HIGH", "CWE-94: Improper Control of Generation of Code", "MASVS-CODE-4"),
    "UnsafeIntentLaunch": ("HIGH", "CWE-940: Improper Verification of Source of a Communication Channel", "MASVS-PLATFORM-1"),
    "MutableImplicitPendingIntent": ("MEDIUM", "CWE-927: Use of Implicit Intent for Sensitive Communication", "MASVS-PLATFORM-1"),
    "UnsafeProtectedBroadcastReceiver": ("MEDIUM", "CWE-925: Improper Verification of Intent by Broadcast Receiver", "MASVS-PLATFORM-1"),
    "UnprotectedSMSBroadcastReceiver": ("MEDIUM", "CWE-925: Improper Verification of Intent by Broadcast Receiver", "MASVS-PLATFORM-1"),
    "UnsanitizedFilenameFromContentProvider": ("HIGH", "CWE-22: Path Traversal", "MASVS-PLATFORM-1"),
    "SignatureOrSystemPermissions": ("MEDIUM", "CWE-732: Incorrect Permission Assignment for Critical Resource", "MASVS-PLATFORM-1"),
    "ProviderReadPermissionOnly": ("MEDIUM", "CWE-276: Incorrect Default Permissions", "MASVS-PLATFORM-1"),
    "VulnerableCordovaVersion": ("HIGH", "CWE-1104: Use of Unmaintained Third Party Components", "MASVS-CODE-3"),
    "GetInstance": ("MEDIUM", "CWE-327: Use of a Broken or Risky Cryptographic Algorithm", "MASVS-CRYPTO-1"),
    "SecureRandom": ("MEDIUM", "CWE-330: Use of Insufficiently Random Values", "MASVS-CRYPTO-1"),
}
SKIP_DIRS = {"build", "intermediates", "generated", "node_modules", ".gradle", ".idea", "test", "androidTest",
             "testDebug", "testRelease", "sharedTest"}


def find_lint(cfg: Dict) -> Optional[Path]:
    sdk = Path(cfg.get("sdk") or APP_DIR / "tools" / "android-sdk")
    exe = sdk / "cmdline-tools" / "latest" / "bin" / "lint"
    return exe if exe.is_file() else None


def find_java_home(cfg: Dict) -> Optional[Path]:
    for c in (cfg.get("java_home"), APP_DIR / "tools" / "jdk", APP_DIR / "tools" / "jre", os.environ.get("JAVA_HOME")):
        if c and (Path(c) / "bin" / "java").is_file():
            return Path(c)
    return None


def android_modules(files: Iterable[Path], skip_roots: List[Path]) -> List[Dict]:
    """Source modules: <m>/src/main/AndroidManifest.xml (Gradle) or <m>/AndroidManifest.xml with res/ (Eclipse)."""
    mods, seen = [], set()
    for p in files:
        if p.name != "AndroidManifest.xml" or any(r == p.parent or r in p.parents for r in skip_roots):
            continue
        if SKIP_DIRS & set(p.parts):
            continue
        if p.parent.name == "main" and p.parent.parent.name == "src":           # Gradle layout
            main, mod = p.parent, p.parent.parent.parent
            srcs = [main / d for d in ("java", "kotlin") if (main / d).is_dir()]
            res = main / "res"
        else:                                                                    # Eclipse / ant layout
            mod = main = p.parent
            srcs = [mod / "src"] if (mod / "src").is_dir() else []
            res = mod / "res"
        if mod in seen or not (srcs or res.is_dir()):
            continue
        seen.add(mod)
        mods.append({"name": re.sub(r"[^A-Za-z0-9_]", "_", mod.name or "app"), "dir": mod, "manifest": p,
                     "srcs": srcs, "res": res if res.is_dir() else None})
    return mods


class AndroidLintEngine:
    def __init__(self, files: Iterable[Path], target: str = "", cfg: Optional[Dict] = None,
                 skip_roots: Optional[List[Path]] = None):
        self.files = [Path(f) for f in files]
        self.target = Path(target) if target else None
        self.cfg = cfg or {}
        self.skip_roots = skip_roots or []
        self.ok, self.error = True, ""

    def _rel(self, p: Path) -> str:
        if self.target:
            try:
                return str(p.resolve().relative_to(self.target.resolve()))
            except ValueError:
                pass
        return str(p)

    def run(self) -> List[Dict]:
        mods = android_modules(self.files, self.skip_roots)
        if not mods:
            return []
        lint, jh = find_lint(self.cfg), find_java_home(self.cfg)
        if not lint or not jh:
            self.error = "tools/android-sdk or a Java runtime is missing - Android Lint not run"
            return []
        sdk = lint.parents[3]
        plats = sorted((sdk / "platforms").glob("android-*"))
        api = re.sub(r"\D", "", plats[-1].name) if plats else "36"
        work = Path(tempfile.mkdtemp(prefix="secscan_lint_"))
        try:
            proj = ["<project>", f"  <sdk dir={quoteattr(str(sdk))}/>"]
            for n, m in enumerate(mods, 1):
                proj.append(f"  <module name={quoteattr(m['name'] + '_' + str(n))} android=\"true\" library=\"false\" compile-sdk-version=\"{api}\">")
                proj.append(f"    <manifest file={quoteattr(str(m['manifest']))}/>")
                proj += [f"    <src file={quoteattr(str(s))}/>" for s in m["srcs"]]
                if m["res"]:
                    proj.append(f"    <resource file={quoteattr(str(m['res']))}/>")
                proj.append("  </module>")
            proj.append("</project>")
            (work / "project.xml").write_text("\n".join(proj), encoding="utf-8")
            (work / "home").mkdir()
            env = dict(os.environ, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk), JAVA_HOME=str(jh),
                       HOME=str(work / "home"), ANDROID_USER_HOME=str(work / "home" / ".android"),
                       JAVA_OPTS=f"-Xmx{self.cfg.get('heap', '3g')} -Duser.home={work / 'home'}")
            env["PATH"] = str(jh / "bin") + os.pathsep + env.get("PATH", "")
            cmd = [str(lint), "--project", str(work / "project.xml"), "--check", ",".join(CHECKS),
                   "--xml", str(work / "out.xml"), "--quiet"]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=int(self.cfg.get("timeout", 1800)),
                                   env=env, stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                self.ok, self.error = False, "Android Lint timed out"
                return []
            if not (work / "out.xml").is_file():
                self.ok, self.error = False, f"Android Lint failed: {(r.stderr or r.stdout).strip()[-200:]}"
                return []
            logger.info(f"Android Lint: {len(mods)} module(s) checked")
            return self._parse(work / "out.xml", work)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _parse(self, xml: Path, base: Path) -> List[Dict]:
        out = []
        for i in ET.parse(xml).getroot().findall("issue"):
            iid = i.get("id", "")
            if iid not in CHECKS:
                continue
            sev, cwe, masvs = CHECKS[iid]
            loc = i.find("location")
            if loc is None or not loc.get("file"):
                continue
            p = Path(loc.get("file"))
            if not p.is_absolute():
                p = (base / p).resolve()                     # lint writes paths relative to project.xml
            out.append({
                "tool": TOOL, "rule_id": f"{TOOL}.{iid}", "vulnerability_name": i.get("summary") or iid,
                "severity": sev, "confidence": "HIGH", "relative_path": self._rel(p), "absolute_path": str(p.resolve()),
                "line": int(loc.get("line") or 0), "column": int(loc.get("column") or 0),
                "message": f"{i.get('message', '')} {(i.get('explanation') or '').strip()[:600]}".strip(),
                "cwe": cwe, "owasp": masvs, "language": "kotlin" if p.suffix == ".kt" else ("java" if p.suffix == ".java" else "xml"),
                "lane": "config" if p.suffix == ".xml" else "code", "evidence": (i.get("errorLine1") or "")[:300],
            })
        return out
