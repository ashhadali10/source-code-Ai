"""Ghidra (headless) on the app's OWN native code: Android lib/*.so (one ABI) and the iOS main executable.

rules/ghidra/SecScanNative.java decompiles every function that calls a risky import (strcpy, system, printf with a
variable format, MD5 / DES / RC4 / AES-ECB, tmpnam ...) and reports the call with its decompiled C code. Calls whose
risky argument is a fixed string are not reported. Well-known third-party libraries (Flutter, React Native, SQLCipher,
OpenSSL, libc++ ...) are skipped: they are not the app's code and are covered by the library (SCA) check.
Tools: tools/ghidra (Ghidra 12.x) + tools/jdk (JDK 25). Rule metadata: rules/mobile/mobile_rules.yml (native-*).
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent.parent
TOOL = "ghidra"
SCRIPT_DIR = APP_DIR / "rules" / "ghidra"
ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
THIRD_PARTY_SO = re.compile(
    r"^lib(flutter|app|c\+\+_shared|jsc|hermes.*|reactnative.*|react_.*|fbjni|yoga|glog.*|folly.*|fb|jscexecutor|"
    r"sqlcipher.*|sqlite.*|crypto.*|ssl.*|conscrypt.*|mmkv|tensorflowlite.*|opencv.*|sentry.*|crashlytics.*|bugsnag.*|"
    r"imagepipeline|native-imagetranscoder|native-filters|gifimage|static-webp|monodroid.*|monosgen.*|mono.*|xamarin.*|"
    r"xa-internal.*|unity|il2cpp|main|SDL.*|av(codec|format|util|filter|device)|sw(scale|resample)|postproc|"
    r"pl_droidsonroids_gif|realm.*|jingle.*|webrtc.*|agora.*|toolChecker|barhopper.*|sfplayer|tool-checker|"
    r"marsxlog|c\+\+|omp|gnustl_shared|stlport_shared|ffmpeg.*|vlc.*|mapbox.*|gl-native.*|firebase.*|"
    r"datastore_shared_counter|androidx\.graphics\.path|graphics-core|surface_util_jni|image_processing_util_jni|"
    r"face_detector.*|mlkit.*|tflite.*|zxing.*|scanbot.*|blinkid.*|microblink.*)\.so$")
RULE_META = {   # used when rules/mobile/mobile_rules.yml has no entry
    "native-unbounded-copy": ("MEDIUM", "CWE-120: Buffer Copy without Checking Size of Input", "Unbounded copy in native code"),
    "native-gets": ("HIGH", "CWE-242: Use of Inherently Dangerous Function", "gets() in native code"),
    "native-command-execution": ("HIGH", "CWE-78: OS Command Injection", "OS command built at run time in native code"),
    "native-format-string": ("HIGH", "CWE-134: Use of Externally-Controlled Format String", "Format string from a variable in native code"),
    "native-weak-crypto": ("MEDIUM", "CWE-327: Use of a Broken or Risky Cryptographic Algorithm", "Weak crypto in native code"),
    "native-insecure-temp-file": ("LOW", "CWE-377: Insecure Temporary File", "Insecure temporary file name in native code"),
}


def find_ghidra(cfg: Dict) -> Optional[Path]:
    for c in (cfg.get("home"), APP_DIR / "tools" / "ghidra"):
        if c and (Path(c) / "support" / "analyzeHeadless").is_file():
            return Path(c)
    return None


def find_jdk(cfg: Dict) -> Optional[Path]:
    for c in (cfg.get("jdk"), APP_DIR / "tools" / "jdk"):
        if c and (Path(c) / "bin" / "javac").is_file():
            return Path(c)
    return None


def _pin_jdk(ghidra: Path, jdk: Path) -> None:
    """Ghidra asks for the JDK interactively unless launch.properties names it (no TTY on a server)."""
    lp = ghidra / "support" / "launch.properties"
    try:
        text = lp.read_text(encoding="utf-8")
        line = f"JAVA_HOME_OVERRIDE={jdk}"
        if line not in text.splitlines():
            text = re.sub(r"(?m)^JAVA_HOME_OVERRIDE=.*$", line, text) if "JAVA_HOME_OVERRIDE=" in text else text + "\n" + line + "\n"
            lp.write_text(text, encoding="utf-8")
    except OSError as e:
        logger.warning(f"Ghidra: cannot set the JDK in {lp}: {e}")


def _load_meta() -> Dict:
    try:
        import yaml
        return (yaml.safe_load((APP_DIR / "rules" / "mobile" / "mobile_rules.yml").read_text(encoding="utf-8")) or {}).get("rules") or {}
    except Exception:
        return {}


class GhidraEngine:
    def __init__(self, files: Iterable[Path], target: str = "", cfg: Optional[Dict] = None, top_package: Optional[Path] = None):
        self.roots = sorted({Path(f).parent for f in files if Path(f).name == "mobile_app.json"})
        self.target = Path(target) if target else None
        self.cfg = cfg or {}
        self.top_package = top_package
        self.ok, self.error = True, ""
        self.meta = _load_meta()

    def _rel(self, p: Path) -> str:
        if self.target:
            try:
                return str(p.resolve().relative_to(self.target.resolve()))
            except ValueError:
                pass
        return str(p)

    def _package(self, root: Path, facts: Dict) -> Optional[Path]:
        cands = [facts.get("source")]
        if self.top_package is not None:
            cands.append(str(self.top_package))
        cands.append(str(root.parent / facts.get("file", "")))
        for c in cands:
            if c and Path(c).is_file() and Path(c).name.lower() == str(facts.get("file", "")).lower():
                return Path(c)
        return None

    def _targets(self, facts: Dict) -> List[str]:
        """Zip entries to analyse: own .so files of one ABI, or the iOS executable."""
        if facts.get("platform") == "ios":
            if (facts.get("binary") or {}).get("encrypted"):
                return []        # App Store (FairPlay) encrypted: nothing to decompile - needs a decrypted / enterprise IPA
            return [facts["executable_entry"]] if facts.get("executable_entry") else []
        by_abi: Dict[str, List[str]] = {}
        for e in facts.get("native_lib_entries") or []:
            parts = e.split("/")
            if len(parts) == 3:
                by_abi.setdefault(parts[1], []).append(e)
        for abi in ABI_ORDER + tuple(sorted(by_abi)):
            if abi in by_abi:
                return [e for e in by_abi[abi] if not THIRD_PARTY_SO.match(Path(e).name)]
        return []

    def run(self) -> List[Dict]:
        ghidra, jdk = find_ghidra(self.cfg), find_jdk(self.cfg)
        if not ghidra or not jdk:
            self.error = "tools/ghidra or tools/jdk missing - native code not analysed"
            return []
        _pin_jdk(ghidra, jdk)
        max_mb = float(self.cfg.get("max_binary_mb", 60))
        per_file = int(self.cfg.get("timeout_per_binary", 1200))
        budget = time.time() + int(self.cfg.get("max_minutes", 45)) * 60
        out: List[Dict] = []
        notes: List[str] = []
        for root in self.roots:
            try:
                facts = json.loads((root / "mobile_app.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            targets = self._targets(facts)
            if not targets:
                continue
            pkg = self._package(root, facts)
            if pkg is None:
                notes.append(f"{facts.get('file')}: original package not found")
                continue
            for entry in targets:
                if time.time() > budget:
                    notes.append("time budget used up - remaining binaries not analysed")
                    break
                out += self._analyse(ghidra, root, pkg, entry, max_mb, per_file, notes)
        if notes:
            self.error = "; ".join(sorted(set(notes)))[:300]
        return out

    def _analyse(self, ghidra: Path, root: Path, pkg: Path, entry: str, max_mb: float, per_file: int,
                 notes: List[str]) -> List[Dict]:
        name = Path(entry).name
        outdir = root / "native_decompiled" / re.sub(r"[^A-Za-z0-9._-]", "_", name)
        shutil.rmtree(outdir, ignore_errors=True)
        outdir.mkdir(parents=True, exist_ok=True)
        # Ghidra refuses project paths with a folder starting with "." (e.g. .scanner_cache): use the system temp
        work = Path(tempfile.mkdtemp(prefix="secscan_ghidra_"))
        try:
            with zipfile.ZipFile(pkg) as zf:
                info = zf.getinfo(entry)
                if info.file_size > max_mb * 2**20:
                    notes.append(f"{name} larger than {max_mb:.0f} MB - skipped")
                    return []
                binf = work / name
                with zf.open(info) as src, open(binf, "wb") as dst:
                    shutil.copyfileobj(src, dst)
            (work / "home").mkdir()
            (work / "proj").mkdir()
            env = dict(os.environ, HOME=str(work / "home"), XDG_CONFIG_HOME=str(work / "home" / ".config"),
                       XDG_CACHE_HOME=str(work / "home" / ".cache"))
            cmd = [str(ghidra / "support" / "analyzeHeadless"), str(work / "proj"), "scan", "-import", str(binf),
                   "-scriptPath", str(SCRIPT_DIR), "-postScript", "SecScanNative.java", str(outdir), "200",
                   "-deleteProject", "-analysisTimeoutPerFile", str(per_file),
                   "-max-cpu", str(self.cfg.get("max_cpu", max(1, min(4, os.cpu_count() or 2))))]
            t0 = time.time()
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=per_file + 300, env=env,
                                   stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                notes.append(f"{name}: Ghidra timed out")
                return []
            res = outdir / "findings.jsonl"
            if not res.is_file():
                txt = r.stdout + r.stderr
                why = "not a supported binary" if "Import failed" in txt else \
                    ([l.strip() for l in txt.splitlines() if "ERROR" in l][-1:] or ["no output"])[0][:120]
                notes.append(f"{name}: Ghidra could not analyse it ({why})")
                return []
            logger.info(f"Ghidra: {name} analysed in {time.time() - t0:.0f}s")
            return self._findings(res, outdir, name)
        except (OSError, KeyError, zipfile.BadZipFile) as e:
            notes.append(f"{name}: {e}")
            return []
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _findings(self, res: Path, outdir: Path, binary: str) -> List[Dict]:
        out = []
        for line in res.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                f = json.loads(line)
            except ValueError:
                continue
            rule = f.get("rule", "")
            meta = self.meta.get(rule) or {}
            sev, cwe, title = RULE_META.get(rule, ("MEDIUM", "Unknown", rule))
            if meta.get("enabled") is False:
                continue
            cfile = outdir / f.get("c_file", "")
            out.append({
                "tool": TOOL, "rule_id": f"{TOOL}.{rule}", "vulnerability_name": meta.get("title") or title,
                "severity": str(meta.get("severity") or sev).upper(), "confidence": "HIGH",
                "relative_path": self._rel(cfile), "absolute_path": str(cfile.resolve()), "line": int(f.get("line") or 0),
                "column": 0, "language": "c",
                "message": (f"{binary}: function {f.get('caller')} calls {f.get('callee')}() at {f.get('address')}: "
                            f"{f.get('code', '')}. " + str(meta.get("fix") or "")).strip(),
                "cwe": str(meta.get("cwe") or cwe), "owasp": str(meta.get("owasp") or "MASVS-CODE-4"),
                "lane": "code", "evidence": f.get("code", "")[:300],
            })
        return out
