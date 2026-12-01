"""Opens Android (.apk .aab .xapk .apks) and iOS (.ipa) packages so the normal scanners can read them.

Android (.apk):
  * apktool  -> readable AndroidManifest.xml, res/ (strings.xml, network_security_config.xml), assets/, lib/
  * jadx     -> Java source of the app's OWN code in sources/ (Semgrep + Gitleaks run on it). Code of well-known
               libraries (androidx, kotlin, okhttp, Google, Firebase ...) is removed: it is checked by version
               (SCA), not by code rules - that is where most false positives of mobile scanners come from.
  * META-INF/*.version + pom.properties -> gradle.lockfile with the exact library versions (Trivy -> CVEs)
  * APK signing block -> v1 / v2 / v3 schemes, debug certificate
iOS (.ipa):
  * all .plist files rewritten as readable XML (Info.plist, embedded.mobileprovision -> .plist)
  * main executable: Mach-O header / imports (PIE, stack canary, ARC), printable strings -> <exe>.strings.txt
  * Frameworks/*.framework versions -> Podfile.lock (Trivy) and the library list
Everything found is described in mobile_app.json at the top of the output folder; engines/mobile_review.py turns
it (plus the manifest / plist content) into findings.
"""

import json
import logging
import os
import plistlib
import re
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent
ANDROID_EXTS = (".apk", ".aab")
SPLIT_EXTS = (".xapk", ".apks")            # zip of several apks: opened like a zip, the apks inside are prepared
IOS_EXTS = (".ipa",)
MOBILE_EXTS = ANDROID_EXTS + IOS_EXTS
FACTS = "mobile_app.json"

# Library code that is reported by version (SCA), not scanned with code rules. Package path prefixes.
LIBRARY_PREFIXES = tuple(p.replace(".", "/") + "/" for p in """
android androidx kotlin kotlinx java javax dalvik sun junit org.junit org.hamcrest org.mockito org.intellij org.jetbrains
com.google com.android okhttp3 okio retrofit2 com.squareup io.reactivex rx org.reactivestreams org.apache org.json
org.slf4j ch.qos org.bouncycastle org.spongycastle org.conscrypt com.fasterxml com.facebook com.bumptech coil io.coil
dagger hilt_aggregated_deps butterknife com.jakewharton timber org.greenrobot de.greenrobot io.realm net.sqlcipher
com.airbnb com.github com.crashlytics io.fabric com.firebase com.journeyapps com.microsoft com.amazon com.amazonaws
io.flutter io.grpc io.opencensus io.perfmark com.huawei com.hihonor com.samsung com.appsflyer com.adjust com.onesignal
io.sentry com.newrelic com.scottyab org.joda org.threeten com.nimbusds io.jsonwebtoken org.kxml2 org.xmlpull
com.caverock com.getkeepsafe com.tencent com.alipay com.baidu com.datatheorem com.salesforce com.braintreepayments
com.stripe com.paypal com.mixpanel com.segment com.clevertap com.moengage com.webengage com.instabug com.uxcam
io.branch com.yalantis com.theartofdev com.daimajia me.relex de.hdodenhof com.makeramen com.mikhaellopez
com.afollestad com.karumi com.zhihu com.wang com.github.bumptech org.webrtc io.agora us.zoom net.zetetic
com.otaliastudios com.nostra13 com.loopj cz.msebera org.chromium com.reactnativecommunity com.swmansion com.th3rdwave
com.horcrux com.oblador com.BV com.dylanvann com.learnium com.rnfs com.imagepicker io.invertase versioned
kotlin_metadata org.koin io.ktor org.kodein com.esotericsoftware org.objenesis net.bytebuddy javassist
com.journeyapps.barcodescanner com.google.zxing com.mapbox com.here org.osmdroid com.pusher io.socket org.eclipse
""".split())

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def is_mobile(name: str) -> bool:
    return name.lower().endswith(MOBILE_EXTS)


# ───────────────────────────── tools ─────────────────────────────

def _java(cfg: Dict) -> Optional[str]:
    from jar_decompiler import find_java
    return find_java(cfg)


def find_jadx(cfg: Dict) -> Optional[Path]:
    for c in (cfg.get("jadx"), *sorted((APP_DIR / "tools" / "jadx").glob("jadx-*-all.jar"), reverse=True)):
        if c and Path(c).is_file():
            return Path(c)
    return None


def find_apktool(cfg: Dict) -> Optional[Path]:
    for c in (cfg.get("apktool"), APP_DIR / "tools" / "apktool.jar"):
        if c and Path(c).is_file():
            return Path(c)
    return None


def _java_home_args(home: Path) -> Tuple[List[str], Dict[str, str]]:
    """apktool (framework files) and jadx (config / cache) write below the user's home. A service user, a read-only
    home or a sandbox makes them fail, so both get their own writable home inside the scan cache."""
    home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"), XDG_CACHE_HOME=str(home / ".cache"),
               XDG_DATA_HOME=str(home / ".local" / "share"), JADX_CONFIG_DIR=str(home / "jadx-config"),
               JADX_CACHE_DIR=str(home / "jadx-cache"))
    return [f"-Duser.home={home}", f"-Djava.io.tmpdir={home}"], env


def _run(cmd: List[str], timeout: int, env: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           encoding="utf-8", errors="replace", env=env)
        return r.returncode, (r.stderr or "") + (r.stdout or "")
    except subprocess.TimeoutExpired:
        return -9, f"timed out after {timeout}s"
    except OSError as e:
        return -1, str(e)


# ───────────────────────────── shared helpers ─────────────────────────────

def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path, members=None, max_bytes: int = 6 << 30) -> int:
    """Extracts without path escapes or symlinks. Returns the number of files."""
    dest = dest.resolve()
    n = total = 0
    for info in (members or zf.infolist()):
        if info.is_dir():
            continue
        if (info.external_attr >> 16) & 0o170000 == 0o120000:       # symlink entry
            continue
        target = (dest / info.filename).resolve()
        if not str(target).startswith(str(dest) + os.sep):
            continue
        total += info.file_size
        if total > max_bytes:
            raise OSError("unpacked size is over the limit (possible zip bomb)")
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
        n += 1
    return n


def _write_facts(dest: Path, facts: Dict) -> None:
    (dest / FACTS).write_text(json.dumps(facts, indent=2, default=str), encoding="utf-8")


# ───────────────────────────── Android ─────────────────────────────

APK_SIG_MAGIC = b"APK Sig Block 42"
SIG_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def apk_signing(apk: Path) -> Dict:
    """Signature schemes present and whether the certificate is the Android debug certificate."""
    out = {"v1": False, "v2": False, "v3": False, "debug_cert": False, "cert_files": []}
    try:
        with zipfile.ZipFile(apk) as zf:
            for n in zf.namelist():
                if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I):
                    out["v1"] = True
                    out["cert_files"].append(n)
                    if b"Android Debug" in zf.read(n):
                        out["debug_cert"] = True
    except (OSError, zipfile.BadZipFile):
        return out
    try:
        with open(apk, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 65557))
            tail = f.read()
            eocd = tail.rfind(b"PK\x05\x06")
            if eocd < 0:
                return out
            cd_off = struct.unpack("<I", tail[eocd + 16:eocd + 20])[0]
            if cd_off < 32:
                return out
            f.seek(cd_off - 24)
            blk_size, magic = struct.unpack("<Q", f.read(8))[0], f.read(16)
            if magic != APK_SIG_MAGIC or blk_size > cd_off:
                return out
            f.seek(cd_off - blk_size - 8)
            block = f.read(blk_size + 8)
        pos, end = 8, len(block) - 24
        while pos + 12 <= end:
            ln = struct.unpack("<Q", block[pos:pos + 8])[0]
            pid = struct.unpack("<I", block[pos + 8:pos + 12])[0]
            val = block[pos + 12:pos + 8 + ln]
            scheme = SIG_IDS.get(pid)
            if scheme:
                out["v3" if scheme.startswith("v3") else "v2"] = True
                if b"Android Debug" in val:
                    out["debug_cert"] = True
            pos += 8 + ln
    except (OSError, struct.error):
        pass
    return out


def apk_libraries(apk: Path) -> List[Dict]:
    """Exact library versions that Gradle writes into the APK (androidx, Google Play services, Firebase, kotlinx
    coroutines ...: META-INF/<group>_<artifact>.version) and Maven pom.properties when present."""
    libs: Dict[str, Dict] = {}
    try:
        with zipfile.ZipFile(apk) as zf:
            for n in zf.namelist():
                m = re.match(r"META-INF/([A-Za-z0-9.\-]+)_([A-Za-z0-9.\-_]+)\.version$", n)
                if m:
                    ver = zf.read(n).decode("utf-8", "ignore").strip().splitlines()[0:1]
                    ver = ver[0].strip() if ver else ""
                    if re.match(r"^\d+(\.\d+)*([.-][A-Za-z0-9.]+)?$", ver) and not ver.startswith("task"):
                        g, a = m.group(1), m.group(2)
                        libs[f"{g}:{a}"] = {"group": g, "artifact": a, "version": ver, "source": n}
                elif re.match(r"META-INF/maven/[^/]+/[^/]+/pom\.properties$", n):
                    props = dict(re.findall(r"^(\w+)=(.*)$", zf.read(n).decode("utf-8", "ignore"), re.M))
                    if props.get("groupId") and props.get("artifactId") and props.get("version"):
                        k = f"{props['groupId']}:{props['artifactId']}"
                        libs[k] = {"group": props["groupId"], "artifact": props["artifactId"],
                                   "version": props["version"].strip(), "source": n}
    except (OSError, zipfile.BadZipFile, KeyError):
        pass
    return sorted(libs.values(), key=lambda x: (x["group"], x["artifact"]))


def _code_libraries(src: Path) -> List[Dict]:
    """Versions that only the code reveals (no .version file): OkHttp and a few others keep a version constant."""
    found: Dict[str, Dict] = {}
    probes = [
        ("okhttp3/internal/Version.java", r'"okhttp/(\d+\.\d+\.\d+)"', "com.squareup.okhttp3", "okhttp"),
        ("okhttp3/OkHttp.java", r'VERSION\s*=\s*"(\d+\.\d+\.\d+)"', "com.squareup.okhttp3", "okhttp"),
        ("com/squareup/okhttp/internal/Version.java", r'"okhttp/(\d+\.\d+\.\d+)"', "com.squareup.okhttp", "okhttp"),
    ]
    for rel, rx, g, a in probes:
        p = src / rel
        if p.is_file():
            m = re.search(rx, p.read_text(encoding="utf-8", errors="ignore"))
            if m:
                found[f"{g}:{a}"] = {"group": g, "artifact": a, "version": m.group(1), "source": rel}
    return list(found.values())


def _own_prefixes(package: str) -> Tuple[str, ...]:
    parts = [p for p in package.split(".") if p]
    return ("/".join(parts[:2]) + "/",) if len(parts) >= 2 else ()


def _prune_library_code(src: Path, package: str) -> Tuple[int, int]:
    """Deletes decompiled library packages; keeps the app's own package and anything not on the list.
    Returns (kept files, removed files)."""
    own = _own_prefixes(package)
    kept = removed = 0
    for p in sorted(src.rglob("*.java")):
        rel = p.relative_to(src).as_posix()
        if own and rel.startswith(own):
            kept += 1
            continue
        name = rel.rsplit("/", 1)[-1]
        if rel.startswith(LIBRARY_PREFIXES) or name in ("R.java", "BuildConfig.java") or name.startswith("R$"):
            p.unlink()
            removed += 1
        else:
            kept += 1
    for d in sorted((x for x in src.rglob("*") if x.is_dir()), key=lambda x: len(x.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    return kept, removed


def _apk_manifest_facts(dest: Path) -> Dict:
    facts: Dict = {}
    yml = dest / "apktool.yml"
    if yml.is_file():
        txt = yml.read_text(encoding="utf-8", errors="ignore")
        for key, rx in (("min_sdk", r"minSdkVersion:\s*'?(\d+)"), ("target_sdk", r"targetSdkVersion:\s*'?(\d+)"),
                        ("version_name", r"versionName:\s*'?([^'\n]+)"), ("version_code", r"versionCode:\s*'?(\d+)")):
            m = re.search(rx, txt)
            if m:
                facts[key] = m.group(1).strip()
    man = dest / "AndroidManifest.xml"
    if man.is_file():
        head = man.read_text(encoding="utf-8", errors="ignore")[:4000]
        m = re.search(r'\bpackage="([^"]+)"', head)
        if m:
            facts["package"] = m.group(1)
        for key, rx in (("min_sdk", r'android:minSdkVersion="(\d+)"'), ("target_sdk", r'android:targetSdkVersion="(\d+)"')):
            m = re.search(rx, man.read_text(encoding="utf-8", errors="ignore"))
            if m and key not in facts:
                facts[key] = m.group(1)
    return facts


def _frameworks_android(apk: Path) -> List[str]:
    try:
        names = zipfile.ZipFile(apk).namelist()
    except (OSError, zipfile.BadZipFile):
        return []
    s = "\n".join(names)
    kinds = []
    if "libflutter.so" in s:
        kinds.append("Flutter (Dart code is compiled to native libapp.so - not decompiled)")
    if "libreactnativejni.so" in s or "assets/index.android.bundle" in s:
        kinds.append("React Native (JavaScript bundle in assets/index.android.bundle)")
    if "assemblies/" in s or "libmonodroid.so" in s:
        kinds.append("Xamarin / .NET MAUI (.NET assemblies)")
    if "assets/www/cordova.js" in s or "assets/public/cordova.js" in s:
        kinds.append("Cordova / Ionic (web code in assets/www)")
    if "libunity.so" in s:
        kinds.append("Unity")
    return kinds


def prepare_android(apk: Path, dest: Path, cfg: Optional[Dict] = None) -> Tuple[bool, str]:
    cfg = cfg or {}
    java = _java(cfg)
    apktool, jadx = find_apktool(cfg), find_jadx(cfg)
    timeout = int(cfg.get("decompile_timeout", 1200))
    dest.mkdir(parents=True, exist_ok=True)
    notes: List[str] = []
    facts: Dict = {"platform": "android", "file": apk.name, "size_mb": round(apk.stat().st_size / 2**20, 1)}
    is_aab = apk.name.lower().endswith(".aab")

    # 1. resources + manifest (apktool). .aab: manifest is protobuf -> only jadx (manifest checks need the .apk)
    if not java:
        return False, "no Java runtime (tools/jre) - cannot decompile the app"
    jhome = dest / "_javahome"
    jargs, jenv = _java_home_args(jhome)
    if apktool and not is_aab:
        rc, out = _run([java, "-Xmx2g", *jargs, "-jar", str(apktool), "d", "-f", "-s", "-p", str(jhome / "apktool-framework"),
                        "-o", str(dest / "_apktool"), str(apk)], timeout, jenv)
        if (dest / "_apktool" / "AndroidManifest.xml").is_file():
            for item in (dest / "_apktool").iterdir():
                if item.name in ("original",) or re.match(r"classes\d*\.dex$", item.name):
                    continue
                shutil.move(str(item), str(dest / item.name))
            shutil.rmtree(dest / "_apktool", ignore_errors=True)
        else:
            notes.append(f"apktool could not decode the resources (exit {rc}): {out.strip()[-200:]}")
            shutil.rmtree(dest / "_apktool", ignore_errors=True)
    elif not apktool:
        notes.append("tools/apktool.jar is missing - manifest and resource checks skipped")
    if is_aab:
        notes.append(".aab (app bundle): manifest / signing checks need the .apk - only the code and libraries are checked")
    facts.update(_apk_manifest_facts(dest))

    # 2. own code (jadx)
    src = dest / "sources"
    if jadx:
        heap = str(cfg.get("jadx_heap", "3g"))
        threads = str(cfg.get("jadx_threads", max(1, min(4, os.cpu_count() or 2))))
        rc, out = _run([java, f"-Xmx{heap}", *jargs, "-cp", str(jadx), "jadx.cli.JadxCLI", "--no-res", "--no-debug-info",
                        "--show-bad-code", "-j", threads, "-q", "-d", str(dest / "_jadx"), str(apk)], timeout, jenv)
        jsrc = dest / "_jadx" / "sources"
        if jsrc.is_dir() and any(jsrc.rglob("*.java")):
            shutil.move(str(jsrc), str(src))
            facts["code_libraries"] = _code_libraries(src)
            kept, removed = _prune_library_code(src, facts.get("package", ""))
            facts["decompiled_files"] = kept
            facts["library_files_skipped"] = removed
            if rc not in (0, 3):
                notes.append(f"jadx finished with exit {rc}: some classes may be missing")
        else:
            notes.append(f"jadx could not decompile the app (exit {rc}): {out.strip()[-200:]}")
        shutil.rmtree(dest / "_jadx", ignore_errors=True)
    else:
        notes.append("tools/jadx is missing - app code not decompiled")
    shutil.rmtree(jhome, ignore_errors=True)

    # 3. signing, libraries, frameworks
    if not is_aab:
        facts["signing"] = apk_signing(apk)
    libs = apk_libraries(apk)
    have = {(l["group"], l["artifact"]) for l in libs}
    libs += [l for l in facts.get("code_libraries", []) if (l["group"], l["artifact"]) not in have]
    facts["libraries"] = libs
    facts.pop("code_libraries", None)
    if libs:
        lines = ["# Library versions found inside the APK (META-INF/*.version, pom.properties, code constants).",
                 "# Written by the scanner so the dependency scan (Trivy) can match them to known CVEs."]
        lines += [f"{l['group']}:{l['artifact']}:{l['version']}=releaseRuntimeClasspath" for l in libs]
        lines.append("empty=")
        (dest / "gradle.lockfile").write_text("\n".join(lines) + "\n", encoding="utf-8")
    facts["frameworks"] = _frameworks_android(apk)
    try:
        with zipfile.ZipFile(apk) as zf:
            entries = sorted(n for n in zf.namelist() if n.startswith("lib/") and n.endswith(".so"))
        facts["native_libs"] = sorted({Path(n).name for n in entries})
        facts["native_lib_entries"] = entries
    except (OSError, zipfile.BadZipFile):
        facts["native_libs"], facts["native_lib_entries"] = [], []
    facts["source"] = str(apk.resolve())                 # MobSF / Ghidra read the original package
    facts["notes"] = notes
    _write_facts(dest, facts)
    logger.info(f"{apk.name}: Android package {facts.get('package', '?')} - {facts.get('decompiled_files', 0)} own "
                f"source files decompiled ({facts.get('library_files_skipped', 0)} library files skipped), "
                f"{len(libs)} librar(ies) with exact versions")
    return True, "; ".join(notes)


# ───────────────────────────── iOS ─────────────────────────────

MH_MAGIC = {0xFEEDFACE: (False, "<"), 0xFEEDFACF: (True, "<"), 0xCEFAEDFE: (False, ">"), 0xCFFAEDFE: (True, ">")}
FAT_MAGIC = (0xCAFEBABE, 0xCAFEBABF)
MH_PIE = 0x200000
LC_SYMTAB, LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x2, 0x21, 0x2C


def macho_info(path: Path) -> Dict:
    """PIE flag, encryption, imported symbols of the first (arm64 preferred) slice. {} when not Mach-O."""
    try:
        data = path.read_bytes()
    except OSError:
        return {}
    if len(data) < 32:
        return {}
    off = 0
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_be in FAT_MAGIC:
        n = struct.unpack(">I", data[4:8])[0]
        is64 = magic_be == 0xCAFEBABF
        slices = []
        for i in range(min(n, 16)):
            if is64:
                cpu, _sub, o, _s, _a, _r = struct.unpack(">iiQQII", data[8 + i * 32:8 + i * 32 + 32])
            else:
                cpu, _sub, o, _s, _a = struct.unpack(">iiIII", data[8 + i * 20:8 + i * 20 + 20])
            slices.append((cpu, o))
        if not slices:
            return {}
        off = next((o for cpu, o in slices if cpu == 0x0100000C), slices[0][1])      # CPU_TYPE_ARM64
    magic = struct.unpack("<I", data[off:off + 4])[0]
    if magic not in MH_MAGIC:
        return {}
    is64, e = MH_MAGIC[magic]
    hdr = struct.unpack(e + "IiiIIII", data[off:off + 28])
    ncmds, flags = hdr[4], hdr[6]
    p = off + (32 if is64 else 28)
    info = {"pie": bool(flags & MH_PIE), "encrypted": None, "imports": []}
    symtab = None
    for _ in range(min(ncmds, 512)):
        cmd, size = struct.unpack(e + "II", data[p:p + 8])
        if cmd == LC_SYMTAB:
            symtab = struct.unpack(e + "IIII", data[p + 8:p + 24])
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            info["encrypted"] = struct.unpack(e + "III", data[p + 8:p + 20])[2] != 0
        if size <= 0:
            break
        p += size
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        nl = 16 if is64 else 12
        strs = data[off + stroff:off + stroff + strsize]
        names = set()
        for i in range(min(nsyms, 400000)):
            b = off + symoff + i * nl
            ent = data[b:b + nl]
            if len(ent) < nl:
                break
            strx, ntype = struct.unpack(e + "IB", ent[:5])
            if ntype & 0x0E == 0 and ntype & 0x01:            # N_UNDF + N_EXT = imported symbol
                end = strs.find(b"\0", strx)
                if end > strx:
                    names.add(strs[strx:end].decode("ascii", "ignore"))
        info["imports"] = sorted(n for n in names if n in INTERESTING_IMPORTS)
        info["uses_objc"] = any(n.startswith("_objc_") for n in names)
        info["has_stack_canary"] = "___stack_chk_guard" in names or "___stack_chk_fail" in names
        info["has_arc"] = "_objc_release" in names or "_objc_autoreleaseReturnValue" in names
        info["symbols_read"] = True
    return info


INTERESTING_IMPORTS = {"___stack_chk_guard", "___stack_chk_fail", "_objc_release", "_objc_autoreleaseReturnValue",
                       "_ptrace", "_dlopen", "_system", "_gets", "_strcpy", "_sprintf", "_vsprintf"}


def _strings_dump(binary: Path, out: Path, min_len: int = 8, max_len: int = 300) -> int:
    try:
        data = binary.read_bytes()
    except OSError:
        return 0
    found = re.findall(rb"[\x20-\x7e]{%d,%d}" % (min_len, max_len), data)
    seen, lines = set(), []
    for s in found:
        if s not in seen:
            seen.add(s)
            lines.append(s.decode("ascii"))
    out.write_text("\n".join(lines), encoding="utf-8")
    return len(lines)


def _plist_to_xml(p: Path) -> Optional[Dict]:
    try:
        raw = p.read_bytes()
        obj = plistlib.loads(raw)
    except Exception:
        return None
    if raw.startswith(b"bplist"):
        try:
            p.write_bytes(plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=False))
        except Exception:
            pass
    return obj if isinstance(obj, dict) else None


def _mobileprovision(p: Path) -> Optional[Dict]:
    data = p.read_bytes()
    a, b = data.find(b"<?xml"), data.find(b"</plist>")
    if a < 0 or b < 0:
        return None
    xml = data[a:b + 8]
    (p.parent / (p.name + ".plist")).write_bytes(xml)
    try:
        return plistlib.loads(xml)
    except Exception:
        return None


def prepare_ios(ipa: Path, dest: Path, cfg: Optional[Dict] = None) -> Tuple[bool, str]:
    dest.mkdir(parents=True, exist_ok=True)
    notes: List[str] = []
    try:
        with zipfile.ZipFile(ipa) as zf:
            _safe_extract_zip(zf, dest)
    except (OSError, zipfile.BadZipFile) as e:
        return False, f"not a readable .ipa ({e})"
    apps = sorted(dest.glob("Payload/*.app"))
    if not apps:
        return False, "no Payload/*.app inside the .ipa"
    app = apps[0]
    facts: Dict = {"platform": "ios", "file": ipa.name, "size_mb": round(ipa.stat().st_size / 2**20, 1),
                   "app_dir": app.relative_to(dest).as_posix(), "source": str(ipa.resolve())}
    for p in dest.rglob("*.plist"):
        _plist_to_xml(p)
    info = {}
    if (app / "Info.plist").is_file():
        info = plistlib.loads((app / "Info.plist").read_bytes()) if (app / "Info.plist").stat().st_size else {}
    facts.update({"bundle_id": info.get("CFBundleIdentifier", ""), "version_name": info.get("CFBundleShortVersionString", ""),
                  "min_os": info.get("MinimumOSVersion", ""), "executable": info.get("CFBundleExecutable", "")})
    prov = app / "embedded.mobileprovision"
    if prov.is_file():
        mp = _mobileprovision(prov) or {}
        ent = mp.get("Entitlements") or {}
        facts["provision"] = {"name": mp.get("Name", ""), "team": (mp.get("TeamName") or ""),
                              "get_task_allow": bool(ent.get("get-task-allow")),
                              "expires": str(mp.get("ExpirationDate", "")),
                              "provisioned_devices": len(mp.get("ProvisionedDevices") or [])}
    exe = app / facts["executable"] if facts["executable"] else None
    if exe is not None:
        facts["executable_entry"] = exe.relative_to(dest).as_posix()          # path inside the .ipa (Ghidra)
    if exe and exe.is_file():
        facts["binary"] = macho_info(exe)
        n = _strings_dump(exe, app / (exe.name + ".strings.txt"))
        facts["binary"]["strings_file"] = (app / (exe.name + ".strings.txt")).relative_to(dest).as_posix() if n else ""
    else:
        notes.append("main executable not found - binary checks skipped")
    frameworks = []
    for fw in sorted((app / "Frameworks").glob("*.framework")) if (app / "Frameworks").is_dir() else []:
        fi = fw / "Info.plist"
        d = {}
        if fi.is_file():
            try:
                d = plistlib.loads(fi.read_bytes())
            except Exception:
                d = {}
        frameworks.append({"name": fw.stem, "bundle_id": d.get("CFBundleIdentifier", ""),
                           "version": d.get("CFBundleShortVersionString", "")})
    facts["frameworks"] = frameworks
    pods = [(f["bundle_id"].split("org.cocoapods.", 1)[1], f["version"]) for f in frameworks
            if f["bundle_id"].startswith("org.cocoapods.") and re.match(r"^\d+(\.\d+)*$", f["version"] or "")]
    if pods:
        body = "PODS:\n" + "".join(f"  - {n} ({v})\n" for n, v in pods) + "\nCOCOAPODS: 1.15.2\n"
        (dest / "Podfile.lock").write_text(body, encoding="utf-8")
    facts["libraries"] = [{"group": "cocoapods", "artifact": n, "version": v} for n, v in pods]
    # executables / dylibs are not source: remove so other scanners do not read binaries
    for p in app.rglob("*"):
        if p.is_file() and p.suffix.lower() in ("", ".dylib") and p != exe and not p.name.endswith(".txt") \
                and p.stat().st_size > 1 << 20:
            try:
                if p.read_bytes()[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"):
                    p.unlink()
            except OSError:
                pass
    if exe and exe.is_file():
        exe.unlink()
    notes.append("iOS app code is compiled (Swift / Objective-C): it is checked through the binary, the plists, "
                 "strings and libraries - there is no source to decompile")
    facts["notes"] = notes
    _write_facts(dest, facts)
    logger.info(f"{ipa.name}: iOS app {facts['bundle_id'] or '?'} {facts['version_name']} - {len(frameworks)} "
                f"framework(s), binary {'read' if facts.get('binary') else 'not found'}")
    return True, ""


def prepare(pkg: Path, dest: Path, cfg: Optional[Dict] = None) -> Tuple[bool, str]:
    low = pkg.name.lower()
    if low.endswith(ANDROID_EXTS):
        return prepare_android(pkg, dest, cfg)
    if low.endswith(IOS_EXTS):
        return prepare_ios(pkg, dest, cfg)
    return False, "not a mobile package"
