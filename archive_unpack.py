"""Opens a .zip / .rar / .7z / .tar(.gz|.bz2|.xz) given as the scan target, so the scanners see its files.

  * extraction: bundled 7-Zip (tools/7z/7z, reads zip, rar, rar5, 7z, tar, ...). Without it, zip and tar are
    read with Python's own modules (rar and 7z then need 7z).
  * safety: no symlinks are kept, paths cannot leave the target folder, and the extraction stops at the size and
    file-count limits (zip bombs). A password-protected or broken archive is reported, the scan goes on.
  * nested archives (a .zip inside a .zip, a .rar inside a .zip ...) are opened too, 3 levels deep.
    .jar / .war / .ear / .bar are NOT unpacked here: jar_decompiler.py handles them.
  * .NET assemblies (.dll/.exe) get their strings and library versions written next to them (dotnet_scan.py).
  * results are cached in <cache>/unpacked/<sha1>; the same archive is not extracted twice.

open_archive() returns (folder to scan, notes for the report). Display paths become "<archive name>/<file>".
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import dotnet_scan

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent
UNPACK_TAG = "unpack-7z26-dotnet3-js1-mobile3"         # bump to re-extract with a new version of this code
MAX_DEPTH = 3
_COMPOUND = (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst")
_SINGLE = (".zip", ".rar", ".7z", ".tar", ".tgz", ".tbz2", ".txz", ".xapk", ".apks")
MOBILE = (".apk", ".aab", ".ipa")              # mobile_scan.py: decoded + decompiled, not just unzipped
JAR_LIKE = (".jar", ".war", ".ear", ".bar", ".appzip", ".libzip", ".shlibzip")   # jar_decompiler.py
DOTNET_EXTS = (".dll", ".exe")


def archive_stem(name: str) -> Optional[str]:
    """'Project.rar' -> 'Project', 'src.tar.gz' -> 'src'; None when the name is not a supported archive."""
    low = name.lower()
    for ext in _COMPOUND + _SINGLE + MOBILE:
        if low.endswith(ext) and len(name) > len(ext):
            return name[:-len(ext)]
    return None


def is_archive(path: Path) -> bool:
    """A supported archive, or a jar / war / ear / bar given directly as the scan target."""
    return path.is_file() and (archive_stem(path.name) is not None or path.name.lower().endswith(JAR_LIKE))


def find_7z(cfg: Dict) -> Optional[str]:
    cands = [cfg.get("sevenzip"), APP_DIR / "tools" / "7z" / "7z"]
    cands += [shutil.which(n) for n in ("7z", "7zz", "7za")]
    for c in cands:
        if c and Path(c).is_file() and os.access(c, os.X_OK):
            return str(c)
    return None


def _sha1(path: Path) -> str:
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class _Limits:
    def __init__(self, cfg: Dict):
        self.max_bytes = int(float(cfg.get("max_extract_mb", 5000)) * 1024 * 1024)
        self.max_files = int(cfg.get("max_extract_files", 200000))
        self.timeout = int(cfg.get("extract_timeout", 1800))


def _check_result(dest: Path, lim: _Limits) -> Optional[str]:
    """Removes symlinks (they could point outside the folder) and reports when the limits are exceeded."""
    total, files = 0, 0
    for root, dirs, names in os.walk(dest):
        for n in names + dirs:
            p = Path(root, n)
            if p.is_symlink():
                p.unlink()
                continue
            if p.is_file():
                files += 1
                total += p.stat().st_size
    if total > lim.max_bytes:
        return f"unpacked size {total // 2**20} MB is over the limit {lim.max_bytes // 2**20} MB (semgrep.archive)"
    if files > lim.max_files:
        return f"{files} files is over the limit {lim.max_files} (possible zip bomb)"
    return None


def _extract_7z(sz: str, archive: Path, dest: Path, lim: _Limits) -> Tuple[bool, str]:
    # -p<wrong value>: never ask for a password (there is no keyboard here); a protected archive then fails fast
    cmd = [sz, "x", "-y", "-bd", "-bso0", "-bsp0", "-aoa", "-pnot-a-password", f"-o{dest}", "--", str(archive)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=lim.timeout, stdin=subprocess.DEVNULL,
                           encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return False, f"extraction took longer than {lim.timeout}s"
    except OSError as e:
        return False, f"7-Zip could not start: {e}"
    if r.returncode in (0, 1):               # 1 = some files were warned about (e.g. a name it had to fix)
        return True, ""
    text = (r.stdout + r.stderr).lower()
    # node_modules/.bin holds symlinks such as "../acorn/bin/acorn". 7-Zip skips links that point upwards
    # ("Dangerous link path was ignored") and then exits 2 although every real file was extracted.
    # Skipping those links is what we want (they are only shortcuts), so that alone is not a failure.
    errs = [ln for ln in text.splitlines() if ln.strip().startswith("error")]
    if r.returncode == 2 and errs and all("dangerous link path" in ln for ln in errs):
        logger.info("7-Zip skipped %d symlink(s) pointing outside their folder in %s (node_modules/.bin shortcuts)",
                 len(errs), archive.name)
        return True, ""
    if "wrong password" in text or "encrypted" in text or "password" in text and r.returncode == 2:
        return False, "password-protected archive (not opened - remove the password to scan it)"
    if "cannot open" in text or "is not archive" in text or "unexpected end" in text or "headers error" in text:
        return False, "damaged or unsupported archive file (could not be read)"
    return False, f"7-Zip failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[-200:]}"


def _extract_python(archive: Path, dest: Path) -> Tuple[bool, str]:
    """zip and tar without 7-Zip. Entries that would leave the folder are refused."""
    name = archive.name.lower()
    try:
        if name.endswith(".zip"):
            with zipfile.ZipFile(archive) as zf:
                if any(zi.flag_bits & 0x1 for zi in zf.infolist()):
                    return False, "password-protected zip (not opened)"
                for zi in zf.infolist():
                    target = (dest / zi.filename).resolve()
                    if not str(target).startswith(str(dest.resolve()) + os.sep) and target != dest.resolve():
                        return False, f"unsafe path in archive: {zi.filename}"
                zf.extractall(dest)
            return True, ""
        if archive_stem(name) and (name.endswith(".tar") or name.endswith(_COMPOUND) or name.endswith((".tgz", ".txz", ".tbz2"))):
            with tarfile.open(archive) as tf:
                tf.extractall(dest, filter="data")
            return True, ""
    except (OSError, zipfile.BadZipFile, tarfile.TarError, RuntimeError, KeyError) as e:
        return False, f"could not read the archive: {e}"
    return False, "no 7-Zip found and this format needs it (rar, 7z)"


def _extract(archive: Path, dest: Path, cfg: Dict, lim: _Limits) -> Tuple[bool, str]:
    dest.mkdir(parents=True, exist_ok=True)
    if archive.name.lower().endswith(MOBILE):
        import mobile_scan
        ok, why = mobile_scan.prepare(archive, dest, cfg.get("mobile") or {})
        if ok and why:
            logger.warning(f"{archive.name}: {why}")
        return ok, why
    sz = find_7z(cfg)
    ok, why = _extract_7z(sz, archive, dest, lim) if sz else _extract_python(archive, dest)
    if ok:
        problem = _check_result(dest, lim)
        if problem:
            return False, problem
    return ok, why


def _expand_nested(folder: Path, depth: int, cfg: Dict, lim: _Limits, notes: List[str]) -> None:
    """Archives inside the extracted folder are opened next to themselves: folder/inner.zip -> folder/inner/."""
    if depth >= MAX_DEPTH:
        return
    for p in sorted(folder.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        stem = archive_stem(p.name)
        if stem is None or p.name.lower().endswith(JAR_LIKE):
            continue
        inner = p.parent / stem
        if inner.exists():
            continue
        ok, why = _extract(p, inner, cfg, lim)
        rel = p.relative_to(folder).as_posix()
        if ok:
            _expand_nested(inner, depth + 1, cfg, lim, notes)
        else:
            notes.append(f"nested archive {rel} not opened: {why}")
            shutil.rmtree(inner, ignore_errors=True)


def write_archive_map(root: Path) -> None:
    """<root>/../archive_map.json: {'docs/old_release': 'docs/old_release.zip'} for every archive that was opened
    next to itself, so reports can show 'docs/old_release.zip!/release/Zip.esql'."""
    mapping: Dict[str, str] = {}
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink() and archive_stem(p.name) and not p.name.lower().endswith(JAR_LIKE):
            inner = p.parent / archive_stem(p.name)
            if inner.is_dir():
                mapping[inner.relative_to(root).as_posix()] = p.relative_to(root).as_posix()
    (root.parent / "archive_map.json").write_text(json.dumps(mapping), encoding="utf-8")


def _dotnet_pass(folder: Path, cfg: Dict) -> Dict[str, int]:
    stats = {"decompiled": 0, "strings": 0, "library": 0}
    for p in sorted(folder.rglob("*")):
        if p.is_file() and p.suffix.lower() in DOTNET_EXTS and not p.is_symlink():
            if "_dotnet" in p.parts:
                continue
            kind = dotnet_scan.write_artifacts(p, p.parent / "_dotnet", cfg)
            if kind:
                stats[kind] += 1
    return stats


# JavaScript libraries copied into a project (no package.json): name + version from the file name or its banner.
_JS_NAMES = ("jquery-ui", "jquery-migrate", "jquery", "bootstrap", "angular", "lodash", "moment", "vue",
             "handlebars", "underscore", "knockout", "axios", "react-dom", "react", "d3", "backbone", "dompurify")
_JS_FILE_RE = re.compile(r"^(%s)[-._@]v?(\d+\.\d+\.\d+)(?:[-.](?:min|slim|bundle|esm|umd|prod|production|development))*"
                         r"\.js$" % "|".join(re.escape(n) for n in _JS_NAMES), re.I)
_JS_BANNERS = (
    ("jquery-ui", re.compile(r"jQuery UI(?: Core)? -? ?v?(\d+\.\d+\.\d+)")),
    ("jquery-migrate", re.compile(r"jQuery Migrate -? ?v?(\d+\.\d+\.\d+)")),
    ("jquery", re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")),
    ("bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)")),
    ("angular", re.compile(r"AngularJS v(\d+\.\d+\.\d+)")),
    ("vue", re.compile(r"Vue\.js v(\d+\.\d+\.\d+)")),
    ("handlebars", re.compile(r"[Hh]andlebars v(\d+\.\d+\.\d+)")),
    ("knockout", re.compile(r"Knockout JavaScript library v(\d+\.\d+\.\d+)")),
    ("dompurify", re.compile(r"DOMPurify (\d+\.\d+\.\d+)")),
    ("axios", re.compile(r"[Aa]xios v(\d+\.\d+\.\d+)")),
    ("moment", re.compile(r"//! moment\.js\s+//! version : (\d+\.\d+\.\d+)")),
)


def _vendored_js_pass(folder: Path) -> int:
    """Writes <folder>/_vendored_js/package-lock.json listing the copied-in JS libraries, so the dependency scan
    (Trivy) reports their known CVEs like for any npm dependency."""
    found: Dict[str, Tuple[str, str]] = {}
    for p in sorted(folder.rglob("*.js")):
        if not p.is_file() or p.is_symlink() or "node_modules" in p.parts or "_vendored_js" in p.parts:
            continue
        name = version = ""
        m = _JS_FILE_RE.match(p.name)
        if m:
            name, version = m.group(1).lower(), m.group(2)
        else:
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                    head = fh.read(1200)
            except OSError:
                continue
            for lib, rx in _JS_BANNERS:
                b = rx.search(head)
                if b:
                    name, version = lib, b.group(1)
                    break
        if name:
            found.setdefault(f"{name}@{version}", (name, version))
    if not found:
        return 0
    out = folder / "_vendored_js"
    out.mkdir(exist_ok=True)
    packages = {"": {"name": "vendored-js-libraries", "version": "0.0.0"}}
    deps: Dict[str, Dict] = {}
    for _key, (name, version) in sorted(found.items()):
        if name in deps:                                   # a second version of the same library
            packages[f"node_modules/{name}-{version}/node_modules/{name}"] = {"version": version}
            continue
        deps[name] = {"version": version}
        packages[f"node_modules/{name}"] = {"version": version}
    lock = {"name": "vendored-js-libraries", "version": "0.0.0", "lockfileVersion": 2, "requires": True,
            "packages": packages, "dependencies": deps}
    (out / "package-lock.json").write_text(json.dumps(lock, indent=1), encoding="utf-8")
    return len(found)


_SKIP_COPY = ("node_modules", ".git", "__pycache__", ".scanner_cache", ".scanner_data", "reports", ".update_backups",
              ".update_tmp", ".idea", ".vs")


def _needs_staging(folder: Path, max_bytes: int) -> Tuple[bool, int, str]:
    """(folder holds .NET files / archives / copied-in JS libraries, total bytes, why not).
    Looks at file names only; stops counting when the folder is too big to copy."""
    found, total = False, 0
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in _SKIP_COPY]
        for name in files:
            low = name.lower()
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
            if low.endswith(DOTNET_EXTS) or archive_stem(name) is not None or _JS_FILE_RE.match(name):
                found = True
        if total > max_bytes:
            return found, total, f"folder is larger than {max_bytes // 2**20} MB"
    return found, total, ""


_JS_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")


def _copy_node_manifests(src: Path, dst: Path, limit: int = 60000) -> None:
    """node_modules is not copied (it can be huge), but when a project has no lock file the installed versions
    are only known from node_modules/**/package.json: those small files are copied, so the dependency scan
    (Trivy) still finds the vulnerable packages."""
    n = 0
    for cur, dirs, files in os.walk(src):
        here = Path(cur)
        if "node_modules" in dirs and "package.json" in files and not any(f in files for f in _JS_LOCKS):
            nm = here / "node_modules"
            for c2, _d2, f2 in os.walk(nm):
                if "package.json" in f2:
                    rel = Path(c2).relative_to(src)
                    (dst / rel).mkdir(parents=True, exist_ok=True)
                    try:
                        shutil.copy2(Path(c2) / "package.json", dst / rel / "package.json")
                    except OSError:
                        pass
                    n += 1
                    if n >= limit:
                        return
        dirs[:] = [d for d in dirs if d not in _SKIP_COPY]


def stage_folder(folder: Path, cache_root: Path, cfg: Optional[Dict] = None) -> Optional[Tuple[Optional[Path], List[str]]]:
    """A folder given as the scan target that holds .dll / .exe files, archives (.zip .rar ...) or copied-in JS
    libraries: the scanners cannot read those directly. The folder is copied to the cache (your folder is never
    touched), the archives in the copy are opened, the .NET assemblies decompiled, the JS libraries identified,
    and the copy is scanned. Returns (folder to scan, notes), or None when nothing needs it."""
    cfg = cfg or {}
    lim = _Limits(cfg)
    max_bytes = int(float(cfg.get("stage_max_mb", 3000)) * 1024 * 1024)
    found, _total, why = _needs_staging(folder, max_bytes)
    if not found:
        return None
    if why:
        return _too_big(folder, why)
    dest = Path(cache_root) / "unpacked" / hashlib.sha1(str(folder.resolve()).encode()).hexdigest()[:20]
    root = dest / folder.name
    shutil.rmtree(dest, ignore_errors=True)
    notes: List[str] = []
    try:
        shutil.copytree(folder, root, symlinks=True, ignore=shutil.ignore_patterns(*_SKIP_COPY))
    except (OSError, shutil.Error) as e:
        shutil.rmtree(dest, ignore_errors=True)
        return _too_big(folder, f"copy failed ({e})")
    problem = _check_result(root, lim)
    if problem:
        shutil.rmtree(dest, ignore_errors=True)
        return _too_big(folder, problem)
    _copy_node_manifests(folder, root)
    _expand_nested(root, 0, cfg, lim, notes)
    write_archive_map(root)
    dn = _dotnet_pass(root, cfg.get("dotnet") or {})
    if any(dn.values()):
        logger.info(f"folder {folder.name}: .NET assemblies - {dn['decompiled']} decompiled to C# (ILSpy), "
                    f"{dn['strings']} strings only, {dn['library']} librar(ies) (version check only)")
        if dn["strings"] and not dotnet_scan.find_ilspy(cfg.get("dotnet") or {}):
            notes.append(f"{dn['strings']} .NET assembl(y/ies) not decompiled: tools/ilspy is missing")
    js = _vendored_js_pass(root)
    if js:
        logger.info(f"folder {folder.name}: {js} copied-in JavaScript librar(ies) identified for the CVE check")
    return root, notes


def _too_big(folder: Path, why: str) -> Tuple[None, List[str]]:
    return None, [f"{folder.name}: holds .dll / archive files but they are NOT opened ({why}). "
                  f"Zip the part with those files and scan the zip instead."]


def open_archive(archive: Path, cache_root: Path, cfg: Optional[Dict] = None) -> Tuple[Path, List[str]]:
    """Extracts the archive (or reuses the earlier extraction). Raises OSError when the archive cannot be read."""
    cfg = cfg or {}
    lim = _Limits(cfg)
    sha = _sha1(archive)
    dest = Path(cache_root) / "unpacked" / sha[:20]
    stem = archive_stem(archive.name) or archive.stem
    root = dest / stem
    done, notes_file = dest / ".done", dest / "notes.txt"
    if done.is_file() and done.read_text(encoding="utf-8", errors="ignore").strip() == UNPACK_TAG and root.is_dir():
        notes = notes_file.read_text(encoding="utf-8").splitlines() if notes_file.is_file() else []
        logger.info(f"archive {archive.name}: reused the earlier extraction ({root})")
        return root, notes

    shutil.rmtree(dest, ignore_errors=True)
    root.mkdir(parents=True)
    notes: List[str] = []
    ok, why = _extract(archive, root, cfg, lim)
    if not ok:
        shutil.rmtree(dest, ignore_errors=True)
        raise OSError(f"{archive.name}: {why}")
    if archive.name.lower().endswith(JAR_LIKE):
        # the jar itself stays in the folder too: jar_decompiler.py needs the .jar file (CFR, library check)
        shutil.copy2(archive, root / archive.name)
    _expand_nested(root, 0, cfg, lim, notes)
    write_archive_map(root)
    dn = _dotnet_pass(root, cfg.get("dotnet") or {})
    if any(dn.values()):
        logger.info(f"archive {archive.name}: .NET assemblies - {dn['decompiled']} decompiled to C# (ILSpy), "
                    f"{dn['strings']} strings only, {dn['library']} librar(ies) (version check only)")
        if dn["strings"] and not dotnet_scan.find_ilspy(cfg.get("dotnet") or {}):
            notes.append(f"{dn['strings']} .NET assembl(y/ies) not decompiled: tools/ilspy is missing")
    js = _vendored_js_pass(root)
    if js:
        logger.info(f"archive {archive.name}: {js} copied-in JavaScript librar(ies) identified for the CVE check")
    done.write_text(UNPACK_TAG, encoding="utf-8")
    notes_file.write_text("\n".join(notes), encoding="utf-8")
    return root, notes
