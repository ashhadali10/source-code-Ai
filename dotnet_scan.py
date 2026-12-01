""".NET assemblies (.dll / .exe) found in an archive: decompiled code, library versions, strings.

For each managed assembly the scanner writes plain files next to it (folder `_dotnet/`) that the normal scanners
already understand:

  <name>.src/**.cs     own-code assemblies are decompiled to C# with ILSpy (tools/ilspy/ilspycmd, MIT). Semgrep
                       scans them with the C# rules (SQL injection, weak crypto, command execution ...).
  <name>.deps.json     the assembly itself ("Name/Version" from its version resource) and the assemblies it
                       references, in the format of a .NET app's deps.json. Trivy reports known CVEs for them.
  <name>.strings.txt   only when the assembly could not be decompiled: every string literal of the code
                       (connection strings, passwords, URLs), scanned by the text rules.

Well-known libraries (System.*, Microsoft.*, Newtonsoft.Json, log4net ...) are not decompiled - their CVEs come
from the version check. Native (non-.NET) DLLs are skipped. Needs the `dnfile` package (bundled).
"""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent
MAX_STRINGS = 20000
MAX_STRING_LEN = 300
# framework / runtime references: not NuGet packages, or version numbers that do not identify a package
_SKIP_REF_PREFIXES = ("mscorlib", "netstandard", "System.Private.", "Microsoft.Win32", "WindowsBase",
                      "PresentationCore", "PresentationFramework", "Accessibility", "Windows.")
_FRAMEWORK_VERSIONS = {"0.0.0", "4.0.0"}      # 4.0.0.0 is the .NET Framework facade version, not a NuGet version
# third-party / platform code: never decompiled (their findings are not the project's own code)
LIBRARY_PREFIXES = (
    "system", "microsoft", "mscorlib", "netstandard", "windowsbase", "presentation", "newtonsoft", "nlog",
    "log4net", "serilog", "entityframework", "automapper", "autofac", "castle.", "nunit", "xunit", "moq",
    "dapper", "npgsql", "mysql", "oracle", "mongodb", "stackexchange", "restsharp", "polly", "fluentvalidation",
    "swashbuckle", "nswag", "hangfire", "quartz", "ninject", "unity.", "antlr", "icsharpcode", "bouncycastle",
    "itextsharp", "itext", "epplus", "closedxml", "documentformat", "npoi", "google.", "grpc", "aws", "azure",
    "ibm.", "amqmdnet", "amqmdnetstd", "devexpress", "telerik", "infragistics", "syncfusion", "crystaldecisions",
    "humanizer", "mediatr", "masstransit", "rabbitmq", "confluent", "elasticsearch", "nest", "sqlite", "e_sqlite",
    "identitymodel", "identityserver", "owin", "webgrease", "webactivator", "elmah", "glimpse", "protobuf",
    "messagepack", "yamldotnet", "csvhelper", "htmlagilitypack", "anglesharp", "markdig", "jetbrains", "mono.",
    "vjslib", "interop.", "axinterop.", "stdole", "office", "adodb", "msdatasrc",
)

_PYLIB = APP_DIR / "tools" / "pylib"           # dnfile + pefile shipped with the scanner (pure Python)
if _PYLIB.is_dir() and str(_PYLIB) not in sys.path:
    sys.path.append(str(_PYLIB))
try:
    import dnfile                              # noqa: F401
    logging.getLogger("dnfile").setLevel(logging.CRITICAL)     # its decode warnings are noise for us
    HAVE_DNFILE = True
except ImportError:                            # pragma: no cover - only when the package is missing
    HAVE_DNFILE = False


def find_ilspy(cfg: Optional[Dict] = None) -> Optional[str]:
    exe = "ilspycmd.exe" if os.name == "nt" else "ilspycmd"
    for c in ((cfg or {}).get("ilspy"), APP_DIR / "tools" / "ilspy" / exe, shutil.which("ilspycmd")):
        if c and Path(c).is_file():
            return str(c)
    return None


def is_library_name(name: str) -> bool:
    return name.lower().startswith(LIBRARY_PREFIXES)


def _user_strings(pe) -> List[str]:
    heap = pe.net.user_strings
    out: List[str] = []
    seen = set()
    offset = 1
    while len(out) < MAX_STRINGS:
        try:
            item = heap.get(offset)
        except (IndexError, ValueError, TypeError):
            break
        if item is None or not item.raw_size:
            break
        text = str(item.value or "").strip()
        if len(text) >= 4 and text not in seen:
            seen.add(text)
            out.append(text[:MAX_STRING_LEN])
        offset += item.raw_size
    return out


def _assembly_refs(pe) -> Dict[str, str]:
    refs: Dict[str, str] = {}
    try:
        rows = list(pe.net.mdtables.AssemblyRef or [])
    except Exception:
        return refs
    for r in rows:
        name = str(r.Name or "").strip()
        if not name or name.startswith(_SKIP_REF_PREFIXES):
            continue
        version = f"{int(r.MajorVersion)}.{int(r.MinorVersion)}.{int(r.BuildNumber)}"
        if version in _FRAMEWORK_VERSIONS:
            continue
        refs[name] = version
    return refs


def _version_resource(pe) -> Dict[str, str]:
    """ProductName / ProductVersion / FileVersion from the PE version resource."""
    out: Dict[str, str] = {}
    try:
        for info in getattr(pe, "FileInfo", None) or []:
            for entry in info:
                for table in getattr(entry, "StringTable", None) or []:
                    for k, v in table.entries.items():
                        out[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace").strip()
    except Exception:
        pass
    return out


def _package_version(text: str) -> str:
    """'13.0.3+0a2e29...' -> '13.0.3';  '2.0.12.0' -> '2.0.12';  '8.0.0-rc.1' -> '8.0.0-rc.1'."""
    m = re.match(r"\s*(\d+\.\d+(?:\.\d+)?)(?:\.\d+)?(-[0-9A-Za-z.]+)?", text or "")
    if not m:
        return ""
    version = m.group(1) if m.group(1).count(".") == 2 else m.group(1) + ".0"
    return version + (m.group(2) or "")


def _identity(pe) -> Tuple[str, str, bool]:
    """(real assembly name, package-style version, is a .NET Framework / runtime file).
    The name comes from the assembly itself, not from the file name (a renamed System.dll is still System)."""
    try:
        row = list(pe.net.mdtables.Assembly or [])[0]
        name = str(row.Name or "").strip()
        asm_version = f"{int(row.MajorVersion)}.{int(row.MinorVersion)}.{int(row.BuildNumber)}"
    except Exception:
        return "", "", False
    res = _version_resource(pe)
    if "NET Framework" in res.get("ProductName", "") or name.startswith(_SKIP_REF_PREFIXES):
        return name, "", True
    version = _package_version(res.get("ProductVersion", "")) or _package_version(res.get("FileVersion", ""))
    if not version or version.startswith("0.0.0"):
        version = asm_version
    return name, version, False


def inspect_assembly(path: Path) -> Optional[Dict]:
    """{'name', 'version', 'strings', 'refs'} for a .NET assembly, None when the file is not one."""
    if not HAVE_DNFILE:
        return None
    try:
        pe = dnfile.dnPE(str(path))
    except Exception:
        return None
    try:
        if pe.net is None or pe.net.mdtables is None:
            return None
        name, version, framework = _identity(pe)
        return {"name": name, "version": version, "framework": framework,
                "strings": _user_strings(pe), "refs": _assembly_refs(pe)}
    except Exception as e:
        logger.info(f"  .NET assembly could not be read fully ({path.name}: {e})")
        return None
    finally:
        try:
            pe.close()
        except Exception:
            pass


def decompile(assembly: Path, out_dir: Path, ilspy: str, timeout: int = 300) -> bool:
    """ILSpy: assembly -> C# project in out_dir. True when at least one .cs file was written."""
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1",        # no ICU needed on the server
               DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(out_dir.parent / ".ilspy_runtime"))
    cmd = [ilspy, "-p", "-o", str(out_dir), "-r", str(assembly.parent), str(assembly)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env=env, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        logger.warning(f"  ILSpy timed out on {assembly.name} after {timeout}s")
        return False
    except OSError as e:
        logger.warning(f"  ILSpy could not start ({e})")
        return False
    for junk in list(out_dir.rglob("*.csproj")) + list(out_dir.rglob("AssemblyInfo.cs")):
        junk.unlink(missing_ok=True)               # not code; a .csproj would also confuse the dependency scan
    shutil.rmtree(out_dir.parent / ".ilspy_runtime", ignore_errors=True)
    ok = any(out_dir.rglob("*.cs"))
    if not ok:
        logger.info(f"  ILSpy gave no code for {assembly.name}: {(r.stderr or r.stdout).strip()[:200]}")
        shutil.rmtree(out_dir, ignore_errors=True)
    return ok


def write_artifacts(assembly: Path, out_dir: Path, cfg: Optional[Dict] = None) -> Optional[str]:
    """Writes the files described at the top into out_dir.
    Returns None (not a .NET assembly), 'decompiled', 'strings' (own code, not decompiled) or 'library'."""
    cfg = cfg or {}
    if not HAVE_DNFILE:
        logger.warning("dnfile is not installed - .NET assemblies (.dll) are not analysed")
        return None
    info = inspect_assembly(assembly)
    if info is None:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    base = assembly.name
    libs = dict(info["refs"])
    if info["name"] and info["version"]:
        libs[info["name"]] = info["version"]
    deps = {"runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"},
            "libraries": {f"{n}/{v}": {"type": "package"} for n, v in sorted(libs.items())}}
    (out_dir / f"{base}.deps.json").write_text(json.dumps(deps, indent=1), encoding="utf-8")

    own = tuple(str(p).lower() for p in (cfg.get("own_prefixes") or []))
    name = info["name"] or assembly.stem
    if info["framework"] or (is_library_name(name) and not (own and name.lower().startswith(own))):
        return "library"
    max_mb = float(cfg.get("max_dll_mb", 30))
    ilspy = find_ilspy(cfg)
    if ilspy and cfg.get("decompile", True) and assembly.stat().st_size <= max_mb * 1024 * 1024:
        if decompile(assembly, out_dir / f"{base}.src", ilspy, int(cfg.get("timeout", 300))):
            return "decompiled"
    (out_dir / f"{base}.strings.txt").write_text("\n".join(info["strings"]) + "\n", encoding="utf-8",
                                                  errors="replace")
    return "strings"
