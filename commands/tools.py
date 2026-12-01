# secscanner/commands/tools.py
"""`tools` / `doctor` - checks that the whole scanner can work, and tells you how to fix what cannot.

Every line is OK, WARN (works, but not ideal) or FAIL (a feature will not work). Exit code 1 if anything FAILs.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from resource_governor import read_gpu, read_cpu_temp, read_ram_free_mb

OK, WARN, FAIL = "✅ OK  ", "⚠️  WARN", "❌ FAIL"


def _run(cmd: List[str], timeout: int = 15) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "") + (r.stderr or "")
    except Exception:
        return ""


def _version(cmd: List[str]) -> Optional[str]:
    out = _run(cmd).strip()
    m = re.search(r"\d+\.\d+(\.\d+)?", out)
    return m.group(0) if m else (out.splitlines()[0][:40] if out else None)


def _http_json(url: str, timeout: float = 4.0) -> Optional[Dict]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def _trivy_db_age_days() -> Optional[float]:
    for base in (os.environ.get("TRIVY_CACHE_DIR"), os.path.expanduser("~/.cache/trivy")):
        if not base:
            continue
        meta = Path(base) / "db" / "metadata.json"
        if meta.exists():
            try:
                d = json.loads(meta.read_text())
                ts = d.get("DownloadedAt") or d.get("UpdatedAt")
                dt = datetime.fromisoformat(re.sub(r"\.\d+", "", str(ts)).replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - dt).total_seconds() / 86400
            except Exception:
                return None
    return None


def _norm_model(m: str) -> str:
    return m if ":" in m else m + ":latest"


def run_checks(config: Dict) -> List[Tuple[str, str, str]]:
    rows: List[Tuple[str, str, str]] = []
    add = lambda status, name, detail="": rows.append((status, name, detail))

    # ── Python & packages
    pv = sys.version_info
    add(OK if pv >= (3, 9) else FAIL, "Python", f"{pv.major}.{pv.minor}.{pv.micro}")
    for mod, why in (("yaml", "config"), ("psutil", "CPU/RAM monitoring (optional)")):
        try:
            __import__(mod)
            add(OK, f"python package {mod}")
        except ImportError:
            add(WARN if mod == "psutil" else FAIL, f"python package {mod}", f"pip install {'pyyaml' if mod == 'yaml' else mod}  ({why})")

    # ── Security tools
    for tool, cmd, needed in (("semgrep", ["semgrep", "--version"], True), ("trivy", ["trivy", "--version"], True),
                              ("gitleaks", ["gitleaks", "version"], True), ("hadolint", ["hadolint", "--version"], False)):
        if shutil.which(tool):
            add(OK, tool, _version(cmd) or "installed")
        else:
            add(FAIL if needed else WARN, tool, "not installed - its findings are skipped" + ("" if needed else " (only for Dockerfiles)"))
    if shutil.which("trivy"):
        age = _trivy_db_age_days()
        if age is None:
            add(WARN, "Trivy vulnerability DB", "age unknown (run `trivy image --download-db-only` once)")
        elif age > 7:
            add(WARN, "Trivy vulnerability DB", f"{age:.0f} days old - new CVEs are missing. Run: trivy fs --download-db-only .")
        else:
            add(OK, "Trivy vulnerability DB", f"updated {age:.1f} days ago")

    # ── Rules
    rule_total = 0
    for lang in ("java", "javascript", "vue", "csharp", "esql"):
        files = sorted((Path("rules") / lang).glob("*.yml"))
        if not files:
            add(WARN, f"rules/{lang}/", "missing (no custom rules for this language)")
            continue
        try:
            n = sum(len((yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules") or []) for f in files)
            rule_total += n
            add(OK if n else WARN, f"rules/{lang}/", f"{n} rules in {', '.join(f.name for f in files)}")
        except Exception as e:
            add(FAIL, f"rules/{lang}/", f"invalid YAML: {str(e)[:80]}")

    # ── saved Semgrep registry packs
    try:
        import time as _t
        from engines.semgrep_engine import all_default_packs, registry_pack_file
        packs = list((config.get("semgrep") or {}).get("registry_packs") or all_default_packs())
        saved = [registry_pack_file(p) for p in packs if registry_pack_file(p).is_file()]
        if saved:
            age = (_t.time() - min(f.stat().st_mtime for f in saved)) / 86400
            add(OK if len(saved) == len(packs) and age < 90 else WARN, "Semgrep registry packs",
                f"{len(saved)}/{len(packs)} saved locally, oldest {age:.0f} days"
                + ("" if age < 90 else " - run `python main.py update-rules`"))
        else:
            add(WARN, "Semgrep registry packs", "downloaded on every scan - run `python main.py update-rules` once")
    except Exception as e:
        add(WARN, "Semgrep registry packs", f"check failed: {e}")

    # ── .jar / .war / .bar scanning
    try:
        from jar_decompiler import find_java, find_cfr, trivy_cache_dir
        jcfg = (config.get("semgrep") or {}).get("jar_decompile") or {}
        java, cfr = find_java(jcfg), find_cfr(jcfg)
        add(OK if java else WARN, "Java runtime (jar decompiler)",
            java or "not found - own-code .jar classes are not decompiled (install the update package)")
        add(OK if cfr else WARN, "CFR decompiler", cfr or "tools/cfr.jar missing - own-code .jar classes are not decompiled")
        jdb = trivy_cache_dir(config) / "java-db" / "trivy-java.db"
        add(OK if jdb.is_file() else WARN, "Trivy Java DB",
            f"{jdb.stat().st_size / 1e9:.1f} GB" if jdb.is_file() else
            f"missing ({jdb.parent}) - CVEs of libraries inside .jar files are not checked")
    except Exception as e:
        add(WARN, "jar scanning", f"check failed: {e}")

    # ── archives, second decompiler, bytecode scanner, .NET decompiler
    try:
        from jar_decompiler import find_vineflower
        from archive_unpack import find_7z
        from bytecode_scan import find_lib
        import dotnet_scan
        vf, sz, sb, ils = find_vineflower({}), find_7z({}), find_lib(config.get("spotbugs") or {}), dotnet_scan.find_ilspy({})
        add(OK if sz else WARN, "7-Zip (.rar / .7z / .zip targets)", sz or "missing - only .zip / .tar / .jar can be opened")
        add(OK if vf else WARN, "Vineflower (2nd Java decompiler)", vf or "tools/vineflower.jar missing - CFR alone is used")
        add(OK if sb else WARN, "SpotBugs + FindSecBugs (Java bytecode)", str(sb) if sb else "tools/spotbugs missing - jars are not analysed at bytecode level")
        add(OK if ils else WARN, "ILSpy (.NET decompiler)", ils or "tools/ilspy missing - .dll code is not decompiled (strings only)")
        add(OK if dotnet_scan.HAVE_DNFILE else WARN, "dnfile (.NET metadata)", "installed" if dotnet_scan.HAVE_DNFILE else "python package dnfile missing - .dll files are not analysed")
    except Exception as e:
        add(WARN, "archive / decompiler tools", f"check failed: {e}")

    # ── Ollama / AI
    llm = config.get("llm") or {}
    url = str(llm.get("url", "http://localhost:11434/api/chat"))
    base = re.sub(r"/api/(chat|generate)$", "", url.rstrip("/"))
    ai_on = bool((config.get("ai_mode") or {}).get("finding_reviewer"))
    tags = _http_json(base + "/api/tags")
    if tags is None:
        add(FAIL if ai_on else WARN, "Ollama", f"not reachable at {base}. Start it: `ollama serve` (or scan with --no-ai)")
    else:
        have = {_norm_model(m.get("name", "")) for m in tags.get("models", [])}
        add(OK, "Ollama", f"reachable at {base}, {len(have)} model(s)")
        wanted = list(dict.fromkeys([llm.get("analyzer_model"), llm.get("reviewer_model")] +
                                    list(llm.get("models") or [llm.get("model")])))
        for m in [w for w in wanted if w]:
            add(OK if _norm_model(m) in have else FAIL, f"model {m}",
                "available" if _norm_model(m) in have else f"not pulled. Run: ollama pull {m}")
        ps = _http_json(base + "/api/ps") or {}
        for m in ps.get("models", []):
            size, vram = m.get("size") or 0, m.get("size_vram") or 0
            pct = 100 * vram / size if size else 0
            add(OK if pct >= 95 else WARN, f"loaded: {m.get('name')}",
                f"{pct:.0f}% on GPU" + ("" if pct >= 95 else " - partly on CPU, expect slow answers. Lower llm.num_ctx or close GPU apps"))
        workers = int(llm.get("max_workers", 1))
        if workers > 2:
            add(WARN, "llm.max_workers", f"{workers} parallel requests - >2 rarely helps one local GPU and adds heat")
        if int(llm.get("num_ctx", 8192)) > 16384:
            add(WARN, "llm.num_ctx", f"{llm.get('num_ctx')} tokens uses a lot of VRAM; 8192-12288 is usually enough")
        svc_env = dict(os.environ)
        try:                                           # Ollama as a systemd service: its env is not in this shell
            out = subprocess.run(["systemctl", "show", "ollama", "--property=Environment", "--value"],
                                 capture_output=True, text=True, timeout=5).stdout
            svc_env.update(dict(kv.split("=", 1) for kv in out.split() if "=" in kv))
        except Exception:
            pass
        need_q8 = int(llm.get("num_ctx", 4096)) > 4096
        for k, want in (("OLLAMA_FLASH_ATTENTION", "1"), ("OLLAMA_KV_CACHE_TYPE", "q8_0"), ("OLLAMA_NUM_PARALLEL", "1")):
            if svc_env.get(k) == want:
                add(OK, f"env {k}", want)
            else:
                add(FAIL if need_q8 and k != "OLLAMA_NUM_PARALLEL" else WARN, f"env {k}",
                    f"not set - num_ctx {llm.get('num_ctx')} needs {k}={want} in the Ollama service to fit in VRAM")

    # ── Machine
    gpu = read_gpu()
    if gpu.get("gpu_temp") is not None:
        used, total = gpu.get("gpu_mem_used"), gpu.get("gpu_mem_total")
        add(OK, "GPU", f"{gpu['gpu_temp']:.0f}°C" + (f", VRAM {used / 1024:.1f}/{total / 1024:.1f} GB" if used is not None and total else ""))
    else:
        add(WARN, "GPU", "nvidia-smi not available - temperature protection for the GPU is off")
    ct = read_cpu_temp()
    add(OK if ct is not None else WARN, "CPU temperature", f"{ct:.0f}°C" if ct is not None else "no sensor readable")
    ram = read_ram_free_mb()
    if ram is not None:
        add(OK if ram > 4000 else WARN, "RAM free", f"{ram / 1024:.1f} GB")
    db_dir = Path((config.get("database") or {}).get("path", ".")).resolve().parent
    free_gb = shutil.disk_usage(db_dir if db_dir.exists() else ".").free / 1e9
    add(OK if free_gb > 2 else WARN, "Disk free", f"{free_gb:.1f} GB")

    # ── Project files
    add(OK if Path("config.yaml").exists() else FAIL, "config.yaml")
    add(WARN if Path("scan_rules.yaml").exists() else OK, "scan_rules.yaml",
        "no longer read - settings moved to config.yaml; delete it" if Path("scan_rules.yaml").exists() else "merged into config.yaml")
    return rows


def cmd_tools(args, config: Dict):
    print("=" * 66)
    print(" SCANNER DOCTOR")
    print("=" * 66)
    rows = run_checks(config)
    for status, name, detail in rows:
        print(f" {status}  {name:<34} {detail}")
    fails = sum(1 for r in rows if r[0] == FAIL)
    warns = sum(1 for r in rows if r[0] == WARN)
    print("=" * 66)
    print(f" {len(rows) - fails - warns} OK, {warns} warning(s), {fails} failure(s)")
    if fails:
        print(" Fix the FAIL lines first; a scan still runs, but those parts are skipped.")
    sys.exit(1 if fails else 0)
