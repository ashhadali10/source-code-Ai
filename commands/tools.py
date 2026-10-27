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
        f = Path("rules") / lang / "custom.yml"
        if not f.exists():
            add(WARN, f"rules/{lang}/custom.yml", "missing (no custom rules for this language)")
            continue
        try:
            n = len((yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules") or [])
            rule_total += n
            add(OK if n else WARN, f"rules/{lang}/custom.yml", f"{n} rules")
        except Exception as e:
            add(FAIL, f"rules/{lang}/custom.yml", f"invalid YAML: {str(e)[:80]}")

    # ── Ollama / AI
    llm = config.get("llm") or {}
    url = str(llm.get("url", "http://localhost:11434/api/chat"))
    base = re.sub(r"/api/(chat|generate)$", "", url.rstrip("/"))
    ai_on = bool((config.get("ai_mode") or {}).get("finding_reviewer") or (config.get("ai_mode") or {}).get("vulnerability_finder"))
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
        for k, want in (("OLLAMA_FLASH_ATTENTION", "1"), ("OLLAMA_KV_CACHE_TYPE", "q8_0")):
            if os.environ.get(k) != want:
                add(WARN, f"env {k}", f"set {k}={want} in the Ollama service for lower VRAM use (optional)")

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
    add(OK if Path("scan_rules.yaml").exists() else WARN, "scan_rules.yaml", "" if Path("scan_rules.yaml").exists() else "missing - built-in defaults are used")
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
