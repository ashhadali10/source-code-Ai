# secscanner/commands/update_rules.py
"""`update-rules` - save the Semgrep registry packs to rules/_registry/ so scans are offline and repeatable.

Downloads the packs the scanner can use (semgrep.registry_packs from config.yaml, or the built-in per-language
defaults) and writes each one only if it is valid YAML with rules. Run it again whenever you want newer rules.
"""

import logging
import os
import tempfile
import urllib.request
from typing import Dict

import yaml

from engines.semgrep_engine import REGISTRY_DIR, all_default_packs, registry_pack_file

logger = logging.getLogger(__name__)


def cmd_update_rules(args, config: Dict):
    packs = (config.get("semgrep") or {}).get("registry_packs")
    packs = list(packs) if packs else all_default_packs()
    REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    ok = 0
    for pack in packs:
        url = "https://semgrep.dev/c/" + pack
        target = registry_pack_file(pack)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "semgrep"})
            with urllib.request.urlopen(req, timeout=120) as resp:
                body = resp.read()
            n = len((yaml.safe_load(body) or {}).get("rules") or [])
            if not n:
                raise ValueError("no rules in the response")
            fd, tmp = tempfile.mkstemp(dir=str(REGISTRY_DIR), suffix=".tmp")
            with os.fdopen(fd, "wb") as fh:
                fh.write(body)
            os.chmod(tmp, 0o644)
            os.replace(tmp, target)                     # never leave a half-written pack behind
            print(f"  OK    {pack:<22} {n:>4} rules  -> {target}")
            ok += 1
        except Exception as e:
            print(f"  FAIL  {pack:<22} {e}  (the saved copy, if any, is kept)")
    print(f"{ok}/{len(packs)} pack(s) saved. Scans now use these files instead of downloading the packs.")
