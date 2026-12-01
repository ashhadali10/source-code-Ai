# secscanner/config.py
"""Configuration loading with defaults merge."""

import yaml
import logging
from pathlib import Path
from typing import Dict, Any

logger = logging.getLogger(__name__)

DEFAULT_CONFIG = """

# ═══════════════════════════════════════════════════════════
# EXCLUDE — kuch files/rules scan se bahar rakhein
# (saare scanners respect karenge: semgrep, trivy, gitleaks, hadolint, AI)
# ═══════════════════════════════════════════════════════════
exclude:
  enabled: false
  paths: []
  extensions: []
  rules: []

llm:
  provider: ollama
  url: http://localhost:11434/api/chat
  models:
    - devstral-small-2:24b
  timeout: 900
  max_workers: 1
  num_ctx: 4096
  num_predict: 700
  temperature: 0.0

ai_mode:
  finding_reviewer: true


# ═══════════════════════════════════════════════════════════
# TRIVY — 3 modes: misconfig, sca, sbom
# ═══════════════════════════════════════════════════════════
trivy:
  severity: ["CRITICAL", "HIGH", "MEDIUM"]
  sbom_format: "spdx-json"
  sbom_output_dir: "./reports/sbom"
  timeout: 600

database:
  path: .scanner_data/scanner.db

reporting:
  output_dir: ./reports
  mask_secrets: true
  include_severities: ["CRITICAL", "HIGH", "MEDIUM"]

tools:
  semgrep: true
  gitleaks: true
  hadolint: true
  trivy: true
"""


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str = "config.yaml") -> Dict[str, Any]:
    defaults = yaml.safe_load(DEFAULT_CONFIG) or {}
    user_cfg: Dict[str, Any] = {}

    p = Path(path)
    if p.exists():
        try:
            user_cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            if not isinstance(user_cfg, dict):
                logger.warning(f"{path} is not a mapping - using defaults")
                user_cfg = {}
        except Exception as exc:
            logger.warning(f"could not parse {path}: {exc} - using defaults")
            user_cfg = {}

    merged = deep_merge(defaults, user_cfg)

    user_llm = user_cfg.get("llm") or {}
    models: Any = user_llm.get("models")
    if isinstance(models, str):
        models = [m.strip() for m in models.split(",") if m.strip()]
    if not models:
        single = user_llm.get("model")
        models = [single] if single else (
            merged.get("llm", {}).get("models") or ["devstral-small-2:24b"]
        )

    merged["llm"]["models"] = models
    merged["llm"]["model"] = models[0]

    if Path("scan_rules.yaml").exists():
        logger.warning("scan_rules.yaml is no longer read - its settings now live in config.yaml "
                       "(filters / semgrep / trivy). Move any changes there and delete scan_rules.yaml.")

    # Apply file routing, Semgrep/Trivy switches and excludes globally (every command sees the same settings)
    try:
        from utils import load_excludes, apply_scan_settings
        apply_scan_settings(merged)
        load_excludes(merged)
    except Exception as e:
        logger.warning(f"scan settings could not be applied: {e}")

    return merged
