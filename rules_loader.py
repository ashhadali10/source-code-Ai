# secscanner/rules_loader.py
"""Environment setup. Never writes or overwrites rule files - your rules/*/custom.yml are yours."""

import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

RULE_DIRS = ["java", "javascript", "vue", "docker", "esql", "csharp"]


def setup_environment() -> None:
    """Create missing directories and config.yaml (only if absent). Warn about empty/invalid rule files."""
    Path("rules").mkdir(exist_ok=True)
    for lang in RULE_DIRS:
        Path(f"rules/{lang}").mkdir(exist_ok=True)

    if not Path("config.yaml").exists():
        from config import load_config
        cfg = load_config("config.yaml")
        Path("config.yaml").write_text(yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False), encoding="utf-8")
        logger.info("config.yaml created")

    for lang in RULE_DIRS:
        f = Path(f"rules/{lang}/custom.yml")
        if not f.exists():
            continue
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            if not (data.get("rules") or []):
                logger.warning(f"{f} has no rules")
        except Exception as e:
            logger.warning(f"{f} is not valid YAML ({e}) - Semgrep will skip it")

    Path(".scanner_cache").mkdir(exist_ok=True)
