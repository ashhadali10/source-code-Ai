import os
import sys
import argparse
import logging
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent

# security tools shipped with the update package (trivy, gitleaks, hadolint): same tested versions everywhere
_TOOLS_BIN = APP_DIR / "tools" / "bin"
if _TOOLS_BIN.is_dir():
    os.environ["PATH"] = str(_TOOLS_BIN) + os.pathsep + os.environ.get("PATH", "")

from rules_loader import setup_environment
from config import load_config
from commands.scan import cmd_scan
from commands.validate import cmd_validate
from commands.history import cmd_history
from commands.export import cmd_export
from commands.tools import cmd_tools
from commands.update_rules import cmd_update_rules

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


AI_LEVELS = {                      # --ai <level>  ->  severities the AI will review
    "critical": ["CRITICAL"],
    "high": ["CRITICAL", "HIGH"],
    "medium": ["CRITICAL", "HIGH", "MEDIUM"],
    "all": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
}
AI_MENU = [("critical", "Critical only"), ("high", "Critical and High"),
           ("medium", "Critical, High and Medium"), ("all", "All severities (Critical, High, Medium, Low, Info)")]

SCAN_EPILOG = """\
AI vulnerability review (local LLM through Ollama):
  --ai LEVEL     review the findings of the chosen severities with the AI and skip the rest
                   critical   Critical only
                   high       Critical and High
                   medium     Critical, High and Medium
                   all        every severity
  --ai-menu      shows a menu and lets you pick the level (when run in a terminal)
  --ai-max N     review at most N findings (most important first; default: ai_triage.max_findings)
  --ai-minutes N stop reviewing after N minutes, the rest is reviewed on the next scan
  --no-ai        no AI at all (fastest)

Examples:
  python main.py scan ./myproject --ai critical
  python main.py scan ./myproject --ai medium --ai-minutes 30
  python main.py scan ./myproject --ai-menu         # shows a menu
  python main.py scan ./myproject --sca-only        # only dependencies (SCA report + SBOM), fast
Dependency (SCA) and secret findings are always decided by rules, never by the AI.
Check that Ollama and your model are ready with:  python main.py doctor
"""


def choose_ai_level() -> str:
    """Ask which severities the AI should review (only when a person is at the terminal)."""
    if not sys.stdin.isatty():
        return "config"
    print("\nWhich findings should the AI review?")
    for i, (_key, label) in enumerate(AI_MENU, 1):
        print(f"  {i}) {label}")
    while True:
        try:
            raw = input("Choose 1-4 [2]: ").strip() or "2"
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            sys.exit(130)
        if raw.isdigit() and 1 <= int(raw) <= len(AI_MENU):
            return AI_MENU[int(raw) - 1][0]
        print("  Please type a number from 1 to 4.")


def _run_from_app_dir(args) -> bool:
    """config.yaml, rules/, reports/ and the database are relative to the scanner folder. When started from
    another folder (installed `secscanner` command), make the user's path arguments absolute, then move there."""
    if Path.cwd().resolve() == APP_DIR:
        return False
    explicit_config = any(a == "--config" or a.startswith("--config=") for a in sys.argv[1:])
    for key, val in vars(args).items():
        if key == "config" and not explicit_config:
            continue
        if isinstance(val, str) and val and not os.path.isabs(val) and os.path.exists(val):
            setattr(args, key, os.path.abspath(val))
        elif isinstance(val, list):
            setattr(args, key, [os.path.abspath(v) if isinstance(v, str) and v and not os.path.isabs(v)
                                and os.path.exists(v) else v for v in val])
    os.chdir(APP_DIR)
    return True


def _absolute_output_dirs(config) -> None:
    """Print report locations the user can open from any folder."""
    rep = config.get("reporting") or {}
    if rep.get("output_dir"):
        rep["output_dir"] = str((APP_DIR / rep["output_dir"]).resolve())
    t = config.get("trivy") or {}
    if t.get("sbom_output_dir"):
        t["sbom_output_dir"] = str((APP_DIR / t["sbom_output_dir"]).resolve())
    if isinstance(t.get("sbom"), dict) and t["sbom"].get("output_dir"):
        t["sbom"]["output_dir"] = str((APP_DIR / t["sbom"]["output_dir"]).resolve())


def main():

    parser = argparse.ArgumentParser(
        description="Professional Local Source-Code Security Scanner",
        epilog="Run `python main.py scan -h` for the AI review options.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    scan_p = subparsers.add_parser("scan", help="Scan a project directory", epilog=SCAN_EPILOG,
                                   formatter_class=argparse.RawDescriptionHelpFormatter)
    scan_p.add_argument("target", help="Path to project or file")
    ai_grp = scan_p.add_mutually_exclusive_group()
    ai_grp.add_argument("--ai", choices=list(AI_LEVELS), metavar="LEVEL", default=None,
                        help="AI-review only these severities: critical | high | medium | all")
    ai_grp.add_argument("--ai-menu", action="store_true", help="Choose the AI review severities from a menu")
    ai_grp.add_argument("--no-ai", action="store_true", help="Skip all LLM work (fast: tools + rules only)")
    scan_p.add_argument("--ai-max", type=int, default=None, metavar="N",
                        help="Review at most N findings, most important first")
    scan_p.add_argument("--no-cache", action="store_true", help="Ignore caches and rescan everything")
    scan_p.add_argument("--ai-minutes", type=float, default=None,
                        help="Stop AI review after N minutes; the rest is queued for the next scan")
    scan_p.add_argument("--severity", default=None, metavar="LIST",
                        help="Report only these severities, e.g. high  or  critical,high  (revalidation of one level)")
    scan_p.add_argument("--revalidate", default=None, metavar="IDS",
                        help="Revalidation: check only these finding ids (FIND-..., comma separated). Each one is "
                             "reported as Fixed or Not fixed")
    scan_p.add_argument("--sca-only", action="store_true",
                        help="Only the dependency (SCA) scan + SBOM: no Semgrep, Gitleaks, Hadolint, Dockerfile checks or AI")
    scan_p.add_argument("--profile", choices=["quick", "balanced", "deep"], default=None,
                        help="quick = no AI | balanced = config defaults | deep = no AI time limit, second opinion on")

    val_p = subparsers.add_parser(
        "validate",
        help="Validate specific findings or files"
    )
    val_p.add_argument(
        "target",
        nargs='*',
        help="Finding IDs (e.g. FIND-AB12CD34) or file paths"
    )
    val_p.add_argument("--all-open", action="store_true", help="Validate every open finding")
    val_p.add_argument("--force", action="store_true", help="Re-validate even if the code did not change")
    val_p.add_argument("--no-ai", action="store_true", help="Rules only, no LLM")

    hist_p = subparsers.add_parser("history", help="View scan history")
    hist_p.add_argument("finding_id", nargs="?", help="Specific finding ID")

    exp_p = subparsers.add_parser("export", help="Export a specific scan")
    exp_p.add_argument("scan_id", help="Scan ID to export")

    subparsers.add_parser("tools", help="Check installed security tools")
    subparsers.add_parser("doctor", help="Check tools, Ollama/GPU, models and config")
    subparsers.add_parser("config", help="Show current configuration")
    subparsers.add_parser("update-rules", help="Save the Semgrep registry rule packs locally (offline, repeatable scans)")

    args = parser.parse_args()
    moved = _run_from_app_dir(args)
    if any(a == "--config" or a.startswith("--config=") for a in sys.argv[1:]) and not Path(args.config).is_file():
        parser.error(f"config file not found: {args.config}")      # never fall back to defaults silently
    setup_environment()          # after the move: creates rules/ and config.yaml in the scanner folder

    if not args.command or args.command == "config":
        print(Path("config.yaml").read_text(encoding="utf-8"))
        sys.exit(0)

    config = load_config(args.config)
    if moved:
        _absolute_output_dirs(config)
    if args.command == "scan":
        if getattr(args, "sca_only", False):
            config.setdefault("tools", {}).update({"semgrep": False, "gitleaks": False, "hadolint": False, "trivy": True})
            config.setdefault("trivy", {}).setdefault("misconfig", {})["enabled"] = False
            config["trivy"].setdefault("sca", {})["enabled"] = True
            import utils
            utils.apply_scan_settings(config)
            args.no_ai = True
        prof = getattr(args, "profile", None)
        if prof == "quick":
            args.no_ai = True
        elif prof == "deep":
            args.ai_minutes = args.ai_minutes if args.ai_minutes is not None else 0
            config.setdefault("ai_triage", {})["max_findings"] = 0
        if getattr(args, "no_ai", False):
            config.setdefault("ai_mode", {})["finding_reviewer"] = False
        elif getattr(args, "ai", None) is not None or getattr(args, "ai_menu", False):
            level = choose_ai_level() if args.ai_menu else args.ai
            if level in AI_LEVELS:
                config.setdefault("ai_mode", {})["finding_reviewer"] = True
                config.setdefault("smart_review", {})["review_severities"] = list(AI_LEVELS[level])
                args.ai_level = level
            else:
                print("Using the AI settings from config.yaml.")
        if getattr(args, "ai_max", None) is not None:
            if args.ai_max < 0:
                parser.error("--ai-max must be 0 or more (0 = no limit)")
            config.setdefault("ai_triage", {})["max_findings"] = args.ai_max

    commands = {
        "scan": cmd_scan,
        "validate": cmd_validate,
        "history": cmd_history,
        "export": cmd_export,
        "tools": cmd_tools,
        "doctor": cmd_tools,
        "update-rules": cmd_update_rules,
    }

    if args.command == "validate" and not args.target and not args.all_open:
        parser.error("validate needs finding IDs, file paths, or --all-open")
    handler = commands.get(args.command)
    if handler:
        handler(args, config)


if __name__ == "__main__":
    main()
