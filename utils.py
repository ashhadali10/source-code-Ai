import re
import os
import subprocess
import fnmatch
import yaml
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

# ────────────────────────────────────────────────────
# DEFAULTS (overridden by scan_rules.yaml)
# ────────────────────────────────────────────────────

DEFAULT_INCLUDE_EXT = {'.js', '.jsx', '.ts', '.tsx', '.vue', '.java', '.cs', '.esql'}
DEFAULT_EXCLUDE_EXT = {
    '.json', '.env', '.lock', '.map', '.md', '.txt', '.html', '.css',
    '.scss', '.yml', '.yaml', '.xml', '.svg', '.png', '.jpg', '.jpeg',
    '.gif', '.ico', '.woff', '.woff2', '.ttf', '.eot', '.pdf'
}
DEFAULT_EXCLUDE_FILES = {
    'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', '.env',
    '.env.local', '.env.production', '.env.development'
}

DEFAULT_EXCLUDED_DIRS = {
    'node_modules', 'target', 'build', 'dist', 'coverage',
    'vendor', 'venv', '.venv', '.git', '__pycache__',
    '.scanner_cache', '.scanner_data', 'reports'
}

# Runtime globals (populated by load_scan_rules)
_SEMGREP_INCLUDE_EXT: set = set(DEFAULT_INCLUDE_EXT)
_SEMGREP_EXCLUDE_EXT: set = set(DEFAULT_EXCLUDE_EXT)
_SEMGREP_EXCLUDE_FILES: set = set(DEFAULT_EXCLUDE_FILES)
_SCAN_EXCLUDED_DIRS: set = set(DEFAULT_EXCLUDED_DIRS)

# ── file routing (configured under `filters:` in scan_rules.yaml) ──
DEFAULT_MANIFESTS = {
    'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml',
    'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'packages.config',
    'packages.lock.json', 'composer.json', 'composer.lock', 'requirements.txt', 'poetry.lock',
    'pipfile.lock', 'gemfile.lock', 'go.mod', 'go.sum', 'cargo.lock',
}
DEFAULT_MANIFEST_PATTERNS = ['*.csproj', '*.vbproj', '*.fsproj', '*.sln', 'directory.packages.props']
DEFAULT_CONFIG_PATTERNS = ['.env', '.env.*', '*.env', 'appsettings*.json', 'web.config', 'app.config',
                           'application*.properties', 'application*.yml', 'application*.yaml',
                           '*.pem', '*.key', '*.p12', '*.pfx', '*.jks', 'id_rsa', 'config.json',
                           'secrets.json', 'settings.py', '*.tfvars', 'docker-compose*.yml', 'docker-compose*.yaml']
DEFAULT_TEMPLATE_PATTERNS = ['*.example', '*.sample', '*.template', '*.dist', '*.tpl']
DEFAULT_SKIP_GLOBS = ['*.min.js', '*.min.css', '*.bundle.js', '*.chunk.js', '*.map', '*.d.ts', '*.snap',
                      '*.png', '*.jpg', '*.jpeg', '*.gif', '*.ico', '*.svg', '*.woff', '*.woff2', '*.ttf',
                      '*.eot', '*.pdf', '*.zip', '*.jar', '*.dll', '*.exe', '*.class', '*.pyc', '*.lock.bak']
_MANIFESTS: set = set(DEFAULT_MANIFESTS)
_MANIFEST_PATTERNS: list = list(DEFAULT_MANIFEST_PATTERNS)
_CONFIG_PATTERNS: list = list(DEFAULT_CONFIG_PATTERNS)
_TEMPLATE_PATTERNS: list = list(DEFAULT_TEMPLATE_PATTERNS)
_SKIP_GLOBS: list = list(DEFAULT_SKIP_GLOBS)
_MAX_FILE_KB: int = 1500
_SKIP_GENERATED: bool = True
_DOCKER_PATTERNS: list = ['dockerfile', 'dockerfile.*', 'dockerfile-*', 'dockerfile_*', '*.dockerfile', 'containerfile', 'containerfile.*']
_DOCKER_NEVER: set = {'.dockerignore', 'dockerfile.md', 'dockerfile.txt'}

_TRIVY_DOCKER_NAMES: set = {"dockerfile"}
_TRIVY_DOCKER_SEARCH_DIRS: list = ["."]
_TRIVY_MISCONFIG_ENABLED: bool = True
_TRIVY_SCA_ENABLED: bool = True
_TRIVY_SBOM_ENABLED: bool = True
_TRIVY_SCA_TARGET: str = "."

_EXCLUDE = {"enabled": False, "paths": [], "extensions": [], "rules": []}


# ────────────────────────────────────────────────────
# LOAD SCAN RULES FROM scan_rules.yaml
# ────────────────────────────────────────────────────

def load_scan_rules(path: str = "scan_rules.yaml") -> None:
    """Load scan_rules.yaml into globals."""
    global _SEMGREP_INCLUDE_EXT, _SEMGREP_EXCLUDE_EXT, _SEMGREP_EXCLUDE_FILES
    global _SCAN_EXCLUDED_DIRS
    global _TRIVY_DOCKER_NAMES, _TRIVY_DOCKER_SEARCH_DIRS
    global _TRIVY_MISCONFIG_ENABLED, _TRIVY_SCA_ENABLED, _TRIVY_SBOM_ENABLED, _TRIVY_SCA_TARGET

    p = Path(path)
    if not p.exists():
        logger.info(f"ℹ️  {path} not found — using default scan rules.")
        return
    try:
        cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as e:
        logger.warning(f"Could not parse {path}: {e} — using defaults.")
        return

    # Semgrep
    sg = cfg.get("semgrep") or {}
    if sg.get("include_extensions"):
        _SEMGREP_INCLUDE_EXT = {str(e).lower() for e in sg["include_extensions"]}
    if sg.get("exclude_extensions"):
        _SEMGREP_EXCLUDE_EXT = {str(e).lower() for e in sg["exclude_extensions"]}
    if sg.get("exclude_filenames"):
        _SEMGREP_EXCLUDE_FILES = {str(f).lower() for f in sg["exclude_filenames"]}

    # File routing / filters
    global _MANIFESTS, _MANIFEST_PATTERNS, _CONFIG_PATTERNS, _TEMPLATE_PATTERNS, _SKIP_GLOBS
    global _MAX_FILE_KB, _SKIP_GENERATED, _DOCKER_PATTERNS
    fl = cfg.get("filters") or {}
    if fl.get("exclude_dirs"):
        _SCAN_EXCLUDED_DIRS = set(DEFAULT_EXCLUDED_DIRS) | {str(d) for d in fl["exclude_dirs"]}
    if fl.get("manifests"):
        _MANIFESTS = {str(m).lower() for m in fl["manifests"]}
    if fl.get("manifest_patterns"):
        _MANIFEST_PATTERNS = [str(m).lower() for m in fl["manifest_patterns"]]
    if fl.get("config_patterns"):
        _CONFIG_PATTERNS = [str(m).lower() for m in fl["config_patterns"]]
    if fl.get("template_patterns"):
        _TEMPLATE_PATTERNS = [str(m).lower() for m in fl["template_patterns"]]
    if fl.get("skip_globs"):
        _SKIP_GLOBS = [str(m).lower() for m in fl["skip_globs"]]
    if fl.get("dockerfile_patterns"):
        _DOCKER_PATTERNS = [str(m).lower() for m in fl["dockerfile_patterns"]]
    _MAX_FILE_KB = int(fl.get("max_file_kb", _MAX_FILE_KB))
    _SKIP_GENERATED = bool(fl.get("skip_generated", True))

    # Trivy
    tv = cfg.get("trivy") or {}
    mc = tv.get("misconfig") or {}
    if mc.get("target_filenames"):
        _TRIVY_DOCKER_NAMES = {str(n).lower() for n in mc["target_filenames"]}
    if mc.get("search_dirs"):
        _TRIVY_DOCKER_SEARCH_DIRS = list(mc["search_dirs"])
    _TRIVY_MISCONFIG_ENABLED = bool(mc.get("enabled", True))
    sca = tv.get("sca") or {}
    _TRIVY_SCA_ENABLED = bool(sca.get("enabled", True))
    _TRIVY_SCA_TARGET = str(sca.get("scan_target", "."))
    sbom = tv.get("sbom") or {}
    _TRIVY_SBOM_ENABLED = bool(sbom.get("enabled", True))

    logger.info(
        f"📋 Scan Rules loaded — Semgrep extensions: {sorted(_SEMGREP_INCLUDE_EXT)} | "
        f"Trivy: misconfig={_TRIVY_MISCONFIG_ENABLED}, sca={_TRIVY_SCA_ENABLED}, "
        f"sbom={_TRIVY_SBOM_ENABLED}"
    )


def _matches_any_ext(name: str, exts: set) -> bool:
    """Case-insensitive multi-dot extension check (e.g. .min.js)."""
    n = name.lower()
    for e in exts:
        e_l = e.lower()
        if n.endswith(e_l):
            return True
    return False


def _glob_any(name: str, patterns) -> bool:
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def is_dockerfile(file_path: Path) -> bool:
    """Dockerfile, Dockerfile.prod, Dockerfile-api, api.Dockerfile, Containerfile ... but never .dockerignore."""
    name = file_path.name.lower()
    if name in _DOCKER_NEVER or name.endswith(('.dockerignore', '.md', '.txt', '.json', '.yml', '.yaml')):
        return False
    if name in _TRIVY_DOCKER_NAMES:
        return True
    return _glob_any(name, _DOCKER_PATTERNS)


def classify_path(file_path: Path) -> str:
    """Which analysis a file belongs to (a file has exactly one role):

      source      -> Semgrep (+ AI review of its findings)
      dockerfile  -> Trivy misconfig + Hadolint
      manifest    -> SCA only (package.json, lock files, pom.xml, *.csproj ...) - never Semgrep / Gitleaks
      config      -> Gitleaks (.env, appsettings.json, web.config, keys ...) - real secrets only
      ignore      -> minified / generated / binary / templates (.env.example) / too big
    """
    name = file_path.name.lower()
    if is_dockerfile(file_path):
        return "dockerfile"
    if name in _MANIFESTS or _glob_any(name, _MANIFEST_PATTERNS):
        return "manifest"
    if _glob_any(name, _SKIP_GLOBS) or _glob_any(name, _TEMPLATE_PATTERNS):
        return "ignore"
    if _glob_any(name, _CONFIG_PATTERNS):
        return "config"
    if name in _SEMGREP_EXCLUDE_FILES:
        return "ignore"
    if _matches_any_ext(name, _SEMGREP_INCLUDE_EXT):
        return "source"
    return "ignore"


def _looks_generated(path: Path) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            head = fh.read(600).lower()
    except OSError:
        return False
    return any(t in head for t in ("auto-generated", "autogenerated", "<auto-generated", "@generated",
                                   "generated by", "do not edit", "this file was generated"))


def is_semgrep_target(file_path: Path) -> bool:
    """True if Semgrep should scan this file (source role, not too big, not generated)."""
    if classify_path(file_path) != "source":
        return False
    try:
        if file_path.stat().st_size > _MAX_FILE_KB * 1024:
            logger.info(f"Skipping large file ({file_path.stat().st_size // 1024} KB): {file_path.name}")
            return False
    except OSError:
        return False
    if _SKIP_GENERATED and _looks_generated(file_path):
        logger.info(f"Skipping generated file: {file_path.name}")
        return False
    return True


# ────────────────────────────────────────────────────
# EXCLUDE (existing feature)
# ────────────────────────────────────────────────────

def load_excludes(config: Dict[str, Any]) -> None:
    global _EXCLUDE
    cfg = (config or {}).get("exclude") or {}
    _EXCLUDE = {
        "enabled":    bool(cfg.get("enabled", False)),
        "paths":      list(cfg.get("paths") or []),
        "extensions": [e.lower() for e in (cfg.get("extensions") or [])],
        "rules":      [str(r) for r in (cfg.get("rules") or [])],
    }


def is_path_excluded(file_path: str) -> bool:
    if not _EXCLUDE["enabled"]:
        return False
    p = Path(file_path)
    posix = str(p).replace("\\", "/")
    name = p.name.lower()
    ext = p.suffix.lower()
    if ext and ext in _EXCLUDE["extensions"]:
        return True
    for pattern in _EXCLUDE["paths"]:
        pat = pattern.replace("\\", "/")
        if pat.endswith("/"):
            if f"/{pat.strip('/')}/" in f"/{posix.strip('/')}/":
                return True
            if posix.startswith(pat.strip("/")):
                return True
        if fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch(name, pat):
            return True
        if "/" not in pat and pat in posix:
            return True
    return False


def is_rule_excluded(rule_id: str) -> bool:
    if not _EXCLUDE["enabled"]:
        return False
    rid = str(rule_id or "")
    for pattern in _EXCLUDE["rules"]:
        if fnmatch.fnmatch(rid, pattern) or pattern == rid or pattern in rid:
            return True
    return False


def filter_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not _EXCLUDE["enabled"]:
        return findings
    kept, dropped = [], 0
    for f in findings:
        path = f.get("absolute_path") or f.get("relative_path") or ""
        rid = f.get("rule_id") or ""
        if is_path_excluded(path) or is_rule_excluded(rid):
            dropped += 1
            continue
        kept.append(f)
    if dropped:
        logger.info(f"Excluded {dropped} finding(s) via exclude config.")
    return kept


# ────────────────────────────────────────────────────
# SECRET MASKING
# ────────────────────────────────────────────────────

def mask_secrets(text: str) -> str:
    if not text:
        return ""
    patterns = [
        (r'(AKIA)[A-Z0-9]{16}', r'\1****************'),
        (r'(ghp_)[a-zA-Z0-9]{36}', r'\1************************************'),
        (r'([pP]assword["\']?\s*[:=]\s*["\'])([^"\']{4,})', r'\1********'),
        (r'([tT]oken["\']?\s*[:=]\s*["\'])([^"\']{4,})', r'\1********'),
        (r'(api[_-]?key["\']?\s*[:=]\s*["\'])([^"\']{4,})', r'\1********'),
    ]
    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)
    return text


# ────────────────────────────────────────────────────
# CODE CONTEXT
# ────────────────────────────────────────────────────

def extract_security_context(file_path: str, line: int, context_lines: int = 10) -> Dict[str, Any]:
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        if not lines:
            return {"snippet": "Empty file", "function_start": line, "line": line}
        line = max(1, min(line, len(lines)))
        start = max(0, line - context_lines - 1)
        end = min(len(lines), line + context_lines)
        numbered = []
        for idx, txt in enumerate(lines[start:end], start=start + 1):
            prefix = ">>>" if idx == line else "   "
            numbered.append(f"{prefix} {idx:4d} | {txt.rstrip()}")
        return {"snippet": "\n".join(numbered), "function_start": start + 1, "line": line}
    except Exception as e:
        return {"snippet": f"No context available: {e}", "function_start": line, "line": line}


# ────────────────────────────────────────────────────
# FILE DISCOVERY (per-scanner)
# ────────────────────────────────────────────────────

def get_semgrep_files(target_dir: str) -> List[Path]:
    """Files for Semgrep — sirf included extensions."""
    target = Path(target_dir).resolve()
    files: List[Path] = []
    if not target.exists():
        return files

    if target.is_file():
        if is_semgrep_target(target) and not is_path_excluded(str(target)):
            return [target]
        return []

    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in _SCAN_EXCLUDED_DIRS and not is_path_excluded(str(Path(root) / d) + "/")]
        for fname in filenames:
            fpath = Path(root) / fname
            if not is_semgrep_target(fpath):
                continue
            if is_path_excluded(str(fpath)):
                continue
            files.append(fpath)
    return files


def inventory(target_dir: str) -> Dict[str, List[Path]]:
    """One walk -> files grouped by role (see classify_path). Used for the scan summary and coverage."""
    out: Dict[str, List[Path]] = {"source": [], "dockerfile": [], "manifest": [], "config": [], "ignore": []}
    target = Path(target_dir).resolve()
    if not target.exists():
        return out
    paths = [target] if target.is_file() else (
        Path(r) / f for r, ds, fs in os.walk(target)
        if not ds.__setitem__(slice(None), [d for d in ds if d not in _SCAN_EXCLUDED_DIRS and not is_path_excluded(str(Path(r) / d) + "/")])
        for f in fs)
    for p in paths:
        if is_path_excluded(str(p)):
            continue
        role = classify_path(p)
        if role == "source" and not is_semgrep_target(p):
            role = "ignore"
        out[role].append(p)
    return out


def gitleaks_allow_paths() -> List[str]:
    """Regexes of files Gitleaks must not scan: lock files / manifests (hashes look like secrets),
    templates (.env.example), binaries, minified bundles, and the configured exclude dirs."""
    pats = [r"(^|/)" + re.escape(m) + "$" for m in sorted(_MANIFESTS)]
    for g in list(_SKIP_GLOBS) + list(_TEMPLATE_PATTERNS):
        pats.append(r"(^|/)" + re.escape(g).replace(r"\*", "[^/]*") + "$")
    pats += [r"(^|/)" + re.escape(d) + "/" for d in sorted(_SCAN_EXCLUDED_DIRS)]
    return pats


def scan_exclude_dirs() -> List[str]:
    return sorted(_SCAN_EXCLUDED_DIRS)


def get_dockerfiles(target_dir: str) -> List[Path]:
    """Real Dockerfiles only (never .dockerignore) - for Trivy misconfig / Hadolint."""
    target = Path(target_dir).resolve()
    files: List[Path] = []
    if not target.exists():
        return files
    if target.is_file():
        return [target] if is_dockerfile(target) else []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in _SCAN_EXCLUDED_DIRS]
        for fname in filenames:
            fpath = Path(root) / fname
            if is_dockerfile(fpath):
                files.append(fpath)
    return files


# Legacy function (still used elsewhere) — returns Semgrep-compatible files
def get_target_files(target_dir: str) -> List[Path]:
    return get_semgrep_files(target_dir)


# ────────────────────────────────────────────────────
# COMMAND EXECUTION
# ────────────────────────────────────────────────────

def run_command(cmd: List[str], timeout: int = 300, low_priority: bool = False) -> Optional[Dict[str, Any]]:
    """low_priority=True runs the tool with `nice` so the desktop stays responsive during heavy scans."""
    try:
        if low_priority and tool_installed("nice"):
            cmd = ["nice", "-n", "10"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False)
        return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
    except subprocess.TimeoutExpired:
        logger.warning(f"Command timed out: {' '.join(cmd[:3])}")
        return None
    except FileNotFoundError:
        logger.warning(f"Command not found: {cmd[0]}")
        return None
    except Exception as e:
        logger.error(f"Command execution error: {e}")
        return None


def tool_installed(name: str) -> bool:
    try:
        return subprocess.run(["which", name], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except Exception:
        return False


def normalize_path(path: str, base: str = "") -> str:
    if not path:
        return ""
    p = Path(path)
    if p.is_absolute():
        return str(p.resolve())
    if base:
        return str((Path(base) / p).resolve())
    return str(p.resolve())
