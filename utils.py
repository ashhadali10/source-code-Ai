import json
import re
import os
import shutil
import functools
import subprocess
import fnmatch
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

logger = logging.getLogger(__name__)

# ────────────────────────────────────────────────────
# DEFAULTS (overridden by config.yaml: filters / semgrep / trivy)
# ────────────────────────────────────────────────────

DEFAULT_INCLUDE_EXT = {'.js', '.jsx', '.ts', '.tsx', '.vue', '.java', '.cs', '.esql',
                       '.msgflow', '.subflow', '.cmf', '.policyxml', '.txt',
                       '.sql', '.properties', '.yml', '.yaml', '.xml', '.wsdl', '.html', '.htm',
                       '.kt', '.kts', '.swift', '.m', '.mm'}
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

# Runtime globals (populated by apply_scan_settings, called from config.load_config)
_SEMGREP_INCLUDE_EXT: set = set(DEFAULT_INCLUDE_EXT)
_SEMGREP_EXCLUDE_EXT: set = set(DEFAULT_EXCLUDE_EXT)
_SEMGREP_EXCLUDE_FILES: set = set(DEFAULT_EXCLUDE_FILES)
_SCAN_EXCLUDED_DIRS: set = set(DEFAULT_EXCLUDED_DIRS)

# ── file routing (configured under `filters:` in config.yaml) ──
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
_TRIVY_MISCONFIG_ENABLED: bool = True
_TRIVY_SCA_ENABLED: bool = True
_TRIVY_SBOM_ENABLED: bool = True

_EXCLUDE = {"enabled": False, "paths": [], "extensions": [], "rules": []}


# ────────────────────────────────────────────────────
# SCAN SETTINGS (filters / semgrep / trivy sections of config.yaml)
# ────────────────────────────────────────────────────

def apply_scan_settings(cfg: Dict[str, Any]) -> None:
    """Load the filters / semgrep / trivy sections of the merged config into module globals."""
    global _SEMGREP_INCLUDE_EXT, _SEMGREP_EXCLUDE_EXT, _SEMGREP_EXCLUDE_FILES
    global _SCAN_EXCLUDED_DIRS
    global _TRIVY_DOCKER_NAMES
    global _TRIVY_MISCONFIG_ENABLED, _TRIVY_SCA_ENABLED, _TRIVY_SBOM_ENABLED
    cfg = cfg or {}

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
    _TRIVY_MISCONFIG_ENABLED = bool(mc.get("enabled", True))
    sca = tv.get("sca") or {}
    _TRIVY_SCA_ENABLED = bool(sca.get("enabled", True))
    sbom = tv.get("sbom") or {}
    _TRIVY_SBOM_ENABLED = bool(sbom.get("enabled", True))

    logger.debug(
        f"Scan settings — Semgrep extensions: {sorted(_SEMGREP_INCLUDE_EXT)} | "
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


_DOCKER_INSTR = re.compile(r"^(FROM|RUN|CMD|LABEL|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|VOLUME|USER|WORKDIR|ARG|ONBUILD|"
                           r"STOPSIGNAL|HEALTHCHECK|SHELL|MAINTAINER)\b", re.I)
_NOT_DOCKER_EXT = ('.dockerignore', '.md', '.txt', '.json', '.yml', '.yaml', '.sh', '.ps1', '.bat', '.cmd', '.py',
                   '.js', '.ts', '.java', '.cs', '.xml', '.html', '.log', '.csv', '.properties', '.ini', '.toml')


def _looks_like_dockerfile(file_path: Path) -> bool:
    """Content check for Dockerfiles with an unusual name (Docker, build.docker, prod-image ...): the first
    instruction is FROM (or ARG then FROM) and at least two Dockerfile instructions follow."""
    try:
        if file_path.stat().st_size > 512 * 1024:
            return False
        with open(file_path, "r", encoding="utf-8", errors="ignore") as fh:
            head = fh.read(8192)
    except OSError:
        return False
    instr = [ln.strip() for ln in head.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not instr or not re.match(r"^(FROM|ARG)\s", instr[0], re.I):
        return False
    if not any(re.match(r"^FROM\s+\S", ln, re.I) for ln in instr[:40]):
        return False
    return sum(1 for ln in instr[:60] if _DOCKER_INSTR.match(ln)) >= 3


def is_dockerfile(file_path: Path) -> bool:
    """Dockerfile, Dockerfile.prod, Dockerfile-api, api.Dockerfile, Containerfile ... but never .dockerignore.
    Other names that contain 'docker' / 'container', or have no extension (Docker, build.docker, imagefile),
    count when their content is a Dockerfile."""
    name = file_path.name.lower()
    if name in _DOCKER_NEVER or name.endswith(_NOT_DOCKER_EXT) or COMPOSE_NAME_RE.match(name):
        return False
    if name in _TRIVY_DOCKER_NAMES or _glob_any(name, _DOCKER_PATTERNS):
        return True
    if "docker" in name or "container" in name or "." not in name:
        return _looks_like_dockerfile(file_path)
    return False


COMPOSE_NAME_RE = re.compile(r"^(docker-)?compose([._-][\w.-]+)?\.ya?ml$", re.I)


def is_compose_file(file_path: Path) -> bool:
    return bool(COMPOSE_NAME_RE.match(file_path.name))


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
    """True if Semgrep should scan this file (source role, not too big, not generated).
    Config files (application.properties, application.yml, docker-compose.yml ...) are scanned too when their
    extension is in semgrep.include_extensions - that is where TLS / credential settings live."""
    role = classify_path(file_path)
    if role != "source" and not (role == "config" and _matches_any_ext(file_path.name.lower(), _SEMGREP_INCLUDE_EXT)):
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

@functools.lru_cache(maxsize=512)
def _read_lines_cached(file_path: str, mtime_ns: int, size: int) -> tuple:
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        return tuple(f.readlines())


def read_lines(file_path: str) -> tuple:
    """File lines, read once per (path, mtime, size): many findings in one file cost one read."""
    st = os.stat(file_path)
    return _read_lines_cached(str(file_path), st.st_mtime_ns, st.st_size)


def extract_security_context(file_path: str, line: int, context_lines: int = 10) -> Dict[str, Any]:
    try:
        lines = read_lines(file_path)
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

def walk_project(target_dir: str) -> Dict[str, List[Path]]:
    """ONE walk of the project, shared by every scanner (was 4-6 separate walks).

    all          every file outside the excluded dir NAMES (Trivy also sees files under exclude.paths)
    semgrep      Semgrep targets          (same result as get_semgrep_files)
    dockerfiles  real Dockerfiles         (same result as get_dockerfiles)
    """
    target = Path(target_dir).resolve()
    out: Dict[str, List[Path]] = {"all": [], "semgrep": [], "dockerfiles": []}
    if not target.exists():
        return out
    if target.is_file():
        out["all"] = [target]
        out["semgrep"] = get_semgrep_files(str(target))
        out["dockerfiles"] = get_dockerfiles(str(target))
        return out
    path_excluded_dirs: set = set()          # dirs hit by exclude.paths: walked (for Trivy) but never Semgrep targets
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in _SCAN_EXCLUDED_DIRS]
        root_excl = root in path_excluded_dirs
        for d in dirs:
            full = str(Path(root) / d)
            if root_excl or is_path_excluded(full + "/"):
                path_excluded_dirs.add(full)
        for fname in filenames:
            fpath = Path(root) / fname
            out["all"].append(fpath)
            if is_dockerfile(fpath):
                out["dockerfiles"].append(fpath)
            if not root_excl and is_semgrep_target(fpath) and not is_path_excluded(str(fpath)):
                out["semgrep"].append(fpath)
    return out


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
    pats.append(r"(^|/)native_decompiled/")          # Ghidra pseudo-C of a mobile app (reported by the Ghidra engine)
    return pats


BUILD_OUTPUT_DIRS = ("bin", "target", "build", "dist", "out", "packages")


def include_build_dirs(names=BUILD_OUTPUT_DIRS) -> List[str]:
    """For a package archive (.zip / .rar / .jar given as the target): the build-output folders hold the very
    files we want (DLLs in bin/, jars in target/ or dist/), so they are scanned for this run.
    Returns the names that were re-included."""
    global _SCAN_EXCLUDED_DIRS
    back = sorted(set(names) & set(_SCAN_EXCLUDED_DIRS))
    _SCAN_EXCLUDED_DIRS = set(_SCAN_EXCLUDED_DIRS) - set(names)
    return back


def scan_exclude_dirs() -> List[str]:
    """Fail-safe: returns the excluded dirs (never raises NameError)."""
    try:
        return sorted(_SCAN_EXCLUDED_DIRS)
    except NameError:
        # _SCAN_EXCLUDED_DIRS not initialized yet -> use default
        return sorted(DEFAULT_EXCLUDED_DIRS)
    except Exception:
        return sorted(DEFAULT_EXCLUDED_DIRS)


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

def run_command(cmd: List[str], timeout: int = 300, low_priority: bool = False,
                env: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    """low_priority=True runs the tool with `nice` so the desktop stays responsive during heavy scans.
    Output is always decoded as UTF-8 (bad bytes replaced), so a server with a non-UTF-8 locale or a tool that
    prints binary data can never crash the decoding. Returns None on timeout / missing tool / start error."""
    try:
        if low_priority and tool_installed("nice"):
            cmd = ["nice", "-n", "10"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                timeout=timeout, shell=False, env=env)
        return {"returncode": result.returncode, "stdout": result.stdout or "", "stderr": result.stderr or ""}
    except subprocess.TimeoutExpired:
        logger.warning(f"Command timed out: {' '.join(cmd[:3])}")
        return None
    except FileNotFoundError:
        logger.warning(f"Command not found: {cmd[0]}")
        return None
    except Exception as e:
        logger.error(f"Command execution error: {e}")
        return None


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def parse_json_output(text: Optional[str], max_candidates: int = 50) -> Tuple[Optional[Any], str]:
    """Parse a scanner's JSON output -> (object, "") or (None, reason). Never raises.

    Tolerates what real tools print around the JSON: log lines before/after it, ANSI colour codes, a UTF-8 BOM,
    trailing garbage. If the whole text is not JSON, the first JSON object/array found in it is used.
    """
    if text is None:
        return None, "no output"
    s = _ANSI_RE.sub("", text).lstrip("\ufeff").strip()
    if not s:
        return None, "empty output"
    try:
        return json.loads(s), ""
    except (json.JSONDecodeError, ValueError) as e:
        first_error = f"{e.msg} at line {e.lineno}" if isinstance(e, json.JSONDecodeError) else str(e)
    decoder = json.JSONDecoder()
    for i, m in enumerate(re.finditer(r"[\{\[]", s)):
        if i >= max_candidates:
            break
        try:
            obj, _end = decoder.raw_decode(s, m.start())
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict) and obj or isinstance(obj, list):
            return obj, ""
    return None, f"no valid JSON in the output ({first_error}; first bytes: {s[:80]!r})"


def read_json_report(path: Optional[Path], fallback_text: str = "") -> Tuple[Optional[Any], str]:
    """JSON from the report file a tool wrote (preferred: never mixed with log output), else from its stdout."""
    if path is not None:
        try:
            p = Path(path)
            if p.is_file() and p.stat().st_size > 0:
                return parse_json_output(p.read_text(encoding="utf-8", errors="replace"))
        except OSError as e:
            if not fallback_text:
                return None, f"report file not readable: {e}"
    return parse_json_output(fallback_text)


def tool_installed(name: str) -> bool:
    try:
        return shutil.which(name) is not None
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
