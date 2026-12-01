"""Small, prioritised checks for the file types the big scanners do not cover:
.npmrc, package.json, OpenAPI specs, nginx (extra to gixy), shell / .cmd / .bat / .ps1 scripts, .html, LaTeX,
maven-wrapper.properties, pom.xml, JSON configs, source maps (.map) and backup files (.bak .old .orig ~).
Rule metadata (severity, CWE, fix, enabled): rules/config/config_rules.yml.
"""

import json
import logging
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from engines.docker_review import _HTTP_FETCH, _PIPE_SHELL, _RUN_CRED, _TLS_OFF, _CHMOD_777
from engines.extra_tools import is_nginx_conf, is_shell_script

logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent.parent
RULES_FILE = APP_DIR / "rules" / "config" / "config_rules.yml"
TOOL = "config-review"
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock"}
WEB_DIRS = {"dist", "build", "public", "static", "www", "wwwroot", "assets", "webapp", "htdocs", "html", "out"}
BACKUP_RE = re.compile(r"\.(bak|old|orig|backup|bkp|swp|save|tmp)$|~$", re.I)
_SHELL_CRED = _RUN_CRED + [re.compile(r"\bsshpass\s+-p\s*['\"]?(?!\$)[^\s'\"]{3,}"),
                           re.compile(r"\b(PGPASSWORD|MYSQL_PWD|SSHPASS)=['\"]?(?!\$)[^\s'\"]{3,}")]

LINE_RULES = [
    ("npmrc-tls-disabled", {"npmrc"}, re.compile(r"^\s*strict-ssl\s*=\s*false\b", re.I), "strict-ssl=false"),
    ("npmrc-http-registry", {"npmrc"}, re.compile(r"registry\s*=\s*http://", re.I), "registry over http://"),
    ("npmrc-auth-in-file", {"npmrc"}, re.compile(r"(_authToken|_auth|_password)\s*=\s*(?!\$\{)\S{6,}"),
     "a token / password is written in the file"),
    ("nginx-autoindex", {"nginx"}, re.compile(r"^\s*autoindex\s+on\s*;"), "autoindex on"),
    ("nginx-cors-wildcard", {"nginx"}, re.compile(r"add_header\s+['\"]?Access-Control-Allow-Origin['\"]?\s+['\"]?\*"),
     "Access-Control-Allow-Origin *"),
    ("shell-curl-pipe-shell", {"shell", "cmd"}, _PIPE_SHELL, "a downloaded script is executed directly"),
    ("shell-cleartext-download", {"shell", "cmd"}, _HTTP_FETCH, "file downloaded over http://"),
    ("shell-eval-input", {"shell"}, re.compile(r"\beval\s+['\"]?[^'\"\n]*\$"), "eval of a variable"),
    ("shell-world-writable", {"shell"}, _CHMOD_777, "files made world-writable"),
    ("cmd-execution-policy-bypass", {"cmd"}, re.compile(r"-ExecutionPolicy\s+(Bypass|Unrestricted)\b", re.I),
     "PowerShell ExecutionPolicy Bypass"),
    ("cmd-user-with-password", {"cmd"}, re.compile(r"\bnet\s+user\s+\S+\s+(?!\*)[^\s/]{3,}\s+/add\b", re.I),
     "net user ... <password> /add"),
    ("html-http-script", {"html"}, re.compile(r"<script[^>]+\bsrc\s*=\s*['\"]http://(?!localhost|127\.0\.0\.1)", re.I),
     "<script src=\"http://...\">"),
    ("html-http-form", {"html"}, re.compile(r"<form[^>]+\baction\s*=\s*['\"]http://(?!localhost|127\.0\.0\.1)", re.I),
     "<form action=\"http://...\">"),
    ("tex-shell-escape", {"tex"}, re.compile(r"\\(immediate\s*)?\\?write18\b|\\ShellEscape\b|\\input\s*\{\s*\||-shell-escape\b"),
     "shell escape used"),
    ("maven-wrapper-http", {"mvnw"}, re.compile(r"^\s*(distributionUrl|wrapperUrl)\s*=\s*http://", re.I),
     "download URL uses http://"),
    ("pom-http-repository", {"pom"}, re.compile(r"<url>\s*http://(?!localhost|127\.0\.0\.1)", re.I),
     "repository URL uses http://"),
    ("json-tls-disabled", {"json"}, re.compile(r"\"(rejectUnauthorized|strictSSL|strict-ssl|verifySsl|verify_ssl|"
                                               r"sslVerify|ssl_verify|verifyCertificate)\"\s*:\s*false|"
                                               r"\"(insecure|insecureSkipVerify|allowInsecure)\"\s*:\s*true", re.I),
     "TLS verification option set off"),
]
COMMENT = {"shell": ("#",), "cmd": ("rem ", "::", "#"), "npmrc": ("#", ";"), "nginx": ("#",), "tex": ("%",),
           "mvnw": ("#",), "pom": (), "html": (), "json": ()}


def _load(path: Path) -> Dict:
    try:
        import yaml
        return (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("rules") or {}
    except Exception as e:                               # pragma: no cover
        logger.warning(f"{path.name} not readable ({e}) - defaults used")
        return {}


def kinds_of(p: Path) -> set:
    name, suf = p.name.lower(), p.suffix.lower()
    k = set()
    if name in (".npmrc", "npmrc"):
        k.add("npmrc")
    if suf in (".cmd", ".bat", ".ps1"):
        k.add("cmd")
    if suf in (".html", ".htm"):
        k.add("html")
    if suf == ".tex" or name in (".latexmkrc", "latexmkrc"):
        k.add("tex")
    if name == "maven-wrapper.properties":
        k.add("mvnw")
    if name == "pom.xml":
        k.add("pom")
    if suf == ".json" and name not in LOCKFILES and not name.endswith(".map"):
        k.add("json")
    if suf in (".yaml", ".yml", ".json") and re.search(r"openapi|swagger|api-?spec|api-?docs", name):
        k.add("openapi")
    if name == "package.json":
        k.add("package")
    if suf == ".map" and name.endswith((".js.map", ".css.map", ".mjs.map")):
        k.add("map")
    if BACKUP_RE.search(name):
        k.add("backup")
    if not k or k <= {"json"}:
        if is_shell_script(p):
            k.add("shell")
        elif is_nginx_conf(p):
            k.add("nginx")
    return k


class ConfigReviewEngine:
    def __init__(self, files: Iterable[Path], target: str = ""):
        self.files = [Path(f) for f in files]
        self.target = Path(target) if target else None
        self.rules = _load(RULES_FILE)
        self.ok, self.error = True, ""

    def _rel(self, p: Path) -> str:
        if self.target:
            try:
                return str(p.resolve().relative_to(self.target.resolve()))
            except ValueError:
                pass
        return str(p)

    def _f(self, rule: str, path: Path, line: int, detail: str, evidence: str = "") -> Optional[Dict]:
        meta = self.rules.get(rule) or {}
        if meta.get("enabled") is False:
            return None
        return {"tool": TOOL, "rule_id": f"{TOOL}.{rule}", "vulnerability_name": meta.get("title") or rule,
                "severity": str(meta.get("severity") or "MEDIUM").upper(), "confidence": "HIGH",
                "relative_path": self._rel(path), "absolute_path": str(path.resolve()), "line": int(line or 0),
                "column": 0, "message": f"{detail.rstrip('. ')}. {meta.get('fix', '')}".strip(),
                "cwe": str(meta.get("cwe") or "Unknown"), "owasp": "A05:2021 - Security Misconfiguration",
                "language": "config", "evidence": evidence[:300]}

    # ── per-file checks
    def _lines(self, p: Path, kinds: set, out: List[Dict]) -> None:
        try:
            if p.stat().st_size > 2_000_000:
                return
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return
        for n, text in enumerate(lines, 1):
            low = text.strip().lower()
            for rule, where, rx, detail in LINE_RULES:
                kind = next((k for k in where if k in kinds), None)
                if not kind or any(low.startswith(c) for c in COMMENT.get(kind, ())):
                    continue
                if rx.search(text):
                    f = self._f(rule, p, n, detail, text.strip())
                    if f:
                        out.append(f)
            if kinds & {"shell", "cmd"} and not any(low.startswith(c) for c in ("#", "rem ", "::")):
                for rx, label in _TLS_OFF:
                    if rx.search(text):
                        f = self._f("shell-tls-disabled", p, n, label, text.strip())
                        if f:
                            out.append(f)
                        break
                for rx in _SHELL_CRED:
                    if rx.search(text):
                        f = self._f("shell-password-in-command", p, n, "a password / token is part of the command",
                                    re.sub(r"(-p\s*|password[= ]|:)[^\s'\"@]{3,}", r"\1***", text.strip()))
                        if f:
                            out.append(f)
                        break
        if "html" in kinds:
            text = "\n".join(lines)
            ext = [m for m in re.finditer(r"<script\b[^>]*\bsrc\s*=\s*['\"](https?:)?//[^'\"]+['\"][^>]*>", text, re.I)
                   if not re.search(r"\bintegrity\s*=", m.group(0), re.I)]
            if ext:
                line = text.count("\n", 0, ext[0].start()) + 1
                f = self._f("html-cdn-script-without-integrity", p, line,
                            f"{len(ext)} external script(s) without integrity=", ext[0].group(0))
                if f:
                    out.append(f)
        if "mvnw" in kinds and any(l.strip().startswith("distributionUrl") for l in lines) and \
                not any("distributionSha256Sum" in l for l in lines):
            f = self._f("maven-wrapper-no-checksum", p, 1, "distributionUrl without distributionSha256Sum")
            if f:
                out.append(f)

    def _package_json(self, p: Path, out: List[Dict]) -> None:
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
            data = json.loads(text)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        line_of = lambda needle: next((i for i, l in enumerate(text.splitlines(), 1) if needle in l), 1)
        for hook in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
            cmd = str((data.get("scripts") or {}).get(hook, ""))
            if re.search(r"\b(curl|wget|Invoke-WebRequest|iwr)\b|https?://", cmd):
                f = self._f("package-install-script-download", p, line_of(f'"{hook}"'), f'scripts.{hook}: {cmd[:120]}')
                if f:
                    out.append(f)
        loose = []
        for sect in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name, ver in (data.get(sect) or {}).items():
                v = str(ver).strip()
                if re.match(r"(git\+)?http://|git://", v, re.I):
                    f = self._f("package-insecure-dependency-source", p, line_of(f'"{name}"'), f"{name}: {v}")
                    if f:
                        out.append(f)
                elif v in ("*", "latest", "", "x"):
                    loose.append(name)
        if loose:
            f = self._f("package-unpinned-dependency", p, line_of(f'"{loose[0]}"'), "unpinned: " + ", ".join(loose[:10]))
            if f:
                out.append(f)

    def _openapi(self, p: Path, out: List[Dict]) -> None:
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
            if p.suffix.lower() == ".json":
                spec = json.loads(text)
            else:
                import yaml
                spec = yaml.safe_load(text)
        except Exception:
            return
        if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
            return
        line_of = lambda needle: next((i for i, l in enumerate(text.splitlines(), 1) if needle in l), 1)
        comps = spec.get("components") or {}
        schemes = (comps.get("securitySchemes") if isinstance(comps, dict) else None) or spec.get("securityDefinitions") or {}
        ops, unprotected = 0, 0
        for _path, item in (spec.get("paths") or {}).items():
            for method, op in (item or {}).items() if isinstance(item, dict) else []:
                if method.lower() in ("get", "post", "put", "patch", "delete", "head", "options") and isinstance(op, dict):
                    ops += 1
                    if not spec.get("security") and not op.get("security"):
                        unprotected += 1
        if ops and (not schemes or unprotected == ops):
            f = self._f("openapi-no-authentication", p, line_of("paths:") if "paths:" in text else 1,
                        f"{unprotected} of {ops} operation(s) have no security requirement")
            if f:
                out.append(f)
        urls = [str(s.get("url", "")) for s in (spec.get("servers") or []) if isinstance(s, dict)]
        if "http" in [str(x).lower() for x in (spec.get("schemes") or [])]:
            urls.append("http://" + str(spec.get("host", "")))
        for u in urls:
            if u.lower().startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", u, re.I):
                f = self._f("openapi-http-server", p, line_of(u) if u in text else 1, f"server {u}")
                if f:
                    out.append(f)
        for nm, sc in (schemes.items() if isinstance(schemes, dict) else []):
            if not isinstance(sc, dict):
                continue
            if str(sc.get("type", "")).lower() == "apikey" and str(sc.get("in", "")).lower() == "query":
                f = self._f("openapi-apikey-in-query", p, line_of(str(nm)), f"security scheme '{nm}' puts the key in the query")
                if f:
                    out.append(f)
            if str(sc.get("type", "")).lower() == "basic" or str(sc.get("scheme", "")).lower() == "basic":
                f = self._f("openapi-basic-auth", p, line_of(str(nm)), f"security scheme '{nm}' is HTTP Basic")
                if f:
                    out.append(f)

    def _deploy_files(self) -> List[Path]:
        """Source maps and backups sit in build / web folders that the normal scan skips (dist, build ...):
        those folders are looked at here for these two file types only."""
        import os
        if not self.target or not self.target.is_dir():
            return []
        seen = {str(p.resolve()) for p in self.files}
        extra: List[Path] = []
        for cur, dirs, files in os.walk(self.target):
            dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "_dotnet", "_vendored_js", ".scanner_cache")]
            for name in files:
                low = name.lower()
                if low.endswith((".js.map", ".css.map", ".mjs.map")) or BACKUP_RE.search(low):
                    p = Path(cur) / name
                    if str(p.resolve()) not in seen:
                        extra.append(p)
            if len(extra) > 5000:
                break
        return extra

    def run(self) -> List[Dict]:
        out: List[Dict] = []
        maps: Dict[Path, List[Path]] = {}
        for p in self.files + self._deploy_files():
            try:
                kinds = kinds_of(p)
                if not kinds:
                    continue
                if kinds & {"npmrc", "nginx", "shell", "cmd", "html", "tex", "mvnw", "pom", "json"}:
                    self._lines(p, kinds, out)
                if "package" in kinds:
                    self._package_json(p, out)
                if "openapi" in kinds:
                    self._openapi(p, out)
                if "map" in kinds and WEB_DIRS & {x.lower() for x in p.parts}:
                    maps.setdefault(p.parent, []).append(p)
                if "backup" in kinds:
                    f = self._f("backup-file-present", p, 0, f"{p.name} is a backup copy" +
                                (" inside a web folder" if WEB_DIRS & {x.lower() for x in p.parts} else ""))
                    if f:
                        if WEB_DIRS & {x.lower() for x in p.parts}:
                            f["severity"] = "MEDIUM"
                        out.append(f)
            except Exception as e:                       # one odd file must not stop the others
                logger.info(f"  config review skipped {p.name}: {e}")
        for folder, files in maps.items():
            f = self._f("source-map-exposed", files[0], 0,
                        f"{len(files)} source map(s) in {self._rel(folder)} (e.g. {files[0].name})")
            if f:
                out.append(f)
        if out:
            logger.info(f"Config review: {len(out)} finding(s)")
        return out
