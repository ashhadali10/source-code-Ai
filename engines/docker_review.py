"""Deep security review of Dockerfiles, their .dockerignore and docker-compose files.

Trivy (DS-xxx) and Hadolint (DLxxxx) check best practices (latest tag, root user, apt flags ...). This engine
adds what they miss, with an understanding of the file instead of single lines:

  * Dockerfiles are parsed into instructions: parser directives (# escape=`), line continuations, comments
    inside continuations, heredocs (RUN <<EOF), multi-stage builds (FROM ... AS ...).
  * secrets in ENV / ARG / RUN / URLs, secret files copied into the image, `COPY .` checked against the real
    files in the build context and the .dockerignore (also <name>.dockerignore next to the Dockerfile),
  * supply chain: curl | sh, ADD <url> without checksum, http:// downloads, TLS / signature checks disabled,
    pip --extra-index-url,
  * runtime: chmod 777, setuid, SSH server, docker.sock, remote debuggers, debug mode, risky EXPOSE ports,
  * docker-compose: privileged, capabilities, host namespaces, seccomp/apparmor off, secrets in environment,
    database ports on all interfaces, user root.

Rule metadata (severity, CWE, fix text, enabled) lives in rules/docker/docker_rules.yml.
"""

import fnmatch
import logging
import os
import re
import shlex
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent.parent
RULES_FILE = APP_DIR / "rules" / "docker" / "docker_rules.yml"
TOOL = "docker-review"

COMPOSE_RE = re.compile(r"^(docker-)?compose([._-][\w.-]+)?\.ya?ml$", re.I)

_SECRET_KEY = re.compile(
    r"(?i)(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|auth[_-]?key|credential|jwt|bearer|signing[_-]?key|encryption[_-]?key|conn(ection)?[_-]?str)")
_NOT_SECRET_KEY = re.compile(r"(?i)(_file|_path|_dir|_url|_uri|_host|_port|_user(name)?|_enabled|_length|_header|"
                             r"_policy|_type|_name|_expir\w*|_ttl|_timeout|_algorithm|_mode|_endpoint)$")
_PLACEHOLDER = re.compile(r"(?i)^(<.*>|\*+|x{3,}|\.{3}|null|none|nil|false|true|0|1|yes|no|changeme|change_me|"
                          r"change-me|your[_-].*|replace[_-]?me|todo|example|placeholder)$")
_URL_CREDS = re.compile(r"\b[a-z][a-z0-9+.-]*://([^/\s:@'\"]+):([^@\s/'\"]+)@", re.I)
_PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(\w+/)*((ba|z|da|k|a)?sh|python[0-9.]*|perl|ruby|node)\b|"
                         r"(?i:\b(iex|Invoke-Expression)\b[^\n]*\b(DownloadString|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b)|"
                         r"(?i:\b(DownloadString|iwr|Invoke-WebRequest|irm)\b[^\n]*\|\s*(iex|Invoke-Expression)\b)")
_HTTP_FETCH = re.compile(r"\b(curl|wget|fetch|aria2c|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Start-BitsTransfer|"
                         r"DownloadFile|DownloadString|certutil)\b[^\n|;&]*\bhttp://(?!(localhost|127\.0\.0\.1|0\.0\.0\.0)\b)", re.I)
_TLS_OFF = [
    (re.compile(r"\bcurl\b[^\n|;&]*\s(-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?=\s|$)"), "curl -k / --insecure"),
    (re.compile(r"\bwget\b[^\n|;&]*--no-check-certificate"), "wget --no-check-certificate"),
    (re.compile(r"(?i)\bstrict-ssl\s*(=|\s)\s*false\b"), "npm strict-ssl false"),
    (re.compile(r"(?i)\bhttp\.sslverify\s*(=|\s)\s*false\b"), "git http.sslVerify false"),
    (re.compile(r"(?i)\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b"), "NODE_TLS_REJECT_UNAUTHORIZED=0"),
    (re.compile(r"(?i)\bPYTHONHTTPSVERIFY\s*=\s*['\"]?0\b"), "PYTHONHTTPSVERIFY=0"),
    (re.compile(r"(?i)\bGIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)\b"), "GIT_SSL_NO_VERIFY"),
    (re.compile(r"--trusted-host\b"), "pip --trusted-host"),
    (re.compile(r"(?i)\bPIP_TRUSTED_HOST\s*="), "PIP_TRUSTED_HOST"),
    (re.compile(r"(?i)\b(CURL_CA_BUNDLE|REQUESTS_CA_BUNDLE)\s*=\s*(\"\"|''|\s|$)"), "empty CA bundle"),
    (re.compile(r"(?i)-Dcom\.sun\.net\.ssl\.checkRevocation=false|-Djdk\.internal\.httpclient\.disableHostnameVerification"),
     "Java TLS checks off"),
]
_SIG_OFF = re.compile(r"--allow-unauthenticated|--allow-untrusted|--nogpgcheck|--no-gpg-check|--nosignature|"
                      r"--nodigest|AllowUnauthenticated\s+\"?true|--force-yes")
_CHMOD_777 = re.compile(r"\bchmod\s+(-\w+\s+)*(0?777|a\+rwx|ugo\+rwx|o\+w|a\+w)\b")
_SETUID = re.compile(r"\bchmod\s+(-\w+\s+)*([ug]+\+s|[2467][0-7]{3})\b")
_SSH_PKG = re.compile(r"\b(apt-get|apt|apk|yum|dnf|microdnf|zypper)\b[^\n]*\b(openssh-server|dropbear)\b")
_RUN_CRED = [
    re.compile(r"\becho\s+['\"]?[\w.-]+:[^\s$'\"|]{3,}['\"]?\s*\|\s*(sudo\s+)?chpasswd"),
    re.compile(r"\buseradd\b[^\n]*\s-p\s+['\"]?(?!\$)[^\s'\"]{3,}"),
    re.compile(r"\bmysql(admin|dump)?\b[^\n]*\s-p(?!\$)[^\s'\"$]{3,}"),
    re.compile(r"--password[= ](?!\$)['\"]?[^\s'\"$]{3,}"),
    re.compile(r"\bcurl\b[^\n]*\s(-u|--user)\s+['\"]?[\w.@-]+:(?!\$)[^\s'\"]{3,}"),
    re.compile(r"(?i)_authToken\s*=\s*(?!\$)[^\s'\"]{8,}"),
    re.compile(r"(?i)\bexport\s+\w*(PASSWORD|TOKEN|SECRET|API_KEY)\w*=(?!\$)['\"]?[^\s'\"]{4,}"),
]
_JDWP = re.compile(r"-agentlib:jdwp|-Xrunjdwp|-Xdebug\b|--inspect(-brk)?=(0\.0\.0\.0|\*|\[::\])")
_DEBUG_ENV = re.compile(r"(?i)^(FLASK_DEBUG|DJANGO_DEBUG|DEBUG|APP_DEBUG)$|^(NODE_ENV|ASPNETCORE_ENVIRONMENT|DOTNET_ENVIRONMENT|"
                        r"RAILS_ENV|APP_ENV|SPRING_PROFILES_ACTIVE)$")
_DEBUG_VALUE = re.compile(r"(?i)^(1|true|yes|on|development|dev|debug)$")
RISKY_PORTS = {"22": "SSH", "23": "Telnet", "2375": "Docker API without TLS", "3389": "RDP", "5900": "VNC",
               "5005": "Java debug (JDWP)", "9229": "Node.js inspector"}
DB_PORTS = {"3306": "MySQL", "5432": "PostgreSQL", "1433": "SQL Server", "1521": "Oracle", "27017": "MongoDB",
            "6379": "Redis", "9200": "Elasticsearch", "11211": "Memcached", "5984": "CouchDB", "2375": "Docker API",
            "15672": "RabbitMQ admin", "8161": "ActiveMQ admin"}
SENSITIVE_NAMES = [".env", ".env.*", "*.env", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "*.pem", "*.key",
                   "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
                   ".dockercfg", "credentials", "credentials.*", "*secret*.json", "*secret*.yml", "*secret*.yaml",
                   "kubeconfig", "*.ovpn", "htpasswd", ".htpasswd", "terraform.tfstate*", "*.tfvars",
                   "settings-security.xml", "*.keytab", "*.ppk", "service-account*.json", "*.gpg"]
SENSITIVE_DIRS = {".git", ".ssh", ".aws", ".kube", ".gnupg", ".docker", "secrets"}
SAFE_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist", "example.env", "sample.env"}
DEFAULT_RULES = {}                 # filled from the YAML (so the engine also works if the file is missing)


EOL_FILE = APP_DIR / "rules" / "docker" / "eol_images.yml"
OFFICIAL_IMAGES = [
    "alpine", "ubuntu", "debian", "centos", "fedora", "busybox", "almalinux", "rockylinux", "amazonlinux", "oraclelinux",
    "nginx", "httpd", "tomcat", "node", "python", "golang", "openjdk", "eclipse-temurin", "amazoncorretto", "maven",
    "gradle", "redis", "postgres", "mysql", "mariadb", "mongo", "rabbitmq", "elasticsearch", "kibana", "logstash",
    "jenkins", "php", "ruby", "rust", "perl", "haproxy", "traefik", "memcached", "consul", "vault", "registry",
    "docker", "sonarqube", "wordpress", "nextcloud", "ghost", "drupal", "joomla", "zookeeper", "cassandra",
    "influxdb", "grafana", "telegraf", "couchdb", "neo4j", "solr", "kong", "caddy", "wildfly", "jetty", "flink",
    "spark", "kafka", "elixir", "erlang", "swift", "julia", "clojure", "groovy", "kotlin", "scratch", "buildpack-deps",
]
BUILD_IMAGES = ("maven", "gradle", "golang", "rust", "gcc", "buildpack-deps", "sbt", "ant", "clojure")
_SHA_STRONG = re.compile(r"\b(sha256sum|sha384sum|sha512sum|shasum\s+-a\s*(256|384|512)|gpg\s+(--batch\s+)?--verify|"
                         r"cosign\s+verify|minisign\s+-V|--checksum[= ]|Get-FileHash)\b", re.I)
_SHA_WEAK = re.compile(r"\b(md5sum|sha1sum|shasum(\s+-a\s*1)?(?!\s+-a))\b\s+(-c|--check)\b|\bmd5\s+-c\b")
_DOWNLOAD_TO_FILE = re.compile(r"\b(curl|wget)\b[^\n;&|]*\s(-o|-O|--output|--output-document)(\s+|=)(\S+)")
_EXECUTE_FILE = re.compile(r"\bchmod\s+(\+x|[0-7]*[1357][0-7]*|u\+x|a\+x)\b|\b(dpkg\s+-i|rpm\s+-[iU]|apk\s+add\s+--allow-untrusted|"
                           r"sh\s+\S+\.sh|bash\s+\S+\.sh|\./\S+|msiexec|Start-Process)\b")
_NOPASSWD = re.compile(r"NOPASSWD\s*:", re.I)
_WEAK_CRYPTO = re.compile(r"(?i)update-crypto-policies\s+--set\s+(LEGACY|DEFAULT:SHA1)|SECLEVEL\s*=\s*[01]\b|"
                          r"MinProtocol\s*=\s*(TLSv1(\.0|\.1)?|SSLv3)\b|-Djdk\.tls\.disabledAlgorithms=\s*(\\\\|\s|$)|"
                          r"jdk\.tls\.disabledAlgorithms\s*=\s*$|ssl_protocols[^;]*\b(SSLv3|TLSv1(\.0|\.1)?)\b(?!\.)")
_SEC_OFF = re.compile(r"(?i)\bsetenforce\s+0\b|SELINUX=disabled|\bufw\s+disable\b|systemctl\s+(disable|stop|mask)\s+"
                      r"(apparmor|firewalld|auditd|ufw)\b|aa-teardown|\biptables\s+-F\b")
_UNSAFE_PERM = re.compile(r"--unsafe-perm(\s*=\s*true)?\b|unsafe-perm\s+true")
_SSH_NOCHECK = re.compile(r"(?i)StrictHostKeyChecking\s*[= ]\s*no\b|UserKnownHostsFile\s*[= ]\s*/dev/null")
_UMASK = re.compile(r"\bumask\s+0*0?00\b")
_BK_INSECURE = re.compile(r"--security=insecure|--network=host")
_JMX = re.compile(r"com\.sun\.management\.jmxremote\.(authenticate|ssl)=false")
_RM = re.compile(r"\brm\s+(-[a-zA-Z]+\s+)*([^\n;&|]+)")
_REDIRECT_TO = re.compile(r">>?\s*['\"]?([^\s'\";&|]+)")


def _load_eol() -> Dict:
    try:
        import yaml
        return yaml.safe_load(EOL_FILE.read_text(encoding="utf-8")) or {}
    except Exception as e:                                      # pragma: no cover - missing / broken file
        logger.info(f"EOL table not readable ({e}) - end-of-life base image check skipped")
        return {}


def parse_image(ref: str) -> Tuple[str, str, str]:
    """'docker.io/library/python:3.9-slim@sha256:..' -> ('python', '3.9-slim', 'sha256:..');
    'mcr.microsoft.com/dotnet/aspnet:8.0' -> ('mcr.microsoft.com/dotnet/aspnet', '8.0', '')."""
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    tag = ""
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
    for prefix in ("docker.io/library/", "docker.io/", "index.docker.io/library/", "library/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
            break
    return ref.lower(), tag, digest


def _levenshtein1(a: str, b: str) -> bool:
    """True when a and b differ by exactly one insert / delete / substitute / swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]]
                                  and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def _version_keys(tag: str) -> List[str]:
    m = re.match(r"^v?(\d+(?:\.\d+)*)", tag)
    if not m:
        return []
    parts = m.group(1).split(".")
    return [".".join(parts[:n]) for n in range(len(parts), 0, -1)]


def _load_rules() -> Dict[str, Dict]:
    try:
        import yaml
        data = yaml.safe_load(RULES_FILE.read_text(encoding="utf-8")) or {}
        return {k: v for k, v in (data.get("rules") or {}).items() if isinstance(v, dict)}
    except Exception as e:                                      # pragma: no cover - missing / broken rules file
        logger.warning(f"Docker rules file not readable ({e}) - built-in defaults are used")
        return {}


# ───────────────────────────── Dockerfile parsing ─────────────────────────────

class Instruction:
    __slots__ = ("keyword", "args", "line", "end_line", "stage", "raw")

    def __init__(self, keyword, args, line, end_line, stage, raw):
        self.keyword, self.args, self.line, self.end_line, self.stage, self.raw = keyword, args, line, end_line, stage, raw


def parse_dockerfile(text: str) -> List[Instruction]:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    escape = "\\"
    for ln in lines[:10]:                                       # parser directives come first
        m = re.match(r"^\s*#\s*escape\s*=\s*(\S)\s*$", ln, re.I)
        if m:
            escape = m.group(1)
            break
        if ln.strip() and not ln.strip().startswith("#"):
            break
    out: List[Instruction] = []
    stage = -1
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i
        parts = []
        cur = raw
        while True:
            body = cur.rstrip()
            if body.endswith(escape) and not body.endswith(escape * 2):
                parts.append(body[:-1])
                i += 1
                while i < len(lines) and (not lines[i].strip() or lines[i].strip().startswith("#")):
                    i += 1                                          # comments / blank lines inside a continuation
                if i >= len(lines):
                    break
                cur = lines[i]
                continue
            parts.append(body)
            break
        logical = " ".join(p.strip() for p in parts)
        # heredoc: RUN <<EOF ... EOF (BuildKit)
        for marker in re.findall(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", logical):
            j = i + 1
            body = []
            while j < len(lines) and lines[j].strip() != marker:
                body.append(lines[j])
                j += 1
            logical += "\n" + "\n".join(body)
            i = j
        i += 1
        kw, _, args = logical.partition(" ")
        kw = kw.upper()
        if kw == "FROM":
            stage += 1
        out.append(Instruction(kw, args.strip(), start + 1, i, max(stage, 0), logical))
    return out


def _env_pairs(args: str) -> List[Tuple[str, str]]:
    """ENV / ARG arguments -> [(key, value)]; value '' when no default."""
    try:
        tokens = shlex.split(args, posix=True)
    except ValueError:
        tokens = args.split()
    if not tokens:
        return []
    if "=" not in tokens[0]:                                    # legacy: ENV KEY value with spaces
        return [(tokens[0], " ".join(tokens[1:]))] if len(tokens) > 1 else [(tokens[0], "")]
    out = []
    for t in tokens:
        k, sep, v = t.partition("=")
        out.append((k, v if sep else ""))
    return out


def _is_literal(value: str) -> bool:
    v = value.strip().strip("'\"")
    return bool(v) and not v.startswith("$") and "${" not in v and not _PLACEHOLDER.match(v)


def _mask(value: str) -> str:
    v = value.strip().strip("'\"")
    return (v[:2] + "*" * max(3, len(v) - 4) + v[-2:]) if len(v) > 6 else "***"


# ───────────────────────────── .dockerignore ─────────────────────────────

class IgnoreRules:
    """The .dockerignore format: one glob per line, ** for any depth, leading ! re-includes, last match wins."""

    def __init__(self, text: Optional[str]):
        self.present = text is not None
        self.rules: List[Tuple[bool, str]] = []
        for ln in (text or "").splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            neg = ln.startswith("!")
            pat = ln[1:].strip() if neg else ln
            pat = pat.lstrip("/").rstrip("/")
            if pat.startswith("./"):
                pat = pat[2:]
            if pat:
                self.rules.append((neg, pat))

    @staticmethod
    def _match(rel: str, pat: str) -> bool:
        rx = re.escape(pat).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*") \
            .replace(r"\?", "[^/]")
        if re.fullmatch(rx, rel):
            return True
        # a pattern matching a directory excludes everything below it
        parts = rel.split("/")
        return any(re.fullmatch(rx, "/".join(parts[:n])) for n in range(1, len(parts)))

    def ignored(self, rel: str) -> bool:
        state = False
        for neg, pat in self.rules:
            if self._match(rel, pat):
                state = not neg
        return state


def _sensitive(name: str) -> bool:
    low = name.lower()
    if low in SAFE_NAMES:
        return False
    return any(fnmatch.fnmatch(low, p) for p in SENSITIVE_NAMES)


def _context_secrets(context: Path, ignore: IgnoreRules, limit: int = 40000) -> List[str]:
    """Secret files / folders in the build context that a `COPY .` would put into the image."""
    found: List[str] = []
    seen = 0
    for root, dirs, files in os.walk(context):
        rel_root = Path(root).relative_to(context).as_posix()
        rel_root = "" if rel_root == "." else rel_root
        keep = []
        for d in dirs:
            rel = f"{rel_root}/{d}" if rel_root else d
            if ignore.ignored(rel):
                continue
            if d.lower() in SENSITIVE_DIRS:
                found.append(rel + "/")
                continue
            if d in ("node_modules", "_dotnet", "_vendored_js", "__pycache__"):
                continue
            keep.append(d)
        dirs[:] = keep
        for f in files:
            seen += 1
            if seen > limit:
                return found
            rel = f"{rel_root}/{f}" if rel_root else f
            if _sensitive(f) and not ignore.ignored(rel):
                found.append(rel)
    return found


def _ignore_file_for(dockerfile: Path) -> Tuple[Optional[Path], Optional[str]]:
    per_file = dockerfile.parent / (dockerfile.name + ".dockerignore")          # BuildKit: <Dockerfile>.dockerignore
    for p in (per_file, dockerfile.parent / ".dockerignore"):
        if p.is_file():
            try:
                return p, p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
    return None, None


# ───────────────────────────── the engine ─────────────────────────────

class DockerReviewEngine:
    def __init__(self, dockerfiles: Iterable[Path], compose_files: Iterable[Path] = (), target: str = ""):
        self.dockerfiles = [Path(p) for p in dockerfiles]
        self.compose_files = [Path(p) for p in compose_files]
        self.target = Path(target) if target else None
        self.rules = _load_rules()
        self.eol = _load_eol()
        self.ok = True
        self.error = ""

    # ── helpers
    def _rel(self, p: Path) -> str:
        if self.target:
            try:
                return str(p.resolve().relative_to(self.target.resolve()))
            except ValueError:
                pass
        return str(p)

    def _finding(self, rule: str, path: Path, line: int, detail: str, language: str = "dockerfile",
                 evidence: str = "", severity: Optional[str] = None) -> Optional[Dict]:
        meta = self.rules.get(rule, {})
        if meta.get("enabled") is False:
            return None
        return {
            "tool": TOOL, "language": language, "lane": None,
            "rule_id": f"{TOOL}.{rule}",
            "vulnerability_name": meta.get("title") or rule.replace("-", " ").title(),
            "severity": str(severity or meta.get("severity") or "MEDIUM").upper(),
            "confidence": "HIGH",
            "relative_path": self._rel(path), "absolute_path": str(path.resolve()),
            "line": int(line or 0), "column": 0,
            "message": (detail.rstrip(". ") + ". " + str(meta.get("fix") or "")).strip(),
            "remediation_hint": str(meta.get("fix") or ""),
            "cwe": str(meta.get("cwe") or "Unknown"), "owasp": "A05:2021 - Security Misconfiguration",
            "evidence": evidence[:300],
        }

    # ── base images
    def _eol_date(self, family: str, tag: str) -> Tuple[str, str]:
        """(end-of-life date, matched version) for image family + tag, ('', '') when unknown / supported."""
        info = (self.eol.get("images") or {}).get(family) or {}
        if info.get("all"):
            return str(info["all"]), tag or "any"
        versions = {str(k): str(v) for k, v in (info.get("versions") or {}).items()}
        for key in _version_keys(tag):
            if key in versions:
                return versions[key], key
        return "", ""

    def _check_base_image(self, path: Path, it: "Instruction", ref: str, is_final: bool, aliases: set,
                          add) -> None:
        import datetime as _dt
        if not ref or ref.lower() == "scratch" or ref in aliases or ref.startswith("$"):
            return
        name, tag, digest = parse_image(ref)
        family = "dotnet" if "/dotnet/" in name or name.startswith("dotnet/") else name
        today = _dt.date.today().isoformat()
        sev = None if is_final else "LOW"
        stage_note = "" if is_final else " (build stage only)"
        checked = []
        date, version = self._eol_date(family, tag)
        if date:
            checked.append((family, version, date))
        # OS release named inside the tag: python:3.9-slim-buster, node:16-alpine3.16
        for token in re.split(r"[-_]", tag.lower()):
            for distro in ("debian", "ubuntu"):
                code = ((self.eol.get("images") or {}).get(distro) or {}).get("codenames") or {}
                if token in code and distro != family:
                    d, v = self._eol_date(distro, str(code[token]))
                    if d:
                        checked.append((distro, f"{v} ({token})", d))
            m = re.match(r"^alpine(\d+\.\d+)", token)
            if m and family != "alpine":
                d, v = self._eol_date("alpine", m.group(1))
                if d:
                    checked.append(("alpine", v, d))
        if family in ("ubuntu", "debian"):
            code = ((self.eol.get("images") or {}).get(family) or {}).get("codenames") or {}
            first = tag.split("-")[0].lower()
            if first in code:
                d, v = self._eol_date(family, str(code[first]))
                if d:
                    checked.append((family, f"{v} ({first})", d))
        java = [str(x) for x in (self.eol.get("java_images") or [])]
        if name in java:
            m = re.match(r"^(\d+)", tag)
            if m and int(m.group(1)) not in [int(x) for x in (self.eol.get("java_lts") or [])]:
                checked.append(("java", m.group(1) + " (not an LTS release)", "2000-01-01"))
        for fam, ver, d in checked:
            if d <= today:
                why = (f"Java {ver} gets no updates after its short support window" if fam == "java"
                       else f"{fam} {ver} reached end of life on {d}")
                add("eol-base-image", path, it.line, f"FROM {ref}: {why}{stage_note}", evidence=it.raw, severity=sev)
        dep = (self.eol.get("deprecated") or {}).get(name)
        if dep:
            add("deprecated-base-image", path, it.line, f"FROM {ref}{stage_note}: {dep}", evidence=it.raw,
                severity=sev)
        base = name.rsplit("/", 1)[-1]
        if "/" not in name and base not in OFFICIAL_IMAGES and len(base) >= 4:
            near = next((o for o in OFFICIAL_IMAGES if len(o) >= 4 and _levenshtein1(base, o)), "")
            if near:
                add("base-image-typosquat", path, it.line, f"FROM {ref}: '{base}' is one letter away from the "
                    f"official image '{near}'", evidence=it.raw)
        if base in ("docker",) and "dind" in tag:
            add("docker-in-docker-image", path, it.line, f"FROM {ref}", evidence=it.raw)
        if is_final and (base in BUILD_IMAGES or "/dotnet/sdk" in name or name.endswith("dotnet/sdk")):
            add("build-tools-in-final-image", path, it.line, f"The running image is built FROM {ref}",
                evidence=it.raw)
        if is_final and not digest:
            add("base-image-not-pinned", path, it.line, f"FROM {ref} has no @sha256 digest", evidence=it.raw)

    # ── Dockerfile checks
    def review_dockerfile(self, path: Path) -> List[Dict]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.error = f"{path.name}: {e}"
            return []
        ins = parse_dockerfile(text)
        file_lines = text.replace("\r\n", "\n").split("\n")
        out: List[Dict] = []
        add = lambda *a, **k: out.append(f) if (f := self._finding(*a, **k)) else None

        def line_in(it: Instruction, needle: str) -> int:
            """The physical line of `needle` inside a multi-line instruction (ENV A=1 \\ B=2)."""
            for n in range(it.line - 1, min(it.end_line, len(file_lines))):
                if needle in file_lines[n]:
                    return n + 1
            return it.line
        copies_context = []
        final_stage = max((i.stage for i in ins), default=0)
        aliases: set = set()
        created: Dict[int, set] = {}                      # stage -> secret file names put into a layer
        for it in ins:
            kw, args, raw = it.keyword, it.args, it.raw
            if kw == "ONBUILD":                           # checked like the instruction it will run later
                inner = args.split(None, 1)
                kw, args = (inner[0].upper(), inner[1] if len(inner) > 1 else "") if inner else ("", "")
            if kw == "FROM":
                toks = [t for t in args.split() if not t.startswith("--")]
                ref = toks[0] if toks else ""
                self._check_base_image(path, it, ref, it.stage == final_stage, aliases, add)
                if len(toks) >= 3 and toks[1].upper() == "AS":
                    aliases.add(toks[2])
                continue
            if kw in ("ENV", "ARG"):
                for key, value in _env_pairs(args):
                    secretish = _SECRET_KEY.search(key) and not _NOT_SECRET_KEY.search(key)
                    at = line_in(it, key)
                    if kw == "ENV" and secretish and _is_literal(value):
                        add("secret-in-env", path, at, f"ENV {key} is set to a literal value ({_mask(value)})",
                            evidence=f"ENV {key}={_mask(value)}")
                    elif kw == "ARG" and secretish and _is_literal(value):
                        add("secret-in-arg-default", path, at, f"ARG {key} has a literal default ({_mask(value)})",
                            evidence=f"ARG {key}={_mask(value)}")
                    elif kw == "ARG" and secretish:
                        add("secret-build-arg", path, at, f"Build-arg {key} carries a secret",
                            evidence=f"ARG {key}")
                    m = _URL_CREDS.search(value)
                    if m and _is_literal(m.group(2)):
                        add("credentials-in-url", path, at, f"{kw} {key} contains user:password@ in a URL",
                            evidence=f"{kw} {key}=...{m.group(1)}:***@...")
                    if kw == "ENV" and _DEBUG_ENV.match(key) and _DEBUG_VALUE.match(value.strip().strip("'\"")):
                        add("debug-mode-enabled", path, at, f"ENV {key}={value.strip()}", evidence=raw)
            if kw in ("RUN", "ENV", "CMD", "ENTRYPOINT", "ARG"):
                for rx, label in _TLS_OFF:
                    if rx.search(raw):
                        add("tls-verification-disabled", path, it.line, f"{label} in {kw}", evidence=raw)
                        break
                if _JDWP.search(raw) and kw in ("ENV", "CMD", "ENTRYPOINT", "RUN"):
                    add("remote-debug-enabled", path, it.line, f"Remote debugger switched on in {kw}", evidence=raw)
            if kw in ("RUN", "ENV", "CMD", "ENTRYPOINT") and _JMX.search(raw):
                add("jmx-unauthenticated", path, it.line, "JMX remote access with authenticate=false / ssl=false",
                    evidence=raw, severity=None if "authenticate=false" in raw else "MEDIUM")
            if kw == "RUN":
                lead = []
                for t in args.split():                    # RUN --mount=... --security=insecure <command>
                    if not t.startswith("--"):
                        break
                    lead.append(t)
                bk = [t for t in lead if t in ("--security=insecure", "--network=host")]
                if bk:
                    add("buildkit-insecure", path, it.line, "BuildKit RUN option " + ", ".join(bk), evidence=raw,
                        severity=None if "--security=insecure" in bk else "LOW")
                if not _PIPE_SHELL.search(raw):
                    dl = _DOWNLOAD_TO_FILE.search(raw)
                    if dl and _EXECUTE_FILE.search(raw[dl.end():]) and not _SHA_STRONG.search(raw):
                        add("download-run-without-verification", path, it.line,
                            f"{dl.group(4)} is downloaded and then run / installed without a checksum check",
                            evidence=raw)
                if _SHA_WEAK.search(raw) and not _SHA_STRONG.search(raw):
                    add("weak-checksum", path, it.line, "The download is verified with MD5 / SHA-1", evidence=raw)
                if _NOPASSWD.search(raw):
                    add("passwordless-sudo", path, it.line, "A NOPASSWD sudo rule is written", evidence=raw)
                if _WEAK_CRYPTO.search(raw):
                    add("weak-crypto-config", path, it.line, "The system crypto settings are weakened", evidence=raw)
                if _SEC_OFF.search(raw):
                    add("security-feature-disabled", path, it.line, "A security feature is switched off", evidence=raw)
                if _UNSAFE_PERM.search(raw):
                    add("npm-unsafe-perm", path, it.line, "npm runs package scripts as root (--unsafe-perm)", evidence=raw)
                if _SSH_NOCHECK.search(raw):
                    add("ssh-host-key-check-disabled", path, it.line, "SSH host key checking is turned off", evidence=raw)
                if _UMASK.search(raw):
                    add("permissive-umask", path, it.line, "umask 000 is set", evidence=raw)
                # a secret written into a layer by this RUN (echo token > ~/.npmrc) ...
                made_here = {Path(m.group(1)).name.lower() for m in _REDIRECT_TO.finditer(raw)
                             if _sensitive(Path(m.group(1)).name)}
                # ... or deleted here although an EARLIER layer added it
                for m in _RM.finditer(raw):
                    for target in m.group(2).split():
                        nm = Path(target.strip("'\"")).name.lower()
                        if nm and nm in created.get(it.stage, set()) and nm not in made_here:
                            add("secret-removed-in-later-layer", path, it.line,
                                f"{target} is deleted here, but an earlier layer already contains it", evidence=raw)
                created.setdefault(it.stage, set()).update(made_here)
            if kw == "RUN":
                if _PIPE_SHELL.search(raw):
                    add("curl-pipe-shell", path, it.line, "A downloaded script is executed directly", evidence=raw)
                if _HTTP_FETCH.search(raw):
                    add("cleartext-download", path, it.line, "File downloaded over http://", evidence=raw)
                if _SIG_OFF.search(raw):
                    add("package-signature-disabled", path, it.line, "Package manager told to skip signature checks",
                        evidence=raw)
                if re.search(r"--extra-index-url\b", raw):
                    add("pip-extra-index-url", path, it.line, "pip uses --extra-index-url", evidence=raw)
                if _CHMOD_777.search(raw):
                    add("world-writable-permissions", path, it.line, "Files are made world-writable", evidence=raw)
                if _SETUID.search(raw):
                    add("setuid-bit", path, it.line, "A setuid / setgid bit is set", evidence=raw)
                if _SSH_PKG.search(raw):
                    add("ssh-server-in-image", path, it.line, "An SSH server package is installed", evidence=raw)
                for rx in _RUN_CRED:
                    if rx.search(raw):
                        add("credential-in-run", path, it.line, "A password / token is written in the command",
                            evidence=_URL_CREDS.sub(lambda m: m.group(0).split("//")[0] + "//***:***@", raw))
                        break
                m = _URL_CREDS.search(raw)
                if m and _is_literal(m.group(2)) and not any(rx.search(raw) for rx in _RUN_CRED):
                    add("credentials-in-url", path, it.line, "A URL with user:password@ is used in RUN",
                        evidence=_URL_CREDS.sub(lambda mm: mm.group(0).split("//")[0] + "//***:***@", raw))
            if kw == "ADD":
                srcs = [t for t in args.split() if not t.startswith("--")]
                if srcs and re.match(r"(?i)https?://", srcs[0]) and "--checksum" not in args:
                    if srcs[0].lower().startswith("http://"):
                        add("cleartext-download", path, it.line, f"ADD downloads {srcs[0]} over http://", evidence=raw)
                    else:
                        add("add-remote-url", path, it.line, f"ADD downloads {srcs[0]} without --checksum", evidence=raw)
            if kw in ("COPY", "ADD"):
                from_stage = "--from=" in args
                m = re.search(r"--chmod=(\S+)", args)
                if m and re.fullmatch(r"0?[0-7]?77[67]|0?666|a\+rwx|ugo\+rwx|o\+w", m.group(1)):
                    add("world-writable-permissions", path, it.line, f"{kw} --chmod={m.group(1)}", evidence=raw)
                tokens = [t for t in re.split(r"\s+", args.replace("[", " ").replace("]", " ").replace(",", " "))
                          if t and not t.startswith("--")]
                tokens = [t.strip("'\"") for t in tokens]
                srcs = tokens[:-1] if len(tokens) > 1 else tokens
                dest = tokens[-1] if len(tokens) > 1 else ""
                for s in srcs:
                    base = s.rstrip("/").rsplit("/", 1)[-1]
                    if _sensitive(base) or base.lower() in SENSITIVE_DIRS:
                        add("sensitive-file-copied", path, it.line,
                            f"{kw} copies {s} into the image" + (" from an earlier build stage" if from_stage else ""),
                            evidence=raw)
                        created.setdefault(it.stage, set()).add(base.lower())
                        if dest and not dest.endswith("/"):
                            created[it.stage].add(Path(dest).name.lower())
                    if s in (".", "./", "*", "./*", "**") and not from_stage:
                        copies_context.append(it)
            if kw == "VOLUME" and "docker.sock" in raw:
                add("docker-socket-mounted", path, it.line, "VOLUME for /var/run/docker.sock", evidence=raw)
            if kw == "EXPOSE":
                for port in re.findall(r"\b(\d{2,5})(?:/(?:tcp|udp))?\b", args):
                    if port in RISKY_PORTS:
                        add("risky-port-exposed", path, it.line, f"EXPOSE {port} ({RISKY_PORTS[port]})", evidence=raw)
        if copies_context:
            out += self._context_check(path, copies_context[0])
        return out

    def _context_check(self, dockerfile: Path, it: Instruction) -> List[Dict]:
        ign_path, ign_text = _ignore_file_for(dockerfile)
        ignore = IgnoreRules(ign_text)
        secrets = _context_secrets(dockerfile.parent, ignore)
        out: List[Dict] = []
        if secrets:
            shown = ", ".join(secrets[:8]) + (f" and {len(secrets) - 8} more" if len(secrets) > 8 else "")
            where = f"{ign_path.name} does not exclude them" if ign_path else "there is no .dockerignore"
            f = self._finding("context-secrets-not-ignored", dockerfile, it.line,
                              f"`{it.keyword} {it.args}` copies {shown} into the image ({where})", evidence=it.raw)
            if f:
                out.append(f)
        elif not ign_path:
            f = self._finding("no-dockerignore", dockerfile, it.line,
                              f"`{it.keyword} {it.args}` copies the whole folder and there is no .dockerignore",
                              evidence=it.raw)
            if f:
                out.append(f)
        return out

    # ── docker-compose checks
    def review_compose(self, path: Path) -> List[Dict]:
        try:
            import yaml
            text = path.read_text(encoding="utf-8", errors="replace")
            data = yaml.safe_load(text) or {}
        except Exception as e:
            logger.info(f"  {path.name}: not readable as YAML ({e}) - compose checks skipped")
            return []
        services = data.get("services") if isinstance(data, dict) else None
        if not isinstance(services, dict):
            return []
        lines = text.splitlines()
        out: List[Dict] = []

        def line_of(service: str, needle: str) -> int:
            start = next((i for i, ln in enumerate(lines) if re.match(r"^\s*" + re.escape(service) + r"\s*:", ln)), 0)
            for i in range(start, len(lines)):
                if needle in lines[i]:
                    return i + 1
            return start + 1

        def add(rule, service, needle, detail, evidence=""):
            f = self._finding(rule, path, line_of(service, needle), f"Service '{service}': {detail}",
                              language="docker-compose", evidence=evidence or needle)
            if f:
                out.append(f)

        for name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            name = str(name)
            if svc.get("privileged") is True:
                add("compose-privileged", name, "privileged", "privileged: true")
            for vol in svc.get("volumes") or []:
                text_vol = vol if isinstance(vol, str) else str((vol or {}).get("source", "")) if isinstance(vol, dict) else ""
                if "docker.sock" in text_vol:
                    add("docker-socket-mounted", name, "docker.sock", f"mounts {text_vol}")
            for key in ("network_mode", "pid", "ipc", "userns_mode", "uts", "cgroup"):
                if str(svc.get(key, "")).lower() == "host":
                    add("compose-host-namespace", name, key, f"{key}: host")
            image = str(svc.get("image") or "")
            if image and not svc.get("build"):
                _n, _t, _d = parse_image(image)
                if not _d and (not _t or _t == "latest") and "${" not in image:
                    add("compose-image-unpinned", name, "image", f"image: {image}")
            for vol in svc.get("volumes") or []:
                src = vol.split(":", 1)[0] if isinstance(vol, str) else str((vol or {}).get("source", "")) \
                    if isinstance(vol, dict) else ""
                norm = src.rstrip("/") or "/"
                if norm in ("/", "/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/lib/docker", "/var/run",
                            "/run", "/home", "/usr", "/bin", "/sbin", "/lib") or norm.endswith((".ssh", ".aws", ".kube")) \
                        or norm.startswith(("/etc/", "/proc/", "/sys/", "/root/")):
                    if "docker.sock" not in src:
                        add("compose-host-path-mount", name, src, f"mounts host path {src}")
            for dev in svc.get("devices") or []:
                add("compose-device-mapped", name, str(dev).split(":")[0], f"devices: {dev}")
            build = svc.get("build") if isinstance(svc.get("build"), dict) else {}
            bargs = build.get("args") or {}
            bpairs = bargs.items() if isinstance(bargs, dict) else [tuple((str(e) + "=").split("=", 1)) for e in bargs]
            for k, v in bpairs:
                k, v = str(k), "" if v is None else str(v).rstrip("=") if not isinstance(bargs, dict) else str(v)
                if _SECRET_KEY.search(k) and not _NOT_SECRET_KEY.search(k) and _is_literal(v):
                    add("compose-secret-in-build-args", name, k, f"build arg {k} = {_mask(v)}", evidence=f"{k}={_mask(v)}")
            for cap in svc.get("cap_add") or []:
                if str(cap).upper().removeprefix("CAP_") in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE",
                                                       "DAC_READ_SEARCH", "SYS_RAWIO"):
                    add("compose-dangerous-capability", name, str(cap), f"cap_add: {cap}")
            for opt in svc.get("security_opt") or []:
                if re.search(r"(seccomp|apparmor)[:=]unconfined|no-new-privileges[:=]false", str(opt), re.I):
                    add("compose-security-profile-disabled", name, str(opt).split(":")[0], f"security_opt: {opt}")
            env = svc.get("environment") or {}
            pairs = env.items() if isinstance(env, dict) else [tuple((str(e) + "=").split("=", 1)) for e in env]
            for k, v in pairs:
                k, v = str(k), "" if v is None else str(v).rstrip("=") if not isinstance(env, dict) else str(v)
                if _SECRET_KEY.search(k) and not _NOT_SECRET_KEY.search(k) and _is_literal(v):
                    add("compose-secret-in-environment", name, k, f"{k} = {_mask(v)}", evidence=f"{k}={_mask(v)}")
                m = _URL_CREDS.search(v)
                if m and _is_literal(m.group(2)):
                    add("credentials-in-url", name, k, f"{k} contains user:password@ in a URL", evidence=f"{k}=...:***@...")
            for p in svc.get("ports") or []:
                spec = str(p.get("published", "")) + ":" + str(p.get("target", "")) if isinstance(p, dict) else str(p)
                host_ip = spec.split(":")[0] if spec.count(":") >= 2 else ""
                target_port = spec.split(":")[-1].split("/")[0]
                if target_port in DB_PORTS and host_ip not in ("127.0.0.1", "localhost", "::1"):
                    add("compose-database-port-public", name, target_port,
                        f"port {spec} ({DB_PORTS[target_port]}) is published on all interfaces")
            if str(svc.get("user", "")).split(":")[0] in ("root", "0"):
                add("compose-runs-as-root", name, "user", f"user: {svc.get('user')}")
        return out

    def run(self) -> List[Dict]:
        findings: List[Dict] = []
        for df in self.dockerfiles:
            try:
                findings += self.review_dockerfile(df)
            except Exception as e:                          # one odd file must not stop the others
                logger.warning(f"  Dockerfile review failed on {df.name}: {e}")
                self.error = f"{df.name}: {e}"
        for cf in self.compose_files:
            try:
                findings += self.review_compose(cf)
            except Exception as e:
                logger.warning(f"  compose review failed on {cf.name}: {e}")
                self.error = f"{cf.name}: {e}"
        if self.dockerfiles or self.compose_files:
            logger.info(f"Docker review: {len(self.dockerfiles)} Dockerfile(s), {len(self.compose_files)} compose "
                        f"file(s) -> {len(findings)} finding(s)")
        for f in findings:
            f.pop("lane", None)
        return findings


def find_compose_files(files: Iterable[Path]) -> List[Path]:
    return [Path(p) for p in files if COMPOSE_RE.match(Path(p).name)]
