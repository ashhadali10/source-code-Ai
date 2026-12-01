"""Own-code .jar files -> source files Semgrep can scan.

Semgrep cannot read compiled code. The two jar checks complement each other:
  * Trivy (engines/trivy_engine.py) finds known CVEs of LIBRARY jars - jars whose SHA-1 is in the Trivy Java DB
    (i.e. published on Maven Central).
  * This module takes every jar that is NOT a known library (= your own / in-house code, e.g. ACE Java compute
    nodes), decompiles its classes with CFR and extracts the source-like files packed inside it (.esql, .msgflow,
    .txt, .java ...). Semgrep then runs the normal Java / ACE rules on them.

Decompiled output is kept in <cache dir>/decompiled/<jar sha1>/ so an unchanged jar is never decompiled twice, and
the AI reviewer / report can show the code. Findings point at `path/to/app.jar!/com/x/Foo.java`.
"""

import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import zipfile
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent
CFR_VERSION_TAG = "cfr-0.152+vineflower-1.12.0-merge"   # bump to force re-decompiling (new CFR / new filter)

# Packages of well-known libraries: never decompiled even inside an own (fat) jar - their CVEs come from Trivy.
LIB_PACKAGES = (
    "java", "javax", "jakarta", "sun", "com.sun", "jdk", "org.apache", "org.springframework", "com.fasterxml",
    "com.google", "io.netty", "io.quarkus", "io.smallrye", "io.vertx", "org.jboss", "org.hibernate", "org.slf4j",
    "ch.qos", "org.eclipse", "org.glassfish", "com.ibm.broker", "com.ibm.mq", "com.ibm.msg", "com.ibm.jms",
    "com.ibm.icu", "org.json", "org.yaml", "org.bouncycastle", "kotlin", "kotlinx", "scala", "lombok", "org.junit",
    "org.mockito", "io.micrometer", "io.opentelemetry", "reactor", "okhttp3", "okio", "com.squareup", "org.postgresql",
    "oracle", "com.mysql", "com.microsoft", "io.swagger", "org.openapitools", "org.codehaus", "org.objectweb",
    "net.bytebuddy", "org.antlr", "com.zaxxer", "org.mapstruct", "io.jsonwebtoken", "org.keycloak", "org.infinispan",
    "io.grpc", "org.aspectj", "org.reactivestreams", "org.osgi", "org.w3c", "org.xml", "org.ietf", "org.hamcrest",
    "net.sf", "org.jdom", "org.dom4j", "org.joda", "org.checkerframework", "edu.umd", "javassist", "com.zaxxer",
)
NESTED_EXTS = (".jar", ".war", ".ear", ".appzip", ".libzip", ".shlibzip", ".bar")
ARCHIVE_EXTS = (".jar", ".war", ".ear", ".bar")      # archive files of the project that are opened


def _class_name(entry: str) -> str:
    """com/x/A.class or WEB-INF/classes/com/x/A.class or BOOT-INF/classes/... -> com.x.A"""
    for prefix in ("WEB-INF/classes/", "BOOT-INF/classes/"):
        if entry.startswith(prefix):
            entry = entry[len(prefix):]
    return entry[:-6].replace("/", ".")


_LIB_RE = re.compile(r"^(?:%s)(?:\.|$)" % "|".join(re.escape(p) for p in LIB_PACKAGES))
# CFR marks what it could not decompile; such files get a second try with Vineflower
_CFR_FAILED_RE = re.compile(r"Exception decompiling|This method has failed to decompile|Unable to fully structure code")
_VF_FAILED = "$VF: Couldn't be decompiled"
# CFR --jarfilter: decompile only classes outside the library packages
_CFR_FILTER = r"^(?!(?:%s)\.).*" % "|".join(re.escape(p) for p in LIB_PACKAGES)


def _sha1(path: Path) -> str:
    h = hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def trivy_cache_dir(config: Dict) -> Path:
    t = (config or {}).get("trivy") or {}
    return Path(t.get("cache_dir") or os.environ.get("TRIVY_CACHE_DIR") or Path.home() / ".cache" / "trivy")


def find_java(cfg: Dict) -> Optional[str]:
    """java from config -> bundled JRE (tools/jre) -> JAVA_HOME -> PATH."""
    exe = "java.exe" if os.name == "nt" else "java"
    cands = [cfg.get("java"), APP_DIR / "tools" / "jre" / "bin" / exe]
    if os.environ.get("JAVA_HOME"):
        cands.append(Path(os.environ["JAVA_HOME"]) / "bin" / exe)
    for c in cands:
        if c and Path(c).is_file():
            return str(c)
    return shutil.which("java")


def find_cfr(cfg: Dict) -> Optional[str]:
    for c in (cfg.get("cfr_jar"), APP_DIR / "tools" / "cfr.jar"):
        if c and Path(c).is_file():
            return str(c)
    return None


def find_vineflower(cfg: Dict) -> Optional[str]:
    """Second Java decompiler (Vineflower, a maintained fork of Fernflower). Used when CFR fails on a jar."""
    for c in (cfg.get("vineflower_jar"), APP_DIR / "tools" / "vineflower.jar"):
        if c and Path(c).is_file():
            return str(c)
    return None


class _JavaDB:
    """SHA-1 lookups in Trivy's Java DB (an SQLite file). Missing DB = no lookups."""

    def __init__(self, cache_dir: Path):
        self.path = cache_dir / "java-db" / "trivy-java.db"
        self.conn = None
        if self.path.is_file():
            try:
                self.conn = sqlite3.connect(f"file:{self.path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
            except sqlite3.Error as e:
                logger.warning(f"Java DB not readable ({e}) - jar library detection uses Maven metadata only")

    def known(self, sha1_hex: str) -> bool:
        if self.conn is None:
            return False
        try:
            return self.conn.execute("SELECT 1 FROM indices WHERE sha1 = ? LIMIT 1",
                                     (bytes.fromhex(sha1_hex),)).fetchone() is not None
        except sqlite3.Error:
            return False

    def close(self):
        if self.conn is not None:
            self.conn.close()


class JarDecompiler:
    def __init__(self, cfg: Dict, cache_root: Path, trivy_cache: Path, source_exts: List[str]):
        self.cfg = cfg or {}
        self.out_root = Path(cache_root) / "decompiled"
        self.trivy_cache = Path(trivy_cache)
        self.source_exts = tuple(e.lower() for e in source_exts if e.lower() not in (".jar", ".class"))
        self.own_groups = tuple(str(g).lower() for g in (self.cfg.get("own_groups") or []))
        self.max_jar_mb = float(self.cfg.get("max_jar_mb", 100))
        self.max_classes = int(self.cfg.get("max_classes", 5000))
        self.timeout = int(self.cfg.get("timeout", 300))
        self.roots: List[str] = []           # one output folder per decompiled jar (Semgrep scan roots)

    # ── classification ──────────────────────────────────────────────────────────────────────────────
    @staticmethod
    def _maven_groups(names: List[str]) -> List[str]:
        return sorted({n.split("/")[2] for n in names
                       if n.startswith("META-INF/maven/") and n.endswith("/pom.properties") and n.count("/") >= 4})

    def _library_reason(self, jar: Path, sha1: str, names: List[str], db: _JavaDB) -> Optional[str]:
        groups = self._maven_groups(names)
        if any(g.lower().startswith(self.own_groups) for g in groups) if self.own_groups else False:
            return None
        if db.known(sha1):
            return "published library (found in the Trivy Java DB)"
        if any(_LIB_RE.match(g) for g in groups):
            return f"library with Maven metadata ({groups[0]})"
        if db.conn is None and groups:
            return f"has Maven metadata ({groups[0]}) and no Java DB to tell it apart"
        return None

    # ── main entry ──────────────────────────────────────────────────────────────────────────────────
    def prepare(self, archives: List[Path]) -> List[Tuple[str, str, str]]:
        """Returns [(source file to scan, archive on disk, display path 'app.jar!/com/x/Foo.java')].
        archives: .jar .war .ear and IBM ACE .bar files; archives packed inside them (.jar in a .war, .appzip and
        .jar in a .bar ...) are opened too, up to 3 levels deep."""
        self._java, self._cfr = find_java(self.cfg), find_cfr(self.cfg)
        self._vf = find_vineflower(self.cfg)
        self._db = _JavaDB(self.trivy_cache)
        self._out: List[Tuple[str, str, str]] = []
        self._stats = {"library": 0, "own": 0, "reused": 0, "skipped": 0}
        self._no_tool_warned = False
        try:
            for arc in archives:
                self._process(Path(arc), Path(arc), str(arc), 0)
        finally:
            self._db.close()
        st = self._stats
        if archives:
            logger.info(f"Archives (.jar/.war/.ear/.bar): {len(archives)} - {st['library']} known librar(ies) "
                        f"(Trivy checks them), {st['own']} own-code archive(s) opened ({st['reused']} reused), "
                        f"{st['skipped']} skipped -> {len(self._out)} file(s) for Semgrep")
        return self._out

    def _process(self, arc: Path, top: Path, display: str, depth: int) -> None:
        name = arc.name
        try:
            if arc.stat().st_size > self.max_jar_mb * 1024 * 1024:
                logger.info(f"  archive skipped (> {self.max_jar_mb:.0f} MB): {display}")
                self._stats["skipped"] += 1
                return
            sha1 = _sha1(arc)
            with zipfile.ZipFile(arc) as zf:
                names = zf.namelist()
        except (OSError, zipfile.BadZipFile) as e:
            logger.info(f"  archive skipped (not readable: {e}): {display}")
            self._stats["skipped"] += 1
            return
        if self._library_reason(arc, sha1, names, self._db):
            self._stats["library"] += 1
            return
        own_classes = [n for n in names if n.endswith(".class") and "$" not in n.rsplit("/", 1)[-1]
                       and not n.rsplit("/", 1)[-1].startswith(("module-info", "package-info"))
                       and not n.startswith("META-INF/")
                       and not _LIB_RE.match(_class_name(n))]
        resources = [n for n in names if n.lower().endswith(self.source_exts) and not n.endswith("/")
                     and not n.startswith("META-INF/")]
        nested = [n for n in names if n.lower().endswith(NESTED_EXTS) and not n.endswith("/")] if depth < 3 else []
        if not own_classes and not resources and not nested:
            self._stats["library"] += 1
            return
        if len(own_classes) > self.max_classes:
            logger.warning(f"  archive skipped: {display} has {len(own_classes)} own classes "
                           f"(> semgrep.jar_decompile.max_classes {self.max_classes})")
            self._stats["skipped"] += 1
            return
        dest = self.out_root / sha1[:20]
        done = dest / ".done"
        if done.is_file() and done.read_text(encoding="utf-8", errors="ignore").strip() == CFR_VERSION_TAG:
            self._stats["reused"] += 1
        else:
            wanted_classes = bool(own_classes)
            if own_classes and (not self._java or not self._cfr):
                if not self._no_tool_warned:
                    logger.warning("  Own-code jars found but " + ("Java" if not self._java else "tools/cfr.jar") +
                                   " is missing - their classes are NOT decompiled (packed text files are "
                                   "still scanned). Install the update package or a Java runtime.")
                    self._no_tool_warned = True
                own_classes = []
            if not self._build(arc, dest, self._java, self._cfr, own_classes, resources, wanted_classes, nested):
                self._stats["skipped"] += 1
                return
        self._stats["own"] += 1
        self.roots.append(str(dest.resolve()))
        for sub in ("src", "res"):
            base = dest / sub
            if not base.is_dir():
                continue
            for p in sorted(base.rglob("*")):
                if p.is_file() and p.name.lower().endswith(self.source_exts):
                    entry = p.relative_to(base).as_posix()
                    self._out.append((str(p.resolve()), str(top), f"{display}!/{entry}"))
        index = dest / "nested" / "index.json"
        if index.is_file():
            for fname, entry in sorted(json.loads(index.read_text(encoding="utf-8")).items()):
                self._process(dest / "nested" / fname, top, f"{display}!/{entry}", depth + 1)

    def _vineflower(self, jar: Path, dest: Path, java: str, vf: str, only_bad: bool) -> bool:
        """Second opinion from Vineflower. only_bad=False (CFR failed): every own class is taken from Vineflower.
        only_bad=True (CFR worked): only the files where CFR gave up on a method are replaced, and classes CFR
        did not write at all are added. Resources and library packages are never copied."""
        src, tmp = dest / "src", dest / "vf_tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True, exist_ok=True)
        cmd = [java, "-Xmx1g", "-jar", vf, "--silent", str(jar), str(tmp)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        except (subprocess.TimeoutExpired, OSError) as e:
            logger.warning(f"  Vineflower could not finish {jar.name}: {e}")
            shutil.rmtree(tmp, ignore_errors=True)
            return False
        taken = 0
        for java_file in sorted(tmp.rglob("*.java")):
            rel = java_file.relative_to(tmp)
            cls = rel.as_posix()[:-5]
            for prefix in ("BOOT-INF/classes/", "WEB-INF/classes/"):
                if cls.startswith(prefix):
                    cls = cls[len(prefix):]
            if _LIB_RE.match(cls.replace("/", ".")):
                continue
            target = src / Path(cls + ".java")
            try:
                text = java_file.read_text(encoding="utf-8", errors="ignore")
                if _VF_FAILED in text:
                    continue
                if only_bad and target.is_file() and not _CFR_FAILED_RE.search(
                        target.read_text(encoding="utf-8", errors="ignore")):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
                taken += 1
            except OSError:
                continue
        shutil.rmtree(tmp, ignore_errors=True)
        if taken:
            logger.info(f"  {jar.name}: {taken} class(es) taken from Vineflower "
                        + ("(CFR could not fully decompile them)" if only_bad else "(CFR failed)"))
        return r.returncode == 0 and (taken > 0 or only_bad)

    def _build(self, jar: Path, dest: Path, java: Optional[str], cfr: Optional[str],
               own_classes: List[str], resources: List[str], wanted_classes: bool, nested: List[str]) -> bool:
        shutil.rmtree(dest, ignore_errors=True)
        (dest / "res").mkdir(parents=True, exist_ok=True)
        # 0. archives packed inside (WEB-INF/lib/*.jar, *.appzip in a BAR ...): opened by _process afterwards
        if nested:
            (dest / "nested").mkdir(parents=True, exist_ok=True)
            index: Dict[str, str] = {}
            try:
                with zipfile.ZipFile(jar) as zf:
                    for i, entry in enumerate(nested):
                        fname = f"{i:04d}_{PurePosixPath(entry).name}"
                        (dest / "nested" / fname).write_bytes(zf.read(entry))
                        index[fname] = entry
            except (OSError, zipfile.BadZipFile, KeyError) as e:
                logger.warning(f"  could not unpack the archives inside {jar.name}: {e}")
            (dest / "nested" / "index.json").write_text(json.dumps(index), encoding="utf-8")
        # 1. source-like files packed in the jar (.esql, .msgflow, .txt, .java ...)
        try:
            with zipfile.ZipFile(jar) as zf:
                for name in resources:
                    rel = PurePosixPath(name)
                    if rel.is_absolute() or ".." in rel.parts:
                        continue
                    info = zf.getinfo(name)
                    if info.file_size > 2_000_000:
                        continue
                    target = dest / "res" / Path(*rel.parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(name))
        except (OSError, zipfile.BadZipFile, KeyError) as e:
            logger.warning(f"  could not read {jar.name}: {e}")
            return False
        # 2. decompile own classes
        complete = not wanted_classes
        if own_classes and java and cfr:
            cmd = [java, "-Xmx1g", "-jar", cfr, str(jar), "--outputdir", str(dest / "src"), "--silent", "true",
                   "--comments", "false", "--clobber", "true", "--jarfilter", _CFR_FILTER]
            cfr_ok = False
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
                if r.returncode != 0:
                    logger.warning(f"  CFR failed on {jar.name}: {(r.stderr or r.stdout).strip()[:200]}")
                else:
                    cfr_ok = complete = True
            except subprocess.TimeoutExpired:
                logger.warning(f"  CFR timed out on {jar.name} after {self.timeout}s - partial output is scanned")
            except OSError as e:
                logger.warning(f"  CFR could not start ({e}) - {jar.name} not decompiled")
            for junk in ("summary.txt",):                       # CFR's own report, not code
                (dest / "src" / junk).unlink(missing_ok=True)
            if self._vf:
                if not cfr_ok:
                    complete = self._vineflower(jar, dest, java, self._vf, only_bad=False) or complete
                elif any(_CFR_FAILED_RE.search(f.read_text(encoding="utf-8", errors="ignore"))
                         for f in (dest / "src").rglob("*.java")):
                    self._vineflower(jar, dest, java, self._vf, only_bad=True)
        # an incomplete result (no Java/CFR, CFR failed) is used now but retried on the next scan
        (dest / ".done").write_text(CFR_VERSION_TAG if complete else "retry", encoding="utf-8")
        return True
