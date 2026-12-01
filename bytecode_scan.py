"""SpotBugs + FindSecBugs on the compiled Java classes inside .jar / .war / .ear files.

Why: the Java decompilers (CFR, Vineflower) sometimes produce wrong or incomplete source. Bytecode analysis
reads the classes exactly as they run, so SQL injection, weak crypto, path traversal, XXE, hardcoded secrets
and similar issues are found on the real code. Only the SECURITY category is reported.

Tools (bundled in tools/spotbugs/lib, Apache-2.0 / LGPL): SpotBugs 4.10.5 + FindSecBugs 1.14.0.
Library packages (Spring, Jackson, ...) are analysed too, but their findings are dropped: they belong to the
library CVE check (Trivy), not to our own code.
"""

import logging
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent
JAVA_ARCHIVES = (".jar", ".war", ".ear")
PRIORITY_SEVERITY = {"1": "HIGH", "2": "MEDIUM", "3": "LOW"}     # FindSecBugs: 1 = most important
_LIB_PREFIXES = ("org.springframework", "com.fasterxml", "org.apache", "com.google", "org.hibernate",
                 "org.slf4j", "ch.qos", "io.netty", "org.eclipse", "com.zaxxer", "org.bouncycastle",
                 "com.sun", "javax", "jakarta", "org.yaml", "net.sf", "org.codehaus", "com.squareup",
                 "org.postgresql", "com.mysql", "org.mariadb", "org.jboss", "io.swagger", "org.json")


def find_lib(cfg: Dict) -> Optional[Path]:
    lib = Path(cfg.get("lib") or APP_DIR / "tools" / "spotbugs" / "lib")
    return lib if (lib / "spotbugs-4.10.5.jar").is_file() else None


def _class_owner(jars: List[Path]) -> Dict[str, Path]:
    """'com.x.Foo' -> the jar that contains com/x/Foo.class (first one wins)."""
    owner: Dict[str, Path] = {}
    for jar in jars:
        try:
            with zipfile.ZipFile(jar) as zf:
                for name in zf.namelist():
                    if name.endswith(".class") and not name.startswith("META-INF/"):
                        cls = name[:-6]
                        if cls.startswith(("BOOT-INF/classes/", "WEB-INF/classes/")):
                            cls = cls.split("/", 2)[2]
                        owner.setdefault(cls.replace("/", "."), jar)
        except (OSError, zipfile.BadZipFile):
            continue
    return owner


def _is_library(classname: str) -> bool:
    return classname.startswith(_LIB_PREFIXES)


def run(jars: List[Path], java: Optional[str], cfg: Dict, timeout: int = 900) -> Tuple[List[Dict], str]:
    """(findings in the common schema, error text or '')."""
    jars = [Path(j) for j in jars if Path(j).suffix.lower() in JAVA_ARCHIVES]
    if not jars:
        return [], ""
    lib = find_lib(cfg)
    if not lib:
        return [], "SpotBugs is not installed (tools/spotbugs) - Java bytecode analysis skipped"
    if not java:
        return [], "Java runtime not found - Java bytecode analysis skipped"
    plugin = lib / "findsecbugs-plugin-1.14.0.jar"
    owner = _class_owner(jars)
    with tempfile.TemporaryDirectory(prefix="secscan_sb_") as tmp:
        out = Path(tmp) / "spotbugs.xml"
        cmd = [java, "-Xmx2g", "-cp", f"{lib}{os.sep}*", "edu.umd.cs.findbugs.LaunchAppropriateUI",
               "-textui", "-effort:max", "-low", "-quiet",
               "-xml:withMessages", "-output", str(out)]
        if plugin.is_file():
            cmd += ["-pluginList", str(plugin)]
        cmd += [str(j) for j in jars]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                               encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return [], f"SpotBugs did not finish in {timeout}s"
        except OSError as e:
            return [], f"SpotBugs could not start: {e}"
        if not out.is_file():
            return [], "SpotBugs produced no report: " + (r.stderr or r.stdout).strip()[-200:]
        try:
            root = ET.parse(out).getroot()
        except ET.ParseError as e:
            return [], f"SpotBugs report is not valid XML: {e}"

    findings: List[Dict] = []
    for bug in root.iter("BugInstance"):
        if bug.get("category") != "SECURITY":
            continue
        primary_cls = next((c for c in bug.findall("Class") if c.get("primary") == "true"), None)
        classname = (primary_cls.get("classname") if primary_cls is not None else "") or ""
        if not classname or _is_library(classname):
            continue
        src = next((s for s in bug.findall("SourceLine") if s.get("primary") == "true"), None)
        if src is None:
            src = bug.find("SourceLine")
        jar = owner.get(classname)
        if jar is None:
            continue
        # same path as the decompiled source of this class (com/x/Foo$Inner -> com/x/Foo.java), so a finding
        # that Semgrep also reports on the decompiled code can be recognised as the same issue
        sourcepath = classname.split("$", 1)[0].replace(".", "/") + ".java"
        line = int(src.get("start") or 0) if src is not None and (src.get("start") or "").isdigit() else 0
        long_msg = (bug.findtext("LongMessage") or bug.findtext("ShortMessage") or bug.get("type", "")).strip()
        cwe = f"CWE-{bug.get('cweid')}" if bug.get("cweid") else "Unknown"
        rule = (bug.get("type") or "unknown").lower().replace("_", "-")
        findings.append({
            "tool": "spotbugs",
            "rule_id": f"find-sec-bugs.{rule}",
            "vulnerability_name": (bug.findtext("ShortMessage") or rule).strip(),
            "severity": PRIORITY_SEVERITY.get(bug.get("priority", "3"), "LOW"),
            "confidence": "HIGH" if bug.get("priority") == "1" else "MEDIUM",
            "relative_path": f"{jar}!/{sourcepath}" if sourcepath else str(jar),
            "absolute_path": str(jar.resolve()),
            "line": line,
            "column": 0,
            "message": long_msg,
            "cwe": cwe,
            "owasp": "Unknown",
            "language": "java",
            "sb_class": classname,
            "sb_method": next((m.get("name") for m in bug.findall("Method") if m.get("primary") == "true"), "") or "",
            "sb_sink": next((x.get("value") for x in bug.findall("String") if x.get("role") == "Sink method"), "") or "",
            "sb_jar": str(jar.resolve()),
        })
    logger.info(f"SpotBugs + FindSecBugs: {len(findings)} security finding(s) in {len(jars)} jar(s) (bytecode)")
    return findings, ""
