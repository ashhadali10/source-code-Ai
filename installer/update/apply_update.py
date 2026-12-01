"""Applies the SecScanner offline update (started by update_secscanner.sh).

1. backup   code + config.yaml -> <app>/.update_backups/<time>/, old Trivy DBs renamed to *.pre-update
2. update   code and rules, tools/ (CFR + Java runtime), Trivy vulnerability DB + Java DB
3. config   YOUR config.yaml is kept; only the new settings are added (text edit, comments stay)
4. test     a real scan of a small project with planted issues (ESQL, msgflow, policy, txt, own jar, library jar)
5. result   test OK -> old DBs deleted.   Test FAILED -> everything restored exactly as it was.

Your database (.scanner_data), cache and reports are never touched.
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import zipfile
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

import yaml

KEEP = {".scanner_data", ".scanner_cache", "reports", "config.yaml", ".update_backups", ".update_tmp", ".git",
        "sca_reports", "venv", ".venv", "webdata"}          # webdata = portal database, uploads, scan results
OBSOLETE = ["ai_file_reviewer.py", "sbom_collector.py", "constants.py", "scan_rules.yaml"]   # removed in newer versions
NEW_EXTS = [".esql", ".msgflow", ".subflow", ".cmf", ".policyxml", ".txt", ".sql", ".properties", ".yml", ".yaml",
            ".xml", ".wsdl", ".html", ".htm", ".kt", ".kts", ".swift", ".m", ".mm"]


def log(msg: str = "") -> None:
    print(msg, flush=True)


# ── where things are ─────────────────────────────────────────────────────────────────────────────
def trivy_cache_dir(app: Path, cfg: dict) -> Path:
    t = (cfg or {}).get("trivy") or {}
    if t.get("cache_dir"):
        p = Path(os.path.expanduser(str(t["cache_dir"])))
        return p if p.is_absolute() else app / p
    if (app.parent / "trivy-cache").is_dir() and (app.parent / "bin").is_dir():      # installed by setup_linux.sh
        return app.parent / "trivy-cache"
    if os.environ.get("TRIVY_CACHE_DIR"):
        return Path(os.environ["TRIVY_CACHE_DIR"])
    return Path.home() / ".cache" / "trivy"


def tool_env(app: Path, cache: Path, py: str) -> dict:
    """The environment the scanner normally runs in. The bundled bin/ folders are added only for the setup_linux.sh
    layout (the `secscanner` launcher adds them too); a manual install keeps the user's own PATH, so a leftover,
    broken python/bin next to the app can never shadow the semgrep the user really uses."""
    env = dict(os.environ)
    portable = app.parent / "python" / "bin"
    try:
        uses_portable = Path(py).resolve().parent == portable.resolve()
    except OSError:
        uses_portable = False
    extra = [str(p) for p in (app.parent / "bin", portable) if uses_portable and p.is_dir()]
    env["PATH"] = os.pathsep.join(extra + [env.get("PATH", "")])
    env["TRIVY_CACHE_DIR"] = str(cache)
    return env


def online() -> bool:
    try:
        urllib.request.urlopen("https://mirror.gcr.io/v2/", timeout=5)
        return True
    except urllib.error.HTTPError:
        return True                 # an HTTP answer still means the network works
    except Exception:
        return False


def db_date(db_dir: Path) -> str:
    try:
        return str(json.loads((db_dir / "metadata.json").read_text()).get("UpdatedAt", ""))[:10]
    except Exception:
        return ""


# ── config.yaml: add the new settings, keep everything else ───────────────────────────────────────
# Reviewed false positives that are dropped from every report (asked for by the security team)
EXCLUDE_PATHS = [('".env*"', "# .env, .env.local, .env.uat ...: local / UAT values, reviewed - not reported"),
                 ('"*.env"', "# local.env, uat.env")]
EXCLUDE_RULES = [('"DS-0026"', "# Trivy: no HEALTHCHECK in the Dockerfile (LOW)")]


def _merge_excludes(text: str, changes: list) -> str:
    """Adds the entries above to the exclude: section of an existing config.yaml (text edit, comments kept)."""
    try:
        cur = (yaml.safe_load(text) or {}).get("exclude") or {}
    except yaml.YAMLError:
        return text
    have_paths = [str(p) for p in (cur.get("paths") or [])]
    have_rules = [str(r) for r in (cur.get("rules") or [])]
    add_p = [(v, c) for v, c in EXCLUDE_PATHS if v.strip('"') not in have_paths]
    add_r = [(v, c) for v, c in EXCLUDE_RULES if v.strip('"') not in have_rules]
    if not add_p and not add_r:
        return text
    sec = re.search(r"^exclude:[^\n]*\n((?:[ \t]+[^\n]*\n|[ \t]*\n)*)", text, re.M)
    if not sec:
        block = "\nexclude:\n  enabled: true\n  paths:\n" + "".join(f"    - {v:<18}{c}\n" for v, c in add_p) + \
                "  rules:\n" + "".join(f"    - {v:<18}{c}\n" for v, c in add_r)
        changes.append("exclude: .env files and DS-0026 (HEALTHCHECK) are no longer reported")
        return text.rstrip("\n") + "\n" + block
    body = sec.group(1)

    def put(body: str, key: str, items) -> str:
        if not items:
            return body
        lines = "".join(f"    - {v:<18}{c}\n" for v, c in items)
        m = re.search(rf"^  {key}:[ \t]*\[([^\]]*)\][^\n]*\n", body, re.M)
        if m:                                          # inline list: rules: [] / rules: ["X"]
            old = [x.strip() for x in m.group(1).split(",") if x.strip()]
            new = f"  {key}:\n" + "".join(f"    - {x}\n" for x in old) + lines
            return body[:m.start()] + new + body[m.end():]
        m = re.search(rf"^  {key}:[ \t]*(#[^\n]*)?\n((?:    [^\n]*\n)*)", body, re.M)
        if m:                                          # block list: insert after the existing items
            return body[:m.end()] + lines + body[m.end():]
        return body + f"  {key}:\n" + lines
    new_body = put(put(body, "paths", add_p), "rules", add_r)
    text = text[:sec.start(1)] + new_body + text[sec.end(1):]
    what = ([".env files"] if add_p else []) + (["DS-0026 (no HEALTHCHECK)"] if add_r else [])
    note = "" if cur.get("enabled", False) else " - NOTE: exclude.enabled is false, set it to true to use them"
    changes.append(f"exclude: {' and '.join(what)} no longer reported{note}")
    return text


def merge_config(text: str, is_online: bool):
    changes = []
    m = re.search(r"^(\s*include_extensions:\s*\[)([^\]]*)(\])", text, re.M)
    if m:
        items = [x.strip() for x in m.group(2).split(",") if x.strip()]
        missing = [e for e in NEW_EXTS if e not in [i.strip("'\"") for i in items]]
        if missing:
            text = text[:m.start(2)] + ", ".join(items + missing) + text[m.end(2):]
            changes.append(f"semgrep.include_extensions += {missing}")

    def add_under(section: str, key_re: str, block: str, label: str):
        nonlocal text
        if re.search(key_re, text, re.M):
            return
        sm = re.search(rf"^{section}:[^\n]*\n", text, re.M)
        if sm:
            text = text[:sm.end()] + block + text[sm.end():]
        else:
            text = text.rstrip("\n") + f"\n\n{section}:\n" + block
        changes.append(label)

    add_under("semgrep", r"^\s+jar_decompile:", (
        "  # .jar files: libraries -> CVEs from Trivy; your own jars -> decompiled (tools/cfr.jar) and scanned\n"
        "  jar_decompile:\n"
        "    enabled: true\n"
        "    own_groups: []            # Maven groupIds that are always your code, e.g. [com.bahl]\n"
        "    max_jar_mb: 100\n"
        "    max_classes: 5000\n"
        "    timeout: 300\n"), "semgrep.jar_decompile (own-code jar scanning)")
    add_under("reporting", r"^\s+dockerfile_include_severities:",
              '  dockerfile_include_severities: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]\n',
              "reporting.dockerfile_include_severities (all Dockerfile findings)")
    text = _merge_excludes(text, changes)
    if not is_online:
        add_under("trivy", r"^\s+skip_db_update:",
                  "  skip_db_update: true       # offline machine: use the DB from the update package\n",
                  "trivy.skip_db_update: true (no internet)")
    return text, changes


# ── backup / restore ──────────────────────────────────────────────────────────────────────────────
class Backup:
    def __init__(self, app: Path, cache: Path):
        self.app, self.cache = app, cache
        self.dir = app / ".update_backups" / time.strftime("%Y%m%d-%H%M%S")
        self.moved_dbs = []
        self.tools_moved = False

    def save_code(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(self.dir / "code.tar.gz", "w:gz") as tf:
            for item in sorted(self.app.iterdir()):
                if item.name not in KEEP and item.name != "tools":
                    tf.add(item, arcname=item.name)
        if (self.app / "config.yaml").exists():
            shutil.copy2(self.app / "config.yaml", self.dir / "config.yaml")
        if (self.app / "tools").exists():
            shutil.move(str(self.app / "tools"), str(self.dir / "tools"))
            self.tools_moved = True

    def park_db(self, name: str):
        cur, old = self.cache / name, self.cache / f"{name}.pre-update"
        if old.exists():
            shutil.rmtree(old)
        if cur.exists():
            cur.rename(old)
            self.moved_dbs.append(name)

    def restore(self):
        log("  restoring code ...")
        for item in self.app.iterdir():
            if item.name not in KEEP:
                shutil.rmtree(item) if item.is_dir() and not item.is_symlink() else item.unlink()
        with tarfile.open(self.dir / "code.tar.gz") as tf:
            try:
                tf.extractall(self.app, filter="tar")          # Python 3.12+ / patched 3.8+: keep files exactly
            except TypeError:
                tf.extractall(self.app)
        if (self.dir / "config.yaml").exists():
            shutil.copy2(self.dir / "config.yaml", self.app / "config.yaml")
        if self.tools_moved:
            shutil.move(str(self.dir / "tools"), str(self.app / "tools"))
        for name in ("db", "java-db", "policy"):
            new, old = self.cache / name, self.cache / f"{name}.pre-update"
            if name in self.moved_dbs:
                shutil.rmtree(new, ignore_errors=True)
                old.rename(new)
            elif name in ("java-db",) and new.exists() and not old.exists():
                pass                                    # did not exist before: keeping it is harmless
        log("  restored: the scanner is exactly as before the update")

    def drop_old_dbs(self):
        for name in self.moved_dbs:
            shutil.rmtree(self.cache / f"{name}.pre-update", ignore_errors=True)


def prune_backups(app: Path, keep: int = 3):
    dirs = sorted((app / ".update_backups").glob("*"))
    for d in dirs[:-keep]:
        shutil.rmtree(d, ignore_errors=True)


# ── self-test ─────────────────────────────────────────────────────────────────────────────────────
def _selftest_ipa() -> bytes:
    """A tiny .ipa (Info.plist with App Transport Security switched off) for the mobile self-test."""
    import io
    import plistlib
    info = {"CFBundleIdentifier": "selftest.app", "CFBundleShortVersionString": "1.0", "CFBundleExecutable": "SelfTest",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Payload/SelfTest.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    return buf.getvalue()


def _mobile_tools_check(app: Path):
    """jadx + apktool must start with the bundled Java (they decompile .apk files)."""
    java = app / "tools" / "jre" / "bin" / "java"
    java = str(java) if java.is_file() else (shutil.which("java") or "")
    jadx = sorted((app / "tools" / "jadx").glob("jadx-*-all.jar"))
    apktool = app / "tools" / "apktool.jar"
    problems = []
    if not java:
        return ["no Java runtime: .apk files cannot be decompiled"]
    for name, cmd in (("jadx", [java, "-cp", str(jadx[-1]) if jadx else "", "jadx.cli.JadxCLI", "--version"]),
                      ("apktool", [java, "-jar", str(apktool), "--version"])):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            ok = r.returncode == 0 and re.search(r"\d+\.\d+", r.stdout + r.stderr)
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if not ok:
            problems.append(f"{name} (tools/{'jadx' if name == 'jadx' else 'apktool.jar'}) does not start - .apk decompiling off")
    # Ghidra needs a full JDK 25; Android Lint needs the SDK command-line tools + a platform
    jdk = app / "tools" / "jdk"
    if (app / "tools" / "ghidra").is_dir():
        if not (app / "tools" / "ghidra" / "support" / "analyzeHeadless").is_file() or not (jdk / "bin" / "javac").is_file():
            problems.append("Ghidra or its JDK (tools/ghidra, tools/jdk) is incomplete - native code analysis off")
    lint = app / "tools" / "android-sdk" / "cmdline-tools" / "latest" / "bin" / "lint"
    if lint.is_file():
        env = dict(os.environ, ANDROID_HOME=str(app / "tools" / "android-sdk"), JAVA_HOME=str(jdk if jdk.is_dir() else app / "tools" / "jre"))
        try:
            r = subprocess.run([str(lint), "--version"], capture_output=True, text=True, timeout=180, env=env)
            ok = r.returncode == 0 and "lint" in (r.stdout + r.stderr).lower()
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if not ok:
            problems.append("Android Lint (tools/android-sdk) does not start - Android source checks off")
    return problems


def selftest(app: Path, py: str, cache: Path, project: Path, work: Path):
    work.mkdir(parents=True, exist_ok=True)
    cfg = yaml.safe_load((app / "config.yaml").read_text(encoding="utf-8")) or {}
    cfg.setdefault("database", {})["path"] = str(work / "selftest.db")
    cfg.setdefault("reporting", {})["output_dir"] = str(work / "reports")
    cfg.setdefault("cache", {})["dir"] = str(work / "cache")
    cfg.setdefault("llm", {})["cache_file"] = str(work / "cache" / "llm_cache.json")
    cfg.setdefault("ai_mode", {})["finding_reviewer"] = False
    t = cfg.setdefault("trivy", {})
    t["sbom_output_dir"] = str(work / "reports" / "sbom")
    if isinstance(t.get("sbom"), dict):
        t["sbom"]["output_dir"] = str(work / "reports" / "sbom")
    t["skip_db_update"] = True
    t.pop("cache_dir", None)
    (work / "selftest_config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    # the test project is scanned as a .zip: that also tests opening archives (the .zip / .rar scan feature)
    zip_path = work / "selftest_project.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(project.rglob("*")):
            if item.is_file():
                zf.write(item, item.relative_to(project).as_posix())
        zf.writestr("mobile/SelfTest.ipa", _selftest_ipa())          # tests the .ipa path (mobile_scan.py)
    cmd = [py, str(app / "main.py"), "--config", str(work / "selftest_config.yaml"), "scan", str(zip_path), "--no-ai"]
    try:
        r = subprocess.run(cmd, cwd=str(app), env=tool_env(app, cache, py), capture_output=True, text=True, timeout=1200)
    except subprocess.TimeoutExpired:
        return False, ["self-test scan did not finish in 20 minutes"], ""
    out = (r.stdout or "") + (r.stderr or "")
    (work / "selftest.log").write_text(out, encoding="utf-8")
    problems = []
    if "Traceback" in out or r.returncode not in (0, 1):
        problems.append(f"scan crashed (exit {r.returncode})")
    for line in out.splitlines():                       # the scanner's own error lines say what went wrong
        if line.startswith("ERROR:") and len(problems) < 8:
            problems.append(line[:300])
    reports = sorted(glob.glob(str(work / "reports" / "SCAN_*")))
    if not reports:
        return False, problems + ["no report was written"], out
    findings = json.loads(Path(reports[-1], "dashboard_upload.json").read_text(encoding="utf-8")).get("findings", [])
    rules = {str(f.get("rule_id", "")).split(".")[-1] for f in findings}
    for rule, what in (("esql-hardcoded-credentials", "ESQL rules"), ("ace-hardcoded-credentials", "msgflow/policy/XML rules"),
                       ("text-hardcoded-password", ".txt/.properties/.yml rules"),
                       ("ace-certificate-validation-disabled", "TLS setting rules"),
                       ("sql-user-created-with-literal-password", ".sql rules")):
        if rule not in rules:
            problems.append(f"{what} did not run ({rule} missing)")
    if not any(".bar!/" in str(f.get("file", "")) for f in findings):
        problems.append("IBM ACE .bar file was not opened")
    if not any(".dll!/" in str(f.get("file", "")) and str(f.get("file", "")).endswith(".cs") for f in findings):
        problems.append(".NET assembly was not decompiled (tools/ilspy)")
    if not any(str(f.get("rule_id", "")).startswith("docker-review.") for f in findings):
        problems.append("Dockerfile / docker-compose review did not run (engines/docker_review.py)")
    if not any(str(f.get("engine", "")) == "trivy" and str(f.get("file", "")).endswith("deploy/Docker") for f in findings):
        problems.append("Trivy did not check the Dockerfile named 'Docker'")
    for prefix, what in (("bandit.", "Bandit (.py)"), ("gixy.", "gixy (nginx)"), ("config-review.", "config file review"),
                         ("shellcheck.", "ShellCheck (.sh)")):
        if not any(str(f.get("rule_id", "")).startswith(prefix) for f in findings):
            problems.append(f"{what} did not run (tools/pylib, tools/bin)")
    if "SpotBugs + FindSecBugs:" not in out:
        problems.append("SpotBugs bytecode analysis did not run (tools/spotbugs / Java runtime)")
    if not any(".jar!/" in str(f.get("file", "")) and str(f.get("file", "")).endswith(".java") for f in findings):
        problems.append("own-code jar was not decompiled (Java runtime / tools/cfr.jar)")
    sca_file = Path(reports[-1], "sca_findings.json")
    sca = json.loads(sca_file.read_text(encoding="utf-8")) if sca_file.exists() else {}
    if not any(p.get("ecosystem") == "jar" and p.get("vulns") for p in sca.get("packages", [])):
        problems.append("library jar CVEs not found (Trivy Java DB)")
    if not any(p.get("name") == "jquery" and p.get("vulns") for p in sca.get("packages", [])):
        problems.append("copied-in JavaScript library was not identified (jquery CVEs missing)")
    if "mobile-review.ios-ats-disabled" not in {str(f.get("rule_id", "")) for f in findings}:
        problems.append("mobile app (.ipa) checks did not run (mobile_scan.py / engines/mobile_review.py)")
    problems += _mobile_tools_check(app)
    summary = f"{len(findings)} code findings, {sum(len(p.get('vulns', [])) for p in sca.get('packages', []))} dependency advisories"
    return not problems, problems, summary


# ── main ──────────────────────────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--payload", required=True)
    ap.add_argument("--python", required=True)
    a = ap.parse_args()
    app, payload, py = Path(a.app).resolve(), Path(a.payload).resolve(), a.python

    cfg_text = (app / "config.yaml").read_text(encoding="utf-8") if (app / "config.yaml").exists() else ""
    cfg = (yaml.safe_load(cfg_text) or {}) if cfg_text else {}
    cache = trivy_cache_dir(app, cfg)
    log(f"  scanner folder : {app}")
    log(f"  python         : {py}")
    log(f"  Trivy DB folder: {cache}   (current DB: {db_date(cache / 'db') or 'none'}, "
        f"Java DB: {'yes' if (cache / 'java-db').exists() else 'no'})")
    is_online = online()

    backup = Backup(app, cache)
    log("[2/5] Backup")
    backup.save_code()
    log(f"  {backup.dir}")
    try:
        log("[3/5] Installing new code, rules, tools and databases")
        new_app = payload / "app"
        for item in sorted(new_app.iterdir()):
            if item.name in KEEP:
                continue
            dst = app / item.name
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            elif dst.exists() or dst.is_symlink():
                dst.unlink()
            shutil.copytree(item, dst, symlinks=True) if item.is_dir() else shutil.copy2(item, dst)
        for name in OBSOLETE:
            (app / name).unlink(missing_ok=True) if (app / name).is_file() else None
        for exe in [app / "tools" / "jre" / "bin" / "java", app / "tools" / "7z" / "7z",
                    app / "tools" / "ilspy" / "ilspycmd"] + list((app / "tools" / "bin").glob("*")) \
                + list((app / "tools" / "jdk" / "bin").glob("*")) \
                + list((app / "tools" / "android-sdk" / "cmdline-tools" / "latest" / "bin").glob("*")) \
                + list((app / "tools" / "ghidra" / "support").glob("*")) \
                + list((app / "tools" / "ghidra").glob("Ghidra/Features/*/os/linux_x86_64/*")):
            if exe.is_file():
                exe.chmod(0o755)
        cache.mkdir(parents=True, exist_ok=True)
        for name in ("db", "java-db", "policy"):           # vulnerability DB, Java DB, Dockerfile checks
            if (payload / "trivy-cache" / name).exists():
                backup.park_db(name)
                shutil.move(str(payload / "trivy-cache" / name), str(cache / name))
        if not cfg_text:
            shutil.copy2(new_app / "config.yaml", app / "config.yaml")
            log("  config.yaml: none found - installed the default")
        else:
            merged, changes = merge_config(cfg_text, is_online)
            try:
                yaml.safe_load(merged)
                (app / "config.yaml").write_text(merged, encoding="utf-8")
                log("  config.yaml kept" + (": added " + "; ".join(changes) if changes else " (already up to date)"))
            except yaml.YAMLError as e:
                log(f"  WARNING: could not add the new settings to config.yaml ({e}) - kept it unchanged; "
                    f"see config.yaml.new for the new options")
            shutil.copy2(new_app / "config.yaml", app / "config.yaml.new")

        log("[4/5] Self-test scan (planted issues: ESQL, msgflow, policyxml, txt, own jar, library jar)")
        ok, problems, summary = selftest(app, py, cache, payload / "selftest" / "project", payload / "selftest_run")
    except Exception as e:
        ok, problems, summary = False, [f"update step failed: {e}"], ""

    if not ok:
        log("[5/5] SELF-TEST FAILED:")
        for p in problems:
            log(f"   - {p}")
        log("  Rolling back ...")
        backup.restore()
        log("UPDATE NOT APPLIED - your scanner works exactly as before.")
        try:
            shutil.copy2(payload / "selftest_run" / "selftest.log", app / "update_selftest.log")
            log(f"Self-test log (send it for help): {app / 'update_selftest.log'}")
        except OSError:
            pass
        sys.exit(1)

    backup.drop_old_dbs()
    prune_backups(app)
    log(f"[5/5] Self-test passed: {summary}")
    log(f"  Trivy DB now from {db_date(cache / 'db')}, Java DB installed")
    log("UPDATE DONE. Use the scanner exactly as before.")
    log(f"(Code backup kept in {backup.dir})")


if __name__ == "__main__":
    main()
