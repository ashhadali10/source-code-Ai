"""Configuration checks of Android / iOS apps prepared by mobile_scan.py (one folder per .apk / .ipa, marked by
mobile_app.json). Every finding points at the line of the manifest / config / plist that causes it.
Rule metadata (severity, CWE, MASVS control, fix, enabled): rules/mobile/mobile_rules.yml.
"""

import json
import logging
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent.parent
RULES_FILE = APP_DIR / "rules" / "mobile" / "mobile_rules.yml"
TOOL = "mobile-review"
A = "{http://schemas.android.com/apk/res/android}"
LINE = "__line__"
# permissions only the system / apps signed with the same key can hold
STRONG_LEVELS = ("signature", "signatureorsystem", "system", "privileged", "internal")
_KEY_FIELD = re.compile(r'^[ \t]*(?:(?:private|public|protected|static|final)\s+)*String\s+(\w+)\s*=\s*"([^"\\\n]{8,64})"\s*;', re.M)
_KEY_NAME = re.compile(r"(?i)key|secret|passphrase|aes|cipher|crypt")
_NOT_KEY = re.compile(r"(?i)name|alias|url|pref|tag|header|field|param|column|table|label|action|extra|store|type|algo|transform|mode|padding|provider|format")
_ZERO_IV = re.compile(r"^[ \t]*(?:(?:private|public|protected|static|final)\s+)*byte\[\]\s+(\w+)\s*=\s*(?:new\s+byte\[\]\s*)?\{\s*0\s*(?:,\s*0\s*){7,}\}\s*;", re.M)


def _load_rules() -> Dict:
    try:
        import yaml
        return (yaml.safe_load(RULES_FILE.read_text(encoding="utf-8")) or {}).get("rules") or {}
    except Exception as e:                                   # pragma: no cover
        logger.warning(f"{RULES_FILE.name} not readable ({e}) - defaults used")
        return {}


def parse_xml_lines(path: Path) -> Optional[ET.Element]:
    """ElementTree with the source line of every element in attrib['__line__']."""
    from xml.parsers import expat
    ns = lambda n: "{" + n if "}" in n else n                # expat "uri}name" -> ElementTree "{uri}name"
    p = expat.ParserCreate(namespace_separator="}")
    stack: List[ET.Element] = []
    root: List[ET.Element] = []

    def start(tag, attrs):
        el = ET.Element(ns(tag), {ns(k): v for k, v in attrs.items()})
        el.set(LINE, str(p.CurrentLineNumber))
        (stack[-1].append(el) if stack else root.append(el))
        stack.append(el)

    def end(_tag):
        stack.pop()

    def text(data):
        if stack:
            stack[-1].text = (stack[-1].text or "") + data

    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, text
    try:
        p.Parse(path.read_bytes(), True)
    except (expat.ExpatError, OSError):
        return None
    return root[0] if root else None


def _line(el: ET.Element) -> int:
    try:
        return int(el.get(LINE, "0"))
    except ValueError:
        return 0


def _true(v: Optional[str]) -> bool:
    return str(v).strip().lower() == "true"


class MobileReviewEngine:
    def __init__(self, files: Iterable[Path], target: str = ""):
        self.roots = sorted({Path(f).parent for f in files if Path(f).name == "mobile_app.json"})
        self.target = Path(target) if target else None
        self.rules = _load_rules()
        self.ok, self.error = True, ""

    # ── helpers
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
                "cwe": str(meta.get("cwe") or "Unknown"), "owasp": str(meta.get("owasp") or "OWASP MASVS"),
                "language": "mobile", "lane": "config", "evidence": evidence[:300]}

    def run(self) -> List[Dict]:
        out: List[Dict] = []
        for root in self.roots:
            try:
                facts = json.loads((root / "mobile_app.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            try:
                if facts.get("platform") == "android":
                    self._android(root, facts, out)
                elif facts.get("platform") == "ios":
                    self._ios(root, facts, out)
            except Exception as e:                                       # one bad app must not stop the scan
                logger.warning(f"mobile review of {root.name} failed: {e}")
        return [f for f in out if f]

    # ── Android
    def _android(self, root: Path, facts: Dict, out: List) -> None:
        man_path = root / "AndroidManifest.xml"
        man = parse_xml_lines(man_path) if man_path.is_file() else None
        target_sdk = int(facts.get("target_sdk") or 0)
        min_sdk = int(facts.get("min_sdk") or 0)
        sig = facts.get("signing") or {}
        anchor = man_path if man is not None else root / "mobile_app.json"
        if sig:
            if sig.get("debug_cert"):
                out.append(self._f("android-debug-certificate", anchor, 1,
                                   "The signing certificate is 'CN=Android Debug'", "CN=Android Debug"))
            if sig.get("v1") and not sig.get("v2") and not sig.get("v3"):
                out.append(self._f("android-v1-signature-only", anchor, 1,
                                   f"Signature schemes: v1 only (minSdk {min_sdk or '?'})", "APK Signature Scheme: v1"))
        if man is None:
            self._android_crypto(root, out)
            return
        app = man.find("application")
        if app is None:
            return
        al = _line(app)
        ev = lambda el: f"line {_line(el)}: <{el.tag} " + " ".join(
            f'{k.replace(A, "android:")}="{v}"' for k, v in el.attrib.items() if k != LINE)[:250] + ">"
        if _true(app.get(A + "debuggable")):
            out.append(self._f("android-debuggable", man_path, al, "android:debuggable=\"true\" on <application>", ev(app)))
        if _true(app.get(A + "testOnly")):
            out.append(self._f("android-test-only", man_path, al, "android:testOnly=\"true\"", ev(app)))
        backup = app.get(A + "allowBackup")
        if _true(backup):
            out.append(self._f("android-backup-enabled", man_path, al, "android:allowBackup=\"true\"", ev(app)))
        elif backup is None and not app.get(A + "dataExtractionRules") and not app.get(A + "fullBackupContent"):
            out.append(self._f("android-backup-default", man_path, al, "allowBackup is not set (default: true)", ev(app)))
        nsc_ref = app.get(A + "networkSecurityConfig")
        nsc = self._nsc_file(root, nsc_ref)
        cleartext = app.get(A + "usesCleartextTraffic")
        if _true(cleartext) and (nsc is None or min_sdk < 24):
            out.append(self._f("android-cleartext-traffic", man_path, al, "android:usesCleartextTraffic=\"true\"", ev(app)))
        elif cleartext is None and nsc is None and target_sdk and target_sdk < 28:
            out.append(self._f("android-cleartext-default", man_path, al,
                               f"targetSdkVersion {target_sdk} with no network security config: http:// is allowed",
                               ev(app)))
        if nsc is not None:
            self._nsc(nsc, out)
        if min_sdk and min_sdk < 23:
            out.append(self._f("android-min-sdk-old", man_path, 1,
                               f"minSdkVersion {min_sdk} (Android {_android_name(min_sdk)}) - no security updates any more",
                               f"minSdkVersion: {min_sdk}"))
        self._components(man, app, man_path, target_sdk, out, ev)
        self._android_crypto(root, out)

    def _android_crypto(self, root: Path, out: List) -> None:
        """String / byte-array fields that are turned into a cipher key or IV in the same class. Semgrep sees only
        one method at a time; jadx puts the key in a field and the SecretKeySpec in another method."""
        src = root / "sources"
        if not src.is_dir():
            return
        for jf in src.rglob("*.java"):
            try:
                text = jf.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "SecretKeySpec" not in text and "Cipher.getInstance" not in text:
                continue
            for m in _KEY_FIELD.finditer(text):
                name, value = m.group(1), m.group(2)
                if _NOT_KEY.search(name) or not _KEY_NAME.search(name):
                    continue
                if not re.search(r"\b(?:this\.)?%s\.getBytes\(" % re.escape(name), text):
                    continue
                line = text.count("\n", 0, m.start(1)) + 1
                out.append(self._f("android-hardcoded-crypto-key", jf, line,
                                   f"Field {name} holds a fixed key and is used as cipher key material "
                                   f"({len(value)} characters)", m.group(0).strip()[:200]))
            for m in _ZERO_IV.finditer(text):
                name = m.group(1)
                if not re.search(r"(?i)iv|nonce|salt", name):
                    continue
                if not re.search(r"\b(?:this\.)?%s\b" % re.escape(name), text[m.end():]):
                    continue
                line = text.count("\n", 0, m.start(1)) + 1
                out.append(self._f("android-static-iv", jf, line, f"Field {name} is an all-zero byte array used as IV",
                                   m.group(0).strip()[:200]))

    @staticmethod
    def _nsc_file(root: Path, ref: Optional[str]) -> Optional[Path]:
        if not ref:
            return None
        m = re.match(r"@xml/(.+)$", ref)
        if not m:
            return None
        p = root / "res" / "xml" / f"{m.group(1)}.xml"
        return p if p.is_file() else None

    def _nsc(self, path: Path, out: List) -> None:
        doc = parse_xml_lines(path)
        if doc is None:
            return
        for section in doc:
            if section.tag == "debug-overrides":
                continue                                            # applies to debuggable builds only
            if section.tag == "base-config" and _true(section.get("cleartextTrafficPermitted")):
                out.append(self._f("android-nsc-cleartext-base", path, _line(section),
                                   "base-config cleartextTrafficPermitted=\"true\"",
                                   f"line {_line(section)}: <base-config cleartextTrafficPermitted=\"true\">"))
            for dc in section.iter("domain-config"):          # iter() includes the section itself
                if _true(dc.get("cleartextTrafficPermitted")):
                    doms = [d.text.strip() for d in dc.findall("domain") if d.text]
                    out.append(self._f("android-nsc-cleartext-domain", path, _line(dc),
                                       f"cleartextTrafficPermitted=\"true\" for {', '.join(doms[:8]) or 'a domain-config'}",
                                       f"line {_line(dc)}: <domain-config cleartextTrafficPermitted=\"true\"> {' '.join(doms[:5])}"))
            for c in section.iter("certificates"):
                if c.get("src") == "user":
                    out.append(self._f("android-nsc-user-certificates", path, _line(c),
                                       f"<certificates src=\"user\"/> inside <{section.tag}>",
                                       f"line {_line(c)}: <certificates src=\"user\" ...>"))
                if _true(c.get("overridePins")):
                    out.append(self._f("android-nsc-override-pins", path, _line(c),
                                       f"overridePins=\"true\" for src=\"{c.get('src')}\" inside <{section.tag}>",
                                       f"line {_line(c)}: <certificates overridePins=\"true\">"))

    def _components(self, man, app, man_path: Path, target_sdk: int, out: List, ev) -> None:
        defined = {p.get(A + "name"): (p.get(A + "protectionLevel") or "normal").lower()
                   for p in man.findall("permission")}
        app_perm = app.get(A + "permission")
        kinds = {"activity": "android-exported-activity", "activity-alias": "android-exported-activity",
                 "service": "android-exported-service", "receiver": "android-exported-receiver",
                 "provider": "android-exported-provider"}
        for el in app:
            rule = kinds.get(el.tag)
            if not rule:
                continue
            name = el.get(A + "name") or el.get(A + "targetActivity") or "?"
            filters = el.findall("intent-filter")
            exp = el.get(A + "exported")
            if exp is None:
                if el.tag == "provider":
                    exported = target_sdk and target_sdk < 17
                else:
                    exported = bool(filters)          # API < 31 default; API 31+ refuses to build without it
            else:
                exported = _true(exp)
            if not exported or el.get(A + "enabled") == "false":
                continue
            actions = {a.get(A + "name") for f in filters for a in f.findall("action")}
            cats = {c.get(A + "name") for f in filters for c in f.findall("category")}
            if el.tag in ("activity", "activity-alias") and "android.intent.action.MAIN" in actions and \
                    "android.intent.category.LAUNCHER" in cats:
                continue                                            # the app's start screen must be exported
            if el.tag == "provider":
                perms = [el.get(A + "permission"), el.get(A + "readPermission"), el.get(A + "writePermission")]
                if el.get(A + "readPermission") and el.get(A + "writePermission"):
                    perms = [el.get(A + "readPermission"), el.get(A + "writePermission")]
            else:
                perms = [el.get(A + "permission") or (app_perm if el.tag in ("activity", "activity-alias", "service") else None)]
            perms = [p for p in perms if p]
            if perms:
                weak = [p for p in perms if p in defined and not defined[p].split("|")[0] in STRONG_LEVELS]
                if weak:
                    out.append(self._f("android-weak-custom-permission", man_path, _line(el),
                                       f"<{el.tag} {name}> is protected by {weak[0]} (protectionLevel "
                                       f"{defined[weak[0]]}) - any app can request it", ev(el)))
                continue
            extra = ""
            if el.tag == "provider" and _true(el.get(A + "grantUriPermissions")):
                extra = "; grantUriPermissions=\"true\""
            if el.tag in ("activity", "activity-alias") and "android.intent.category.BROWSABLE" in cats:
                extra = " (deep link: reachable from web pages)"
            why = "exported=\"true\"" if exp is not None else "has an intent-filter (exported by default before API 31)"
            if rule == "android-exported-activity" and filters:
                rule = "android-exported-activity-filter"
            out.append(self._f(rule, man_path, _line(el), f"<{el.tag} android:name=\"{name}\"> {why}, no permission{extra}",
                               ev(el)))

    # ── iOS
    def _ios(self, root: Path, facts: Dict, out: List) -> None:
        app = root / facts.get("app_dir", "")
        info_p = app / "Info.plist"
        lines = info_p.read_text(encoding="utf-8", errors="ignore").splitlines() if info_p.is_file() else []

        def key_line(key: str, start: int = 0) -> int:
            for i, ln in enumerate(lines[start:], start + 1):
                if f"<key>{key}</key>" in ln:
                    return i
            return 1

        info = {}
        if info_p.is_file():
            import plistlib
            try:
                info = plistlib.loads(info_p.read_bytes())
            except Exception:
                info = {}
        ats = info.get("NSAppTransportSecurity") or {}
        if isinstance(ats, dict):
            if ats.get("NSAllowsArbitraryLoads") is True:
                out.append(self._f("ios-ats-disabled", info_p, key_line("NSAllowsArbitraryLoads"),
                                   "NSAppTransportSecurity / NSAllowsArbitraryLoads = true",
                                   "<key>NSAllowsArbitraryLoads</key><true/>"))
            if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
                out.append(self._f("ios-ats-web-content", info_p, key_line("NSAllowsArbitraryLoadsInWebContent"),
                                   "NSAllowsArbitraryLoadsInWebContent = true",
                                   "<key>NSAllowsArbitraryLoadsInWebContent</key><true/>"))
            for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
                if not isinstance(cfg, dict):
                    continue
                dl = key_line(dom)
                if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True or \
                        cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True:
                    out.append(self._f("ios-ats-insecure-domain", info_p, dl,
                                       f"NSExceptionDomains / {dom}: insecure HTTP loads allowed"
                                       + (" (with subdomains)" if cfg.get("NSIncludesSubdomains") else ""),
                                       f"<key>{dom}</key> NSExceptionAllowsInsecureHTTPLoads = true"))
                tls = str(cfg.get("NSExceptionMinimumTLSVersion") or cfg.get("NSTemporaryExceptionMinimumTLSVersion") or "")
                if tls in ("TLSv1.0", "TLSv1.1"):
                    out.append(self._f("ios-ats-weak-tls", info_p, dl, f"NSExceptionDomains / {dom}: minimum {tls}",
                                       f"<key>{dom}</key> NSExceptionMinimumTLSVersion = {tls}"))
        prov = facts.get("provision") or {}
        if prov.get("get_task_allow"):
            p = app / "embedded.mobileprovision.plist"
            pl = 1
            if p.is_file():
                for i, ln in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                    if "<key>get-task-allow</key>" in ln:
                        pl = i
                        break
            out.append(self._f("ios-get-task-allow", p if p.is_file() else info_p, pl,
                               f"Provisioning profile '{prov.get('name', '')}' has get-task-allow = true",
                               "<key>get-task-allow</key><true/>"))
        b = facts.get("binary") or {}
        exe_ref = app / (facts.get("executable", "") + ".strings.txt")
        anchor = exe_ref if exe_ref.is_file() else info_p
        if b:
            if b.get("pie") is False:
                out.append(self._f("ios-binary-no-pie", anchor, 1, f"{facts.get('executable')}: MH_PIE flag not set",
                                   "Mach-O header: no MH_PIE"))
            if b.get("symbols_read") and b.get("has_stack_canary") is False:
                out.append(self._f("ios-binary-no-stack-canary", anchor, 1,
                                   f"{facts.get('executable')}: ___stack_chk_guard is not imported",
                                   "imports: no ___stack_chk_guard"))
            if b.get("symbols_read") and b.get("uses_objc") and b.get("has_arc") is False:
                out.append(self._f("ios-binary-no-arc", anchor, 1,
                                   f"{facts.get('executable')}: Objective-C without _objc_release (no ARC)",
                                   "imports: no _objc_release"))


def _android_name(api: int) -> str:
    names = {14: "4.0", 15: "4.0.3", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 20: "4.4W", 21: "5.0", 22: "5.1",
             23: "6", 24: "7", 25: "7.1", 26: "8", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12"}
    return names.get(api, str(api))
