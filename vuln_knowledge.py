# secscanner/vuln_knowledge.py
"""Built-in vulnerability knowledge base + CVSS v3.1 calculator + reference links.

Used by report_generator.py to give EVERY finding a name, description, impact, solution,
an estimated CVSS score and clickable references - even when the AI did not review it.
AI-written text (ai_description / ai_impact / ai_remediation ...) always wins when present.

The CVSS values here are TYPICAL for the weakness class (not a measurement of your system)
and are always labelled "estimated" in the report.
"""

import math
import re
from typing import Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- OWASP Top 10 (2021)
OWASP_2021 = {
    "A01": ("Broken Access Control", "A01_2021-Broken_Access_Control"),
    "A02": ("Cryptographic Failures", "A02_2021-Cryptographic_Failures"),
    "A03": ("Injection", "A03_2021-Injection"),
    "A04": ("Insecure Design", "A04_2021-Insecure_Design"),
    "A05": ("Security Misconfiguration", "A05_2021-Security_Misconfiguration"),
    "A06": ("Vulnerable and Outdated Components", "A06_2021-Vulnerable_and_Outdated_Components"),
    "A07": ("Identification and Authentication Failures", "A07_2021-Identification_and_Authentication_Failures"),
    "A08": ("Software and Data Integrity Failures", "A08_2021-Software_and_Data_Integrity_Failures"),
    "A09": ("Security Logging and Monitoring Failures", "A09_2021-Security_Logging_and_Monitoring_Failures"),
    "A10": ("Server-Side Request Forgery (SSRF)", "A10_2021-Server-Side_Request_Forgery_%28SSRF%29"),
}


def owasp_info(text: str) -> Optional[Dict[str, str]]:
    """'A03:2021 - Injection' / 'A03' -> {'id','name','url','label'}; None if not recognised."""
    m = re.search(r"\bA(0[1-9]|10)\b", str(text or ""))
    if not m:
        return None
    key = "A" + m.group(1)
    name, slug = OWASP_2021[key]
    return {"id": key, "name": name, "url": "https://owasp.org/Top10/" + slug + "/",
            "label": "%s:2021 - %s" % (key, name)}


# --------------------------------------------------------------------------- CVSS v3.1
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss_severity(score: Optional[float]) -> str:
    if score is None:
        return "NONE"
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def cvss31_score(vector: str) -> Optional[float]:
    """Base score for a CVSS:3.1 vector string; None if the vector is malformed."""
    try:
        parts = dict(p.split(":", 1) for p in vector.replace("CVSS:3.1/", "").replace("CVSS:3.0/", "").split("/"))
        scope_changed = parts["S"] == "C"
        iss = 1 - (1 - _CIA[parts["C"]]) * (1 - _CIA[parts["I"]]) * (1 - _CIA[parts["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
        exploit = 8.22 * _AV[parts["AV"]] * _AC[parts["AC"]] * pr * _UI[parts["UI"]]
        if impact <= 0:
            return 0.0
        total = impact + exploit
        return _roundup(min((1.08 if scope_changed else 1.0) * total, 10.0))
    except (KeyError, ValueError):
        return None


def cvss_calculator_url(vector: str) -> str:
    v = vector if vector.startswith("CVSS:") else "CVSS:3.1/" + vector
    return "https://www.first.org/cvss/calculator/3.1#" + v


# --------------------------------------------------------------------------- knowledge base
# key = CWE number.  (name, owasp, typical CVSS vector, description, impact, solution)
def _e(name, owasp, vector, desc, impact, fix):
    return {"name": name, "owasp": owasp, "vector": vector, "description": desc, "impact": impact, "solution": fix}


_V_NET_ALL = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_V_NET_CONF = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
_V_NET_LOW = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"

CWE_KB: Dict[str, Dict[str, str]] = {
    "20": _e(
        "Improper Input Validation", "A03", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "The application accepts data (request fields, configuration values, files, messages) and uses it "
        "without checking that it has the expected type, format, length and range.",
        "Unexpected input can crash the feature, corrupt data, bypass business rules or reach a dangerous "
        "operation (database, file system, command). It is the root cause of many injection bugs.",
        "Validate every input on the server using an allow-list: check type, format, length and range. "
        "Use safe parsing (TryParse / schema validation / bean validation) and reject or default invalid "
        "values instead of converting them blindly. Never rely on client-side checks only."),
    "22": _e(
        "Path Traversal", "A01", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A file path is built from user-controlled input, so sequences such as ../ can point outside the "
        "intended folder.",
        "An attacker can read (or overwrite) arbitrary files such as configuration files, source code, "
        "private keys and password files.",
        "Do not use user input in paths. If you must, take only the file name (Path.GetFileName / "
        "FilenameUtils.getName), resolve it against a fixed base directory, then verify the final "
        "canonical path still starts with that base directory. Prefer IDs that map to files server-side."),
    "78": _e(
        "OS Command Injection", "A03", _V_NET_ALL,
        "User-controlled data is placed in a command that is executed by the operating system shell.",
        "An attacker can run arbitrary commands on the server: steal data, install malware, pivot to the "
        "internal network or take over the host.",
        "Avoid calling the shell. Use language APIs instead. If a process is unavoidable, call the "
        "executable directly with an argument array (no shell), use a fixed command name, and validate "
        "each argument against a strict allow-list."),
    "79": _e(
        "Cross-Site Scripting (XSS)", "A03", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "Untrusted data is written into a web page without proper encoding, so the browser runs it as "
        "script.",
        "An attacker can steal session cookies and tokens, act as the victim, change page content or "
        "redirect users to malicious sites.",
        "Encode output for the context where it is used (HTML, attribute, JavaScript, URL). Use "
        "auto-escaping template engines, avoid innerHTML / v-html / document.write with dynamic data, "
        "sanitise rich text with a library such as DOMPurify, and add a Content-Security-Policy."),
    "89": _e(
        "SQL Injection", "A03", _V_NET_ALL,
        "A SQL query is built by joining strings with user-controlled values, so the input can change the "
        "meaning of the query.",
        "An attacker can read, modify or delete any data in the database, bypass login, and in some "
        "configurations run commands on the database server.",
        "Use parameterised queries / prepared statements (PreparedStatement, SqlCommand.Parameters, "
        "named parameters in JPA/ORM) and never concatenate input into SQL. Give the database account "
        "least privilege and validate input as a second layer."),
    "90": _e(
        "LDAP Injection", "A03", _V_NET_ALL,
        "User input is inserted into an LDAP search filter or distinguished name without escaping.",
        "An attacker can bypass authentication, enumerate directory users or read data they should not "
        "see.",
        "Escape filter and DN values with the platform LDAP encoder, use parameterised filters, and "
        "validate input against an allow-list."),
    "94": _e(
        "Code Injection", "A03", _V_NET_ALL,
        "The application builds code from user-controlled data and executes it (eval, dynamic compilation, "
        "script engines).",
        "An attacker can run arbitrary code inside the application and take complete control of it.",
        "Remove dynamic code evaluation. Use data formats (JSON) instead of code, map input to a fixed set "
        "of operations, and never pass user input to eval / Function / script engines."),
    "95": _e(
        "Eval Injection", "A03", _V_NET_ALL,
        "Data that can be influenced by a user is passed to eval() or a similar dynamic evaluation call.",
        "An attacker can execute arbitrary code in the application context.",
        "Do not use eval / new Function / string timers. Parse data with JSON.parse and map input to a "
        "fixed set of allowed operations."),
    "117": _e(
        "Log Injection (Improper Output Neutralization for Logs)", "A09", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "User-controlled text is written to logs without removing line breaks and control characters.",
        "An attacker can forge log entries, hide their actions or attack log-analysis tools.",
        "Strip or encode CR/LF and control characters before logging, and log structured data (JSON) "
        "rather than concatenated strings."),
    "200": _e(
        "Exposure of Sensitive Information", "A01", _V_NET_LOW,
        "The application reveals information that helps an attacker or that the user should not see.",
        "Leaked details (internal paths, versions, personal data) make further attacks easier and can "
        "breach privacy rules.",
        "Return only what the caller needs, remove debug and diagnostic data from responses, and apply "
        "access control to every data field."),
    "209": _e(
        "Information Exposure Through Error Messages", "A04", _V_NET_LOW,
        "Detailed error information (exception text, stack traces, SQL errors) is sent back to the client.",
        "Attackers learn framework versions, file paths, query structure and logic, which helps them "
        "craft injection and other targeted attacks.",
        "Catch exceptions centrally, log the details on the server and return a generic message with a "
        "correlation ID to the user. Disable debug/detailed errors in production."),
    "215": _e(
        "Debug Information Exposure", "A05", _V_NET_LOW,
        "Debug features or verbose diagnostics are enabled in code that can reach production.",
        "Internal data and behaviour are exposed to anyone who can reach the application.",
        "Disable debug mode and verbose logging in production builds and load such settings from "
        "environment-specific configuration."),
    "250": _e(
        "Execution with Unnecessary Privileges", "A05", "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "A process or container runs as root / administrator although it does not need those rights.",
        "If the application is compromised, the attacker inherits full privileges on the host or "
        "container.",
        "Run as an unprivileged user (USER app in Dockerfile, a dedicated service account) and drop "
        "capabilities that are not required."),
    "256": _e(
        "Plaintext Storage of a Password", "A02", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Passwords are stored or handled without being hashed.",
        "Anyone who reads the database or backups gets every user's password, which is often reused "
        "elsewhere.",
        "Store only salted, slow password hashes (Argon2id, bcrypt, scrypt, PBKDF2) via the framework's "
        "password hasher. Never store or log plain passwords."),
    "284": _e(
        "Improper Access Control", "A01", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "The application does not correctly restrict who may use a resource or function.",
        "Users can see or change data and use features that belong to other users or administrators.",
        "Enforce authorisation on the server for every request using deny-by-default rules, and test "
        "access control for each role."),
    "287": _e(
        "Improper Authentication", "A07", _V_NET_ALL,
        "The application does not properly verify that a user or service is who they claim to be.",
        "An attacker can impersonate users or administrators and access protected functions.",
        "Use a proven authentication framework, enforce strong credentials and MFA, and verify identity "
        "on every protected request."),
    "295": _e(
        "Improper Certificate Validation", "A07", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "TLS certificate or host-name validation is disabled or incomplete.",
        "An attacker on the network path can intercept and modify 'secure' traffic (man-in-the-middle).",
        "Keep default certificate and host-name validation enabled. If you use a private CA, add it to "
        "the trust store instead of disabling checks."),
    "306": _e(
        "Missing Authentication for Critical Function", "A07", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A sensitive function or endpoint can be used without proving who the caller is (for example "
        "token validation is switched off).",
        "Anyone who can reach the function can use it: read data, change records or trigger payments "
        "without logging in.",
        "Require authentication for every sensitive operation. Remove flags that disable token/session "
        "validation, or restrict them to explicitly documented public endpoints, and add tests that "
        "unauthenticated calls are rejected."),
    "311": _e(
        "Missing Encryption of Sensitive Data", "A02", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Sensitive data is stored or sent without encryption.",
        "Data can be read by anyone who intercepts traffic or gets access to storage or backups.",
        "Encrypt data in transit (TLS 1.2+) and at rest with strong, vetted algorithms and managed keys."),
    "312": _e(
        "Cleartext Storage of Sensitive Information", "A02", "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "Sensitive values are saved in readable form (files, database, logs, browser storage).",
        "Anyone with access to the storage location can read the data.",
        "Encrypt sensitive data at rest, avoid storing it when not needed, and keep keys in a secrets "
        "manager."),
    "319": _e(
        "Cleartext Transmission of Sensitive Information", "A02", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Sensitive data is sent over an unencrypted channel such as plain HTTP.",
        "Attackers on the network can read or alter the data in transit.",
        "Use HTTPS/TLS for all connections, enable HSTS, and reject plain HTTP."),
    "321": _e(
        "Hard-coded Cryptographic Key", "A02", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A cryptographic key, salt or IV is written in the source code.",
        "Anyone with the code or binary can decrypt data or forge signed values.",
        "Generate keys randomly, keep them in a key vault / HSM / secrets manager, rotate the exposed "
        "key, and generate a fresh random IV for every encryption."),
    "326": _e(
        "Inadequate Encryption Strength", "A02", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "The protocol or key size used is too weak for current attacks (old SSL/TLS, short keys).",
        "Encrypted data can be broken or downgraded by a determined attacker.",
        "Use TLS 1.2 or 1.3, AES-256 / RSA 2048+ / ECDSA P-256+, and disable obsolete protocols."),
    "327": _e(
        "Use of a Broken or Risky Cryptographic Algorithm", "A02", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A weak or obsolete algorithm (DES, 3DES, RC4, ECB mode, MD5/SHA-1 for security) is used.",
        "Protected data can be decrypted or forged much faster than the designers intended.",
        "Use AES-GCM (or ChaCha20-Poly1305) with random nonces, SHA-256 or stronger for hashing, and "
        "Argon2/bcrypt for passwords. Prefer high-level libraries over hand-built crypto."),
    "328": _e(
        "Use of Weak Hash", "A02", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "MD5 or SHA-1 is used where collision or pre-image resistance matters (integrity, signatures, "
        "password storage).",
        "Hashes can be forged or cracked quickly, allowing tampering or password recovery.",
        "Use SHA-256 or stronger for integrity and a slow password hash (Argon2id, bcrypt, scrypt) for "
        "passwords."),
    "338": _e(
        "Weak Pseudo-Random Number Generator", "A02", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A predictable generator (System.Random, java.util.Random, Math.random) is used for something "
        "security-related such as tokens, OTPs or keys.",
        "An attacker can predict the values and guess reset tokens, session IDs, OTPs or keys.",
        "Use a cryptographically secure generator: RandomNumberGenerator (.NET), SecureRandom (Java), "
        "crypto.randomBytes / crypto.randomUUID (Node), secrets (Python)."),
    "347": _e(
        "Improper Verification of Cryptographic Signature", "A02", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A signature or token (for example a JWT) is accepted without verifying it correctly.",
        "An attacker can forge tokens and impersonate any user.",
        "Always verify signatures with a fixed, expected algorithm and key; reject the 'none' algorithm; "
        "check expiry and audience."),
    "352": _e(
        "Cross-Site Request Forgery (CSRF)", "A01", "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "State-changing requests are accepted without a token proving they came from your own page.",
        "A malicious site can make a logged-in user's browser perform actions such as changing an email "
        "or transferring money.",
        "Enable the framework's CSRF protection (anti-forgery tokens), use SameSite cookies, and require "
        "re-authentication for critical actions."),
    "400": _e(
        "Uncontrolled Resource Consumption", "A04", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "The application does not limit the memory, CPU, time or size of work a request can trigger.",
        "An attacker can exhaust resources and make the service unavailable (denial of service).",
        "Set upper limits (size, count, timeout, rate) and validate numeric inputs against a maximum."),
    "434": _e(
        "Unrestricted File Upload", "A04", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "Uploaded files are accepted and stored without checking type, content and name.",
        "An attacker can upload a web shell or malware, overwrite files or fill the disk.",
        "Allow-list extensions and content types, check file signatures, generate server-side file names, "
        "store uploads outside the web root, limit size and scan for malware."),
    "470": _e(
        "Unsafe Reflection", "A03", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "A class or method name taken from user input is used to load or call code.",
        "An attacker can instantiate unexpected classes or call dangerous methods, sometimes leading to "
        "code execution.",
        "Never use raw input to pick classes or methods. Map input to an allow-list of known handlers."),
    "489": _e(
        "Active Debug Code", "A05", _V_NET_LOW,
        "Debug-only functionality is left enabled in released code.",
        "It can expose internal behaviour or provide a back door.",
        "Remove debug code and endpoints from production builds."),
    "502": _e(
        "Insecure Deserialization", "A08", _V_NET_ALL,
        "Untrusted data is converted back into objects with a deserializer that can create arbitrary "
        "types.",
        "An attacker can trigger remote code execution, denial of service or privilege escalation "
        "through crafted payloads.",
        "Do not deserialize untrusted data with native serializers (BinaryFormatter, ObjectInputStream, "
        "pickle, node-serialize). Use JSON bound to explicit types and add integrity checks/signatures."),
    "522": _e(
        "Insufficiently Protected Credentials", "A07", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Credentials are transmitted or stored in a way that can be read or stolen.",
        "Stolen credentials let an attacker log in as the user.",
        "Protect credentials in transit and at rest, use hashing for passwords and a secrets manager for "
        "service credentials."),
    "532": _e(
        "Sensitive Information in Log Files", "A09", "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "Passwords, tokens, personal or financial data are written to logs.",
        "Anyone with log access (support, ops, attackers who breach the log system) can read the data.",
        "Do not log secrets or personal data; mask or remove sensitive fields and restrict log access."),
    "547": _e(
        "Hard-coded Security-relevant Constant", "A05", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Addresses, URLs or security settings are fixed in the source code.",
        "Infrastructure details leak and the setting cannot be changed per environment without a rebuild.",
        "Move environment-specific values to configuration or environment variables."),
    "601": _e(
        "Open Redirect", "A01", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "The application redirects the user to a URL taken from the request without checking it.",
        "Attackers use your trusted domain in phishing links that send victims to a malicious site.",
        "Redirect only to relative paths or to hosts on an allow-list; map redirect targets to IDs."),
    "611": _e(
        "XML External Entity (XXE) Injection", "A05", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
        "The XML parser processes external entities / DTDs in untrusted XML.",
        "An attacker can read local files, make internal network requests (SSRF) or cause denial of "
        "service.",
        "Disable DTDs and external entities (disallow-doctype-decl, XmlResolver = null), and use "
        "up-to-date parsers with secure defaults."),
    "614": _e(
        "Cookie Without Secure Flag", "A05", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "A sensitive cookie is not marked Secure, so browsers may send it over plain HTTP.",
        "The session can be stolen by anyone who observes unencrypted traffic.",
        "Set Secure, HttpOnly and SameSite on session and authentication cookies."),
    "639": _e(
        "Insecure Direct Object Reference (IDOR)", "A01", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "An object is looked up by an identifier that comes from the client (id in URL or body) without "
        "checking that the user is allowed to access that object.",
        "A user can read or modify other users' records simply by changing the ID.",
        "Check on the server that the signed-in user owns or may access the object (scope queries by "
        "user/tenant, e.g. findByIdAndOwner). Do not rely on hidden IDs; use indirect references or "
        "unguessable IDs as an extra layer."),
    "668": _e(
        "Exposure of Resource to Wrong Sphere", "A04", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Data or objects are shared between parts of the program (or users) that should be isolated.",
        "One component or user can read or change another's state unintentionally.",
        "Copy data deeply (structuredClone, immutable objects), keep state private and expose copies."),
    "732": _e(
        "Incorrect Permission Assignment", "A05", "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "Files, services or resources are created with permissions broader than necessary.",
        "Other users or processes can read or modify the resource.",
        "Apply least privilege to files, directories, services and cloud resources."),
    "770": _e(
        "Allocation of Resources Without Limits", "A04", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "A client-controlled size or count decides how much memory or work is used.",
        "Large values can exhaust memory or CPU and take the service down.",
        "Enforce maximum sizes/page limits (e.g. Math.min(size, MAX)) and validate with schema "
        "constraints."),
    "798": _e(
        "Hard-coded Credentials", "A07", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A password, API key, token or private key is written directly in source code or configuration.",
        "Anyone who can read the repository or binary can use the credential to access systems and "
        "data. Secrets also stay in version-control history.",
        "Revoke and rotate the exposed secret immediately. Load secrets from environment variables or a "
        "secrets manager (Vault, Azure Key Vault, AWS Secrets Manager), remove it from git history, and "
        "add secret scanning to CI."),
    "862": _e(
        "Missing Authorization", "A01", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "A function is reachable without checking whether the caller has permission to use it.",
        "Users can perform actions or see data outside their role.",
        "Add an authorisation check (role/permission/ownership) to every endpoint and test with "
        "different roles."),
    "863": _e(
        "Incorrect Authorization", "A01", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "An authorisation check exists but is wrong or incomplete.",
        "Users can bypass the intended restrictions.",
        "Centralise authorisation logic, use deny-by-default and add negative tests for each rule."),
    "915": _e(
        "Mass Assignment", "A01", "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        "Request data is bound directly to an object or record, including fields the client should not "
        "control.",
        "A user can set protected fields such as role, isAdmin, price or ownerId.",
        "Bind only an explicit allow-list of fields (DTOs / pick) and validate them."),
    "918": _e(
        "Server-Side Request Forgery (SSRF)", "A10", "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "The server fetches a URL that comes from the user.",
        "An attacker can make the server call internal services or cloud metadata endpoints and steal "
        "credentials or data.",
        "Allow-list destination hosts, block private/link-local IP ranges after DNS resolution, disable "
        "redirects and do not return raw responses to the user."),
    "922": _e(
        "Insecure Storage of Sensitive Information", "A04", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "Sensitive values (tokens, personal data) are kept in a store that scripts or other users can "
        "read, such as localStorage.",
        "Any XSS bug or local access exposes the stored data.",
        "Keep session tokens in HttpOnly cookies and avoid storing sensitive data in the browser."),
    "942": _e(
        "Permissive Cross-domain Policy", "A05", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "CORS allows every origin (or reflects any origin), so any website can call the API from a "
        "visitor's browser.",
        "Malicious sites can read responses meant for the logged-in user, especially when credentials "
        "are allowed.",
        "List specific trusted origins, never combine '*' with credentials."),
    "943": _e(
        "NoSQL Injection", "A03", _V_NET_ALL,
        "User input is used as a database query object, so operators such as $ne or $gt can be injected.",
        "An attacker can bypass authentication and read or change data.",
        "Cast inputs to the expected primitive type, use schema validation and sanitise operator keys."),
    "1004": _e(
        "Cookie Without HttpOnly Flag", "A05", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "A sensitive cookie can be read by JavaScript.",
        "Any XSS flaw can steal the session cookie.",
        "Set HttpOnly (and Secure, SameSite) on session cookies."),
    "1021": _e(
        "Clickjacking (Missing Frame Protection)", "A05", "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The page can be embedded in a hidden frame on another site.",
        "Users can be tricked into clicking buttons they cannot see.",
        "Send Content-Security-Policy: frame-ancestors 'none' (or X-Frame-Options: DENY)."),
    "1104": _e(
        "Use of Unmaintained / Vulnerable Third-Party Component", "A06", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "A library or package with known vulnerabilities (or no longer maintained) is used.",
        "Known exploits against the component can be used against your application.",
        "Upgrade to the fixed version, remove unused packages, and run dependency scanning in CI."),
    "1188": _e(
        "Insecure Default Initialization", "A05", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A setting falls back to an insecure or undefined value when configuration is missing.",
        "The application can run in a weaker state without anyone noticing.",
        "Validate required configuration at start-up and fail fast with a clear error."),
    "1321": _e(
        "Prototype Pollution", "A03", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L",
        "User-controlled keys are merged into objects, so '__proto__' or 'constructor' can change the "
        "behaviour of every object.",
        "An attacker can change application logic, bypass checks or cause denial of service.",
        "Reject '__proto__', 'constructor' and 'prototype' keys, use Object.create(null) or Map, and use "
        "safe merge libraries."),
    "1333": _e(
        "Regular Expression Denial of Service (ReDoS)", "A04", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "A regular expression (or a user-supplied pattern) can take exponential time on crafted input.",
        "A single request can hang the CPU and make the service unavailable.",
        "Do not build regexes from user input, avoid nested quantifiers, set match timeouts and limit "
        "input length."),
    "1336": _e(
        "Server-Side Template Injection", "A03", _V_NET_ALL,
        "User input is compiled as part of a template.",
        "An attacker can run code on the server through the template engine.",
        "Never build templates from user input; pass user data only as template variables."),
    "917": _e(
        "Expression Language Injection", "A03", _V_NET_ALL,
        "User input is evaluated as an expression (SpEL, OGNL, MVEL).",
        "An attacker can execute arbitrary code.",
        "Do not evaluate user-supplied expressions; use a restricted evaluation context and allow-lists."),
    "16": _e(
        "Insecure Configuration", "A05", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A component is configured in an insecure way.",
        "Misconfiguration weakens other defences and exposes the application.",
        "Apply the vendor hardening guide and review configuration as code."),
}

# Quick synonyms when the scanner gives no CWE (matched against rule id / message, lower-case).
KEYWORD_TO_CWE: List[Tuple[str, str]] = [
    ("sql", "89"), ("sqli", "89"), ("xss", "79"), ("cross-site scripting", "79"),
    ("command-injection", "78"), ("command injection", "78"), ("path-traversal", "22"),
    ("hardcoded", "798"), ("hard-coded", "798"), ("secret", "798"), ("password", "798"),
    ("api-key", "798"), ("private-key", "798"), ("csrf", "352"), ("ssrf", "918"), ("xxe", "611"),
    ("deserializ", "502"), ("open-redirect", "601"), ("insecure-random", "338"), ("weak-hash", "328"),
    ("md5", "328"), ("sha1", "328"), ("idor", "639"), ("cors", "942"), ("prototype-pollution", "1321"),
]


# Scanner rule ids (hadolint etc.) that carry no CWE but map cleanly to one.
RULE_ID_TO_CWE = {"dl3002": "250"}


# --------------------------------------------------------------------------- lookup helpers
def cwe_numbers(text) -> List[str]:
    """'CWE-89: ...', 'CWE-79, CWE-80', ['CWE-20'] -> ['89'] / ['79','80'] / ['20']"""
    if isinstance(text, (list, tuple, set)):
        text = ", ".join(str(t) for t in text)
    return re.findall(r"CWE[-_ ]?(\d+)", str(text or ""), flags=re.IGNORECASE)


def cwe_url(num: str) -> str:
    return "https://cwe.mitre.org/data/definitions/%s.html" % num


def cwe_title_from_text(text: str, num: str) -> Optional[str]:
    """'CWE-89: Improper Neutralization ... (\\'SQL Injection\\')' -> 'SQL Injection'."""
    m = re.search(r"CWE[-_ ]?%s\s*:\s*([^,]+)" % re.escape(num), str(text or ""), flags=re.IGNORECASE)
    if not m:
        return None
    title = m.group(1).strip()
    q = re.search(r"\('([^']+)'\)", title)
    return q.group(1) if q else title


def guess_cwe(rule_id: str, title: str) -> Optional[str]:
    last = str(rule_id or "").split(".")[-1].lower()
    if last in RULE_ID_TO_CWE:
        return RULE_ID_TO_CWE[last]
    hay = ("%s %s" % (rule_id or "", title or "")).lower()
    for needle, num in KEYWORD_TO_CWE:
        if needle in hay:
            return num
    return None


def lookup(cwe_text, rule_id: str = "", title: str = "") -> Dict:
    """Return the KB entry for a finding (or {}), with its CWE number and whether it was guessed."""
    nums = cwe_numbers(cwe_text)
    guessed = False
    if not nums:
        g = guess_cwe(rule_id, title)
        if g:
            nums, guessed = [g], True
    for n in nums:
        if n in CWE_KB:
            entry = dict(CWE_KB[n])
            entry["cwe"] = n
            entry["guessed"] = guessed
            return entry
    if nums:
        return {"cwe": nums[0], "guessed": guessed}
    return {}


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def nvd_url(cve: str) -> str:
    return "https://nvd.nist.gov/vuln/detail/" + cve.upper()
