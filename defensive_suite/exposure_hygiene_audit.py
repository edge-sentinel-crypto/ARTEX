"""Passive local hygiene checks. Never executes discovered code or contacts a host.

Findings are triage indicators, not proof of compromise. Scans skip links,
non-regular files, generated/vendor trees and oversized content. No matched
credential value (including a prefix or suffix) is included in output.
"""
from __future__ import annotations

import difflib
import json
import math
import os
import re
import stat
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIR_NAMES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", ".next"})
SECRET_PATTERNS = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("gcp_api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b")),
    ("provider_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|ya29\.[A-Za-z0-9._-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("generic_secret", re.compile(r"(?i)\b(?:aws_secret_access_key|api_key|secret_key|client_secret|access_token|auth_token|db_password|database_password|private_token|password)\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_./+=:@-]{12,})")),
)
HOOK_SIGNALS = (
    ("network_fetch", re.compile(r"https?://|\b(?:curl|wget)\b", re.I)),
    ("inline_interpreter", re.compile(r"\b(?:bash|sh)\s+-c|\b(?:node|python[23]?)\s+-[ec]|powershell|pwsh", re.I)),
    ("encoded_content", re.compile(r"base64|fromCharCode|atob\(", re.I)),
    ("environment_access", re.compile(r"process\.env|os\.environ|printenv|\.aws/credentials", re.I)),
)
NPM_COMMON = ("lodash", "express", "axios", "react", "webpack", "eslint", "typescript", "dotenv")
PYPI_COMMON = ("requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi", "boto3", "pydantic", "pyyaml")
BACKUP_ENDINGS = (".sql", ".dump", ".bak", ".snapshot", ".rdb", ".sql.gz", ".tar.gz", ".tgz", ".tar", ".zip")
SENSITIVE_NAMES = {"credentials.json", "service-account.json", "id_rsa", "id_ed25519"}
SENSITIVE_WORDS = ("confidential", "payroll", "financial", "credentials", "secret")
SHARED_PARTS = {"public", "www", "wwwroot", "static", "shared", "shares", "exports", "downloads"}


@dataclass(frozen=True)
class Finding:
    check_id: str
    category: str
    severity: str
    title: str
    path: str
    detail: str
    mitre_attack: list[str]
    remediation: str
    line: int | None = None
    redacted_evidence: str | None = None


@dataclass
class HygieneScanReport:
    target_dir: str = "."
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    checks_executed: list[str] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    limits: dict[str, int] = field(default_factory=dict)

    def severity_counts(self) -> dict[str, int]:
        return {k: sum(f.severity == k for f in self.findings) for k in ("critical", "high", "medium", "low", "info")}

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result.update(finding_count=len(self.findings), severity_counts=self.severity_counts(),
                      complete=not self.errors, coverage="bounded passive review; see skipped counts and limits")
        return result


def redact_secret(value: str) -> str:
    return "[REDACTED]"


def _safe_label(value: str) -> str:
    for _, regex in SECRET_PATTERNS:
        value = regex.sub("[REDACTED]", value)
    return "".join(c if 32 <= ord(c) < 127 and c not in "`<>|" else "?" for c in value)[:240]


def _relative(path: Path, root: Path) -> str:
    try:
        return _safe_label(path.relative_to(root).as_posix())
    except ValueError:
        return "[explicit-input]/" + _safe_label(path.name)


def _path(value: str | Path, directory: bool) -> Path:
    p = Path(os.path.abspath(value))
    if any(item.is_symlink() for item in (p, *p.parents)):
        raise ValueError("Symbolic-link paths are excluded from audit scope.")
    if not (p.is_dir() if directory else p.is_file()):
        raise ValueError("Expected authorized directory or regular input file is missing.")
    return p


def _read(path: Path, limit: int) -> bytes:
    """Reject final-component links and special files before bounded reads."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Non-regular input file excluded.")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(limit + 1)
    finally:
        os.close(fd)


def _walk(root: Path, report: HygieneScanReport, max_files: int) -> list[Path]:
    paths = []
    def error(_: OSError) -> None:
        report.errors.append("directory_unreadable")
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=error):
        kept = []
        for name in sorted(dirs):
            child = Path(parent) / name
            if name in SKIP_DIR_NAMES or child.is_symlink():
                report.skipped["excluded_directories"] = report.skipped.get("excluded_directories", 0) + 1
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            child = Path(parent) / name
            try:
                if not stat.S_ISREG(child.lstat().st_mode):
                    report.skipped["links_or_special_files"] = report.skipped.get("links_or_special_files", 0) + 1
                    continue
            except OSError:
                report.errors.append("file_metadata_unreadable")
                continue
            if len(paths) >= max_files:
                report.errors.append("file_count_limit_reached")
                return paths
            paths.append(child)
    return paths


def _finding(report: HygieneScanReport, cid: str, category: str, title: str, path: str,
             detail: str, remediation: str, techniques: list[str], severity: str = "high",
             line: int | None = None, secret: bool = False) -> None:
    if len(report.findings) >= 10000:
        if "finding_limit_reached" not in report.errors:
            report.errors.append("finding_limit_reached")
        return
    report.findings.append(Finding(cid, category, severity, title, path, detail, techniques,
                                   remediation, line, "[REDACTED]" if secret else None))


def _sensitive(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith(".env") or name in SENSITIVE_NAMES or path.suffix.lower() in {".pem", ".key", ".p12", ".pfx"} or any(w in name for w in SENSITIVE_WORDS)


def _near_name(name: str, common: tuple[str, ...]) -> bool:
    return name not in common and any(0 < abs(len(name) - len(other)) <= 1 and difflib.SequenceMatcher(None, name, other).ratio() >= .84 or len(name) == len(other) and sum(a != b for a, b in zip(name, other)) in (1, 2) for other in common)


def _supply_chain(path: Path, text: str, report: HygieneScanReport, loc: str) -> None:
    if path.name == "package.json":
        try:
            pkg = json.loads(text)
            if not isinstance(pkg, dict):
                raise ValueError("Expected object")
            scripts = pkg.get("scripts", {})
            if not isinstance(scripts, dict):
                raise ValueError("Expected script object")
            for hook in ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"):
                command = scripts.get(hook)
                if isinstance(command, str) and command.strip():
                    signals = [name for name, regex in HOOK_SIGNALS if regex.search(command)]
                    _finding(report, "HYG-SCM-NPM-HOOK", "supply_chain", "npm install lifecycle hook", loc,
                             f"Hook {hook}; indicators: {', '.join(signals) or 'automatic execution'}. Hook content omitted.",
                             "Review publisher/provenance; install with scripts disabled until explicitly reviewed.", ["T1195.002"],
                             "high" if signals else "medium")
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = pkg.get(section, {})
                if not isinstance(deps, dict):
                    raise ValueError("Expected dependency object")
                for name in deps:
                    if _near_name(name.lower(), NPM_COMMON):
                        _finding(report, "HYG-SCM-NPM-TYPOSQUAT", "supply_chain", "Possible npm package name confusion", loc,
                                 "Dependency resembles a common package name; heuristic, not a malware verdict.",
                                 "Verify intended package name, publisher and registry provenance.", ["T1195.002"])
        except (ValueError, TypeError):
            report.errors.append("package_manifest_invalid:" + loc)
    elif path.name == "setup.py":
        if re.search(r"\bcmdclass\b|subprocess|os\.system|os\.popen|urllib\.request|requests\.|socket\.", text):
            _finding(report, "HYG-SCM-PY-SETUP", "supply_chain", "Python build/install hook review needed", loc,
                     "Potential custom command, process or network API in setup.py. File was not executed.",
                     "Review build backend and build pinned wheels in an isolated non-secret environment.", ["T1195.002", "T1059.006"])
    elif path.name.startswith("requirements") and path.suffix == ".txt":
        for no, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith(("#", "-")):
                continue
            name = re.split(r"[=<>!~\[;\s]", line.strip(), 1)[0].lower()
            if _near_name(name, PYPI_COMMON):
                _finding(report, "HYG-SCM-PY-TYPOSQUAT", "supply_chain", "Possible Python package name confusion", loc,
                         "Requirement resembles a popular package name; review required.",
                         "Use a curated registry and hash-pinned dependencies.", ["T1195.002"], line=no)


def _backup(path: Path, loc: str, size: int, baseline: int | None, report: HygieneScanReport) -> None:
    if size == 0:
        _finding(report, "HYG-BKP-ZERO", "backup_integrity", "Empty backup candidate", loc,
                 "Zero bytes; investigate failed export or truncation. No restore was attempted.",
                 "Verify jobs; retain isolated immutable backups and test restores.", ["T1490", "T1485"], "critical")
    elif baseline is not None and size < baseline * .25:
        _finding(report, "HYG-BKP-SHRINK", "backup_integrity", "Backup size below explicit baseline", loc,
                 f"{size} bytes versus {baseline} baseline bytes; below 25%. Only compare equivalent snapshots.",
                 "Review job output and perform a controlled restore test.", ["T1490", "T1485"])
    if size and path.name.lower().endswith((".gz", ".tgz")):
        try:
            if _read(path, 2)[:2] != b"\x1f\x8b":
                _finding(report, "HYG-BKP-HEADER", "backup_integrity", "Backup gzip header mismatch", loc,
                         "Magic bytes are unexpected; this is not a full archive validation.",
                         "Verify archived checksums and test restoration offline.", ["T1490"])
        except (OSError, ValueError):
            report.errors.append("backup_header_unreadable:" + loc)


def _json_snapshot(path: Path, limit: int = 1_048_576) -> Any:
    raw = _read(path, limit)
    if len(raw) > limit:
        raise ValueError("Snapshot exceeds size limit.")
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        raise ValueError("Snapshot must contain valid JSON.") from None


def _headers(path: Path, report: HygieneScanReport) -> None:
    raw = _read(path, 1_048_576)
    if len(raw) > 1_048_576:
        raise ValueError("Header snapshot exceeds size limit.")
    text = raw.decode("utf-8")
    headers: dict[str, list[str]] = {}
    if text.lstrip().startswith("{"):
        obj = json.loads(text)
        if not isinstance(obj, dict):
            raise ValueError("Headers must be a JSON object or raw header lines.")
        for key, value in obj.items():
            values = value if isinstance(value, list) else [value]
            if not all(isinstance(v, str) for v in values):
                raise ValueError("Header values must be strings or string arrays.")
            headers[str(key).lower()] = values
    else:
        for line in text.splitlines():
            if not line.strip() or line.startswith("HTTP/"):
                continue
            if ":" not in line:
                raise ValueError("Malformed raw header snapshot.")
            key, value = line.split(":", 1)
            headers.setdefault(key.strip().lower(), []).append(value.strip())
    if not headers:
        raise ValueError("Header snapshot is empty.")
    for name in ("strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy"):
        if not any(headers.get(name, [])):
            _finding(report, "HYG-HTTP-MISSING-" + name.upper(), "http_auth_hygiene", "Recommended response header absent", "[headers]",
                     name + " is absent from this snapshot; HTTPS and application context must be checked.",
                     "Configure an appropriate response policy at the application or reverse proxy.", ["T1190"], "medium")
    if headers.get("access-control-allow-origin") == ["*"] and "true" in [s.lower() for s in headers.get("access-control-allow-credentials", [])]:
        _finding(report, "HYG-HTTP-CORS", "http_auth_hygiene", "Invalid credentialed wildcard CORS configuration", "[headers]",
                 "Browsers reject credentialed wildcard responses; this combination is not proof of a CORS bypass.",
                 "Configure explicit trusted origins and validate actual credentialed behavior.", ["T1190"], "medium")
    for cookie in headers.get("set-cookie", []):
        attrs = {p.strip().split("=", 1)[0].lower() for p in cookie.split(";")[1:]}
        if not {"secure", "httponly", "samesite"}.issubset(attrs):
            _finding(report, "HYG-HTTP-COOKIE-FLAGS", "http_auth_hygiene", "Cookie protective attribute review", "[headers]",
                     "A cookie lacks Secure, HttpOnly or SameSite. Determine whether it is an authentication cookie; values omitted.",
                     "Set appropriate protective flags and test authentication/session behavior.", ["T1539"], "medium")
    if "www-authenticate" not in headers:
        _finding(report, "HYG-HTTP-AUTH-UNKNOWN", "http_auth_hygiene", "Authentication cannot be assessed from response headers", "[headers]",
                 "No challenge header observed. Many valid applications use cookies or OIDC redirects; absence is not a bypass.",
                 "Run authorized negative authorization and cross-tenant integration tests in a nonproduction environment.", ["T1190"], "info")


def _share_acl_snapshot(path: Path, report: HygieneScanReport) -> None:
    obj = _json_snapshot(path)
    if not isinstance(obj, dict) or not isinstance(obj.get("shares"), list):
        raise ValueError("ACL snapshot requires a shares array.")
    broad = {"everyone", "authenticated users", "anonymous logon", "s-1-1-0", "s-1-5-11", "s-1-5-7", "*"}
    allowed = {"read", "list", "write", "modify", "full_control"}
    for share in obj["shares"]:
        if not isinstance(share, dict) or type(share.get("sensitive")) is not bool or not isinstance(share.get("grants"), list):
            raise ValueError("Invalid normalized share ACL record.")
        for grant in share["grants"]:
            if not isinstance(grant, dict) or not isinstance(grant.get("principal"), str) or grant.get("type") not in ("allow", "deny") or not isinstance(grant.get("permissions"), list) or not all(isinstance(p, str) and p in allowed for p in grant["permissions"]):
                raise ValueError("Invalid normalized ACL grant.")
            if grant["type"] != "allow" or grant["principal"].lower() not in broad:
                continue
            write = bool(set(grant["permissions"]) & {"write", "modify", "full_control"})
            if write or share["sensitive"] and grant["permissions"]:
                _finding(report, "HYG-SHARE-BROAD-ACL", "acl_and_share_hygiene", "Broad allow entry in normalized share ACL", "[share-acl]",
                         "Broad write grant or broad access to a classified-sensitive share. Deny precedence and filesystem inheritance are not evaluated.",
                         "Review effective share and filesystem ACLs with the data owner; narrow unnecessary broad grants.", ["T1039", "T1222.001"])


def run_hygiene_scan(target_dir: str | Path, backup_dir: str | Path | None = None,
                     backup_baseline_bytes: int | None = None, log_dir: str | Path | None = None,
                     http_headers_file: str | Path | None = None, max_file_bytes: int = 2_097_152,
                     service_status_file: str | Path | None = None, expected_services: tuple[str, ...] = (),
                     stale_hours: float = 24, max_files: int = 10000,
                     acl_snapshot_file: str | Path | None = None) -> HygieneScanReport:
    root = _path(target_dir, True)
    if type(max_file_bytes) is not int or not 1 <= max_file_bytes <= 16_777_216:
        raise ValueError("File byte limit must be 1-16777216.")
    if type(max_files) is not int or not 1 <= max_files <= 100000:
        raise ValueError("File count limit must be 1-100000.")
    if backup_baseline_bytes is not None and (type(backup_baseline_bytes) is not int or backup_baseline_bytes <= 0):
        raise ValueError("Backup baseline must be a positive integer.")
    if not math.isfinite(stale_hours) or stale_hours <= 0:
        raise ValueError("Stale threshold must be positive and finite.")
    if expected_services and not service_status_file:
        raise ValueError("Expected services require an explicit service snapshot.")
    report = HygieneScanReport(limits={"max_file_bytes": max_file_bytes, "max_files": max_files, "max_total_content_bytes": 67_108_864, "max_findings": 10000})
    report.checks_executed = ["secret_and_env_exposure", "supply_chain_hooks_and_typosquat", "backup_snapshot_integrity", "posix_mode_and_share_path_hygiene"]
    files = _walk(root, report, max_files)
    report.files_scanned = len(files)
    consumed = 0
    for path in files:
        loc = _relative(path, root)
        try:
            metadata = path.lstat()
            size, mode = metadata.st_size, stat.S_IMODE(metadata.st_mode)
        except OSError:
            report.errors.append("file_metadata_unreadable:" + loc)
            continue
        if path.name.lower().startswith(".env") and path.name.lower() not in (".env.example", ".env.sample", ".env.template"):
            _finding(report, "HYG-ENV-001", "secret_exposure", "Environment file present", loc,
                     "Presence does not establish public or Git exposure. Review placement and access.",
                     "Keep runtime secrets outside source/static roots and use a secret manager.", ["T1552.001"])
        if _sensitive(path) and mode & stat.S_IROTH:
            _finding(report, "HYG-ACL-WORLDREAD", "acl_and_share_hygiene", "World-readable sensitive-file indicator", loc,
                     "POSIX mode allows world-read. Effective ACLs and Windows shares are not evaluated.",
                     "Review actual owner/group/ACL and restrict access through approved change control.", ["T1552.001"])
        if mode & stat.S_IWOTH:
            _finding(report, "HYG-ACL-WORLDWRITE", "acl_and_share_hygiene", "World-writable file", loc,
                     "POSIX mode permits untrusted local users to alter content.",
                     "Review owner and permissions; remove unnecessary write access.", ["T1222.002"])
        if _sensitive(path) and any(p.lower() in SHARED_PARTS for p in path.relative_to(root).parts[:-1]):
            _finding(report, "HYG-SHARE-SENSITIVE", "acl_and_share_hygiene", "Sensitive-file indicator in public/shared path", loc,
                     "Path heuristic only; no network share was queried or copied.",
                     "Review effective ACLs, DLP and public-access policies.", ["T1039", "T1135"])
        if path.name.lower().endswith(BACKUP_ENDINGS):
            _backup(path, loc, size, backup_baseline_bytes, report)
        if size > max_file_bytes:
            report.skipped["oversized_files"] = report.skipped.get("oversized_files", 0) + 1
            continue
        if consumed + size > 67_108_864:
            report.errors.append("total_content_budget_reached")
            break
        try:
            raw = _read(path, max_file_bytes)
        except (OSError, ValueError):
            report.errors.append("content_unreadable:" + loc)
            continue
        consumed += len(raw)
        if len(raw) > max_file_bytes:
            report.skipped["oversized_files"] = report.skipped.get("oversized_files", 0) + 1
            continue
        if b"\x00" in raw:
            report.skipped["binary_files"] = report.skipped.get("binary_files", 0) + 1
            continue
        text = raw.decode("utf-8", errors="replace")
        for line_no, line in enumerate(text.splitlines(), 1):
            for name, regex in SECRET_PATTERNS:
                if regex.search(line):
                    _finding(report, "HYG-SEC-" + name.upper(), "secret_exposure", "Potential hardcoded secret", loc,
                             f"Pattern {name}; value entirely omitted. Synthetic examples can also match.",
                             "Confirm locally, remove from exposure and rotate any real credential.", ["T1552.001"], line=line_no, secret=True)
        _supply_chain(path, text, report, loc)
    if backup_dir:
        directory = _path(backup_dir, True)
        for path in _walk(directory, report, max_files):
            if path not in files or not path.name.lower().endswith(BACKUP_ENDINGS):
                try:
                    _backup(path, _relative(path, root), path.stat().st_size, backup_baseline_bytes, report)
                except OSError:
                    report.errors.append("backup_metadata_unreadable")
    if log_dir:
        report.checks_executed.append("audit_log_continuity")
        directory = _path(log_dir, True)
        logs = _walk(directory, report, max_files)
        nonempty = []
        for path in logs:
            try:
                metadata = path.stat()
                if metadata.st_size:
                    nonempty.append(metadata.st_mtime)
                else:
                    _finding(report, "HYG-LOG-EMPTY", "monitoring_continuity", "Empty log file indicator", _relative(path, root),
                             "Could be log rotation or truncation; correlate with remote ingestion and service heartbeat.",
                             "Review expected rotation and forwarding continuity.", ["T1070.002"], "medium")
            except OSError:
                report.errors.append("log_metadata_unreadable")
        if not nonempty or time.time() - max(nonempty) > stale_hours * 3600:
            _finding(report, "HYG-LOG-GAP", "monitoring_continuity", "No recent nonempty log in configured directory", "[logs]",
                     "Configured source has no nonempty recent file. Low activity, remote-only logs and rotation can explain this.",
                     "Verify agent health, clock, ingestion lag and SIEM heartbeat.", ["T1562.001"])
    if service_status_file:
        report.checks_executed.append("monitoring_service_snapshot")
        obj = _json_snapshot(_path(service_status_file, False))
        if not isinstance(obj, dict) or not isinstance(obj.get("services"), dict):
            raise ValueError("Service snapshot requires {services: {name: {active: bool, heartbeat_epoch: number}}}.")
        for name in expected_services or tuple(obj["services"]):
            state = obj["services"].get(name)
            if state is None:
                _finding(report, "HYG-SVC-MISSING", "monitoring_continuity", "Expected monitoring service absent", "[services]",
                         "An expected service is missing from the supplied snapshot.", "Verify service and inventory scope.", ["T1562.001"])
                continue
            if not isinstance(state, dict) or type(state.get("active")) is not bool or type(state.get("heartbeat_epoch")) not in (int, float) or not math.isfinite(state["heartbeat_epoch"]):
                raise ValueError("Invalid monitoring service record.")
            age = time.time() - state["heartbeat_epoch"]
            if not state["active"] or age > stale_hours * 3600 or age < -300:
                _finding(report, "HYG-SVC-HEALTH", "monitoring_continuity", "Monitoring service inactive or heartbeat invalid/stale", "[services]",
                         "Snapshot reports inactive service, stale heartbeat or future clock anomaly.",
                         "Validate actual service status and remote SIEM delivery; snapshot is not a live service probe.", ["T1562.001"])
    if acl_snapshot_file:
        report.checks_executed.append("normalized_share_acl_snapshot")
        _share_acl_snapshot(_path(acl_snapshot_file, False), report)
    if http_headers_file:
        report.checks_executed.append("http_security_headers")
        _headers(_path(http_headers_file, False), report)
    return report


def format_report_json(report: HygieneScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_report_markdown(report: HygieneScanReport) -> str:
    obj = report.to_dict()
    lines = ["# Passive exposure and hygiene report", "", f"Files considered: {obj['files_scanned']}",
             f"Findings: {obj['finding_count']}", f"Complete within selected scope: {obj['complete']}",
             "Coverage: " + obj["coverage"], "Skipped: " + json.dumps(obj["skipped"]), "",
             "No code was executed; no network requests were made; matches are fully redacted."]
    for finding in obj["findings"]:
        lines += ["", f"## [{finding['severity'].upper()}] {finding['title']}",
                  f"Check: {finding['check_id']}; path: {finding['path']}; line: {finding['line']}",
                  finding["detail"], "Control: " + finding["remediation"],
                  "ATT&CK: " + ", ".join(finding["mitre_attack"])]
        if finding["redacted_evidence"]:
            lines.append("Evidence: [REDACTED]")
    if obj["errors"]:
        lines += ["", "## Incomplete checks", *["- " + e for e in obj["errors"]]]
    return "\n".join(lines) + "\n"
