"""Fixed, read-only GCP command plans. No cloud calls occur by default.

Execution requires explicit authorization. Only commands regenerated from the
plan's validated parameters can run. Raw SDK output is never included in a report.
The installed SDK may update its local cache; remote resources are not mutated.
"""
from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import threading
from dataclasses import asdict, dataclass
from typing import Any

PROJECT_ID_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")
FRESHNESS_RE = re.compile(r"[1-9][0-9]{0,2}[mhd]\Z")


@dataclass(frozen=True)
class AuditCommand:
    id: str
    category: str
    title: str
    cmd: tuple[str, ...]
    risk_focus: str
    mitre_defended: tuple[str, ...]
    required_permissions: str

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["shell_preview"] = shlex.join(self.cmd)
        result["read_only"] = True
        return result


@dataclass(frozen=True)
class GcpAuditPlan:
    project_id: str
    freshness: str
    log_limit: int
    bucket: str | None
    subnet: str | None
    region: str | None
    sink_name: str | None
    commands: tuple[AuditCommand, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "freshness": self.freshness,
            "log_limit": self.log_limit,
            "command_count": len(self.commands),
            "mode": "dry-run",
            "commands": [c.to_dict() for c in self.commands],
            "warnings": [
                "Use only on explicitly authorized projects with least-privilege existing credentials.",
                "Read operations can consume quota and SDK cache writes; no credential login or elevation is performed.",
                "Results contain aggregate indicators, never raw logs, principals, tokens, or payloads.",
                "Bounded samples are incomplete inventories. Empty log samples do not prove logging is disabled.",
                "Inherited IAM, conditional access, effective org policy and service availability need separate review.",
                "Access Transparency requires an eligible configured environment; absence is not a compliance verdict.",
            ],
        }


def validate_project_id(value: str) -> str:
    if not isinstance(value, str) or not PROJECT_ID_RE.fullmatch(value):
        raise ValueError("Project ID must be 6-30 lowercase letters/digits/hyphens; start with a letter and end alphanumeric.")
    return value


def build_audit_plan(project_id: str, freshness: str = "24h", log_limit: int = 25,
                     bucket: str | None = None, subnet: str | None = None,
                     region: str | None = None, sink_name: str | None = None) -> GcpAuditPlan:
    pid = validate_project_id(project_id)
    if not isinstance(freshness, str) or not FRESHNESS_RE.fullmatch(freshness):
        raise ValueError("Freshness must be 1-999 followed by m, h, or d.")
    if type(log_limit) is not int or not 1 <= log_limit <= 500:
        raise ValueError("Log limit must be 1-500.")
    for value in (bucket, subnet, region, sink_name):
        if value is not None and (not isinstance(value, str) or not NAME_RE.fullmatch(value)):
            raise ValueError("Resource names must contain only letters, digits, dots, underscores or hyphens.")
    if bool(subnet) != bool(region):
        raise ValueError("Subnet and region must be supplied together.")
    out: list[AuditCommand] = []

    def add(cid: str, category: str, title: str, args: list[str], focus: str,
            techniques: tuple[str, ...], permissions: str, projection: str = "json") -> None:
        out.append(AuditCommand(cid, category, title,
                                tuple(["gcloud", *args, f"--project={pid}",
                                       f"--format={projection}", "--quiet"]),
                                focus, techniques, permissions))

    add("project", "context", "Project metadata", ["projects", "describe", pid],
        "Confirm project and lifecycle scope.", ("T1580",), "resourcemanager.projects.get",
        "json(lifecycleState)")
    add("assets", "inventory", "Asset inventory (bounded sample)",
        ["asset", "search-all-resources", f"--scope=projects/{pid}", "--limit=100"],
        "Identify shadow services through authorized inventory review.", ("T1580",),
        "cloudasset.assets.searchAllResources", "json(assetType,state)")
    for cid, args, focus in (
        ("instances", ["compute", "instances", "list"], "Review public IPs and unmanaged compute."),
        ("disks", ["compute", "disks", "list"], "Review storage ownership and snapshot coverage."),
        ("networks", ["compute", "networks", "list"], "Review segmentation boundaries."),
        ("firewalls", ["compute", "firewalls", "list"], "Review broad ingress and egress exceptions."),
        ("sql", ["sql", "instances", "list"], "Review backups and public database exposure."),
    ):
        add(cid, "inventory", f"{cid.title()} inventory (bounded sample)", args + ["--limit=100"],
            focus, ("T1580",), "Corresponding service list permission")
    add("buckets", "storage", "Bucket metadata (bounded sample)",
        ["storage", "buckets", "list", "--limit=100"],
        "Review uniform access, public access prevention, retention lock and versioning.",
        ("T1530", "T1490"), "storage.buckets.list; storage.buckets.get")
    add("iam", "iam", "Project IAM policy", ["projects", "get-iam-policy", pid],
        "Review public grants, primitive roles and Data Access audit configuration.",
        ("T1078.004", "T1098"), "resourcemanager.projects.getIamPolicy")
    add("log_names", "logging", "Log names (bounded sample)",
        ["logging", "logs", "list", f"--limit={log_limit}"],
        "Check expected streams; existence alone does not prove continuity.",
        ("T1562.008",), "logging.logs.list")
    queries = (
        ("admin_activity", 'log_id("cloudaudit.googleapis.com/activity")', "Admin Activity"),
        ("data_access", 'log_id("cloudaudit.googleapis.com/data_access")', "Data Access"),
        ("access_transparency", 'log_id("cloudaudit.googleapis.com/access_transparency")', "Access Transparency"),
    )
    for cid, query, title in queries:
        add(cid, "logging", f"Recent {title} sample",
            ["logging", "read", query, f"--limit={log_limit}", f"--freshness={freshness}"],
            "Verify event presence with a bounded time window; never export raw payloads.",
            ("T1562.008",), "logging.logEntries.list; private logs additionally need logging.privateLogEntries.list",
            "json(timestamp,severity)")
    add("sinks", "logging", "Log sinks (bounded sample)",
        ["logging", "sinks", "list", "--limit=100"],
        "Review disabled sinks, exclusions and centralized archive delivery.",
        ("T1562.008",), "logging.sinks.list")
    add("subnets", "flow_logs", "Subnet Flow Logs configuration (bounded sample)",
        ["compute", "networks", "subnets", "list", "--limit=100"],
        "Review subnet logConfig; also review Network Management Flow Logs configs separately.",
        ("T1048",), "compute.subnetworks.list")
    add("org_policies", "guardrails", "Project-local organization policies (not effective inherited policies)",
        ["org-policies", "list", "--limit=100"],
        "Inspect local constraints; separately evaluate inherited effective constraints.",
        ("T1078.004",), "orgpolicy.policies.list")
    if bucket:
        add("bucket_detail", "storage", "Selected bucket metadata",
            ["storage", "buckets", "describe", f"gs://{bucket}"],
            "Inspect retention lock, versioning and public-access prevention.",
            ("T1490", "T1530"), "storage.buckets.get")
    if subnet:
        add("subnet_detail", "flow_logs", "Selected subnet configuration",
            ["compute", "networks", "subnets", "describe", subnet, f"--region={region}"],
            "Review log sampling and metadata capture.", ("T1048",), "compute.subnetworks.get")
    if sink_name:
        add("sink_detail", "logging", "Selected sink configuration",
            ["logging", "sinks", "describe", sink_name],
            "Review export disablement, exclusions and destination retention separately.",
            ("T1562.008",), "logging.sinks.get")
    return GcpAuditPlan(pid, freshness, log_limit, bucket, subnet, region, sink_name, tuple(out))


def _canonical(plan: GcpAuditPlan) -> GcpAuditPlan:
    canonical = build_audit_plan(plan.project_id, plan.freshness, plan.log_limit,
                                plan.bucket, plan.subnet, plan.region, plan.sink_name)
    if plan != canonical:
        raise ValueError("Plan altered: only exact regenerated read-only commands are permitted.")
    return canonical


def _run_bounded(argv: tuple[str, ...], timeout: int, limit: int) -> tuple[str, int | None, bytes]:
    """Bound output memory and runtime; discard stderr rather than leak SDK messages."""
    data = bytearray()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, shell=False)

    def consume() -> None:
        assert proc.stdout is not None
        try:
            data.extend(proc.stdout.read(limit + 1))
            if len(data) > limit:
                proc.kill()
        finally:
            proc.stdout.close()

    thread = threading.Thread(target=consume, daemon=True)
    thread.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        thread.join()
        return "timeout", None, b""
    thread.join()
    if len(data) > limit:
        return "output_limit", proc.returncode, b""
    return ("ok" if proc.returncode == 0 else "error"), proc.returncode, bytes(data)


def _summarize(cid: str, payload: Any) -> dict[str, Any]:
    """Only fixed strings, counts and booleans leave this boundary."""
    result: dict[str, Any] = {"records_returned": len(payload) if isinstance(payload, list) else 1}
    if cid == "iam" and isinstance(payload, dict):
        bindings = payload.get("bindings", [])
        if isinstance(bindings, list):
            result["public_bindings"] = sum(
                isinstance(b, dict) and isinstance(b.get("members"), list) and
                any(m in ("allUsers", "allAuthenticatedUsers") for m in b["members"])
                for b in bindings)
            result["primitive_privilege_bindings"] = sum(
                isinstance(b, dict) and b.get("role") in ("roles/owner", "roles/editor") for b in bindings)
        result["project_audit_config_present"] = bool(payload.get("auditConfigs"))
    if cid in ("sinks", "sink_detail"):
        records = payload if isinstance(payload, list) else [payload]
        result["disabled_sinks"] = sum(isinstance(r, dict) and r.get("disabled") is True for r in records)
    if cid in ("subnets", "subnet_detail"):
        records = payload if isinstance(payload, list) else [payload]
        result["subnets_with_explicit_flow_logs"] = sum(
            isinstance(r, dict) and (r.get("enableFlowLogs") is True or
            (isinstance(r.get("logConfig"), dict) and r["logConfig"].get("enable") is True))
            for r in records)
    return result


def run_audit_plan(plan: GcpAuditPlan, execute: bool = False, authorized: bool = False,
                   timeout_seconds: int = 30, max_output_bytes: int = 1_048_576) -> dict[str, Any]:
    plan = _canonical(plan)
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 120:
        raise ValueError("Timeout must be 1-120 seconds.")
    if type(max_output_bytes) is not int or not 1024 <= max_output_bytes <= 4_194_304:
        raise ValueError("Output limit must be 1024-4194304 bytes.")
    if execute and not authorized:
        raise ValueError("Execution requires explicit authorization confirmation.")
    payload = plan.to_dict()
    payload["mode"] = "execute" if execute else "dry-run"
    results = []
    executable = shutil.which("gcloud") if execute else None
    for command in plan.commands:
        result: dict[str, Any] = {"command_id": command.id, "status": "planned", "executed": False}
        if execute and not executable:
            result["status"] = "skipped_no_gcloud"
        elif execute:
            try:
                status, code, raw = _run_bounded((executable, *command.cmd[1:]), timeout_seconds, max_output_bytes)
                result.update(status=status, returncode=code, executed=True)
                if status == "ok":
                    try:
                        parsed = json.loads(raw)
                        if not isinstance(parsed, (dict, list)):
                            raise ValueError("Unexpected JSON shape")
                        result["summary"] = _summarize(command.id, parsed)
                    except (ValueError, UnicodeError):
                        result["status"] = "invalid_json"
            except OSError:
                result["status"] = "execution_error"
        results.append(result)
    payload["results"] = results
    payload["complete"] = all(r["status"] in ("ok", "planned") for r in results)
    return payload


def format_report_markdown(report: dict[str, Any]) -> str:
    lines = ["# Read-only GCP posture audit", "", f"Mode: {report['mode']}",
             f"Project: {report['project_id']}", f"Complete: {report['complete']}", ""]
    lines += [f"- {warning}" for warning in report["warnings"]]
    results = {r["command_id"]: r for r in report["results"]}
    for command in report["commands"]:
        result = results[command["id"]]
        lines += ["", f"## {command['title']}", f"Status: {result['status']}",
                  f"Focus: {command['risk_focus']}", f"Permissions: {command['required_permissions']}",
                  "```text", command["shell_preview"], "```"]
        if "summary" in result:
            lines.append("Summary: " + json.dumps(result["summary"], sort_keys=True))
    return "\n".join(lines) + "\n"


def format_report_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2) + "\n"
