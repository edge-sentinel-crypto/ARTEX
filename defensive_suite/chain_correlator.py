"""Offline deterministic multi-step attack chain correlation engine.

Evaluates normalized JSON telemetry streams against the Top 5 priority packs
(11 multi-step chains across Identity Lifecycle, Tenant Continuity, Telemetry
Completeness, Release-to-Runtime Binding, and Effective Outbound Boundaries).

Contract:
- Strictly offline and stdlib-only; no network or process calls.
- Reports explicit status 'alert', 'clean', or 'unknown'.
- Missing required telemetry sources always yield 'unknown', never 'clean'.
- Handles delayed or out-of-order timestamps by sorting on parsed UTC time.
- Never joins unrelated tenants on same-tenant correlation chains.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Callable, Sequence

from .threat_catalog import TAXONOMY_VERSION, read_json

DEFAULT_WINDOW_SECONDS = 7200.0


def _parse_ts(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Event timestamp must be a non-empty ISO-8601 string or epoch number.")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _normalize_payload(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str], list[dict[str, Any]], dict[str, Any]]:
    if not isinstance(payload, dict):
        raise ValueError("Correlation input must be a JSON object.")
    raw_events = payload.get("events", [])
    if not isinstance(raw_events, list):
        raise ValueError("'events' must be a JSON array.")
    events: list[dict[str, Any]] = []
    observed_sources: set[str] = set()
    for idx, item in enumerate(raw_events):
        if not isinstance(item, dict):
            raise ValueError(f"Event {idx} must be a JSON object.")
        src = item.get("source")
        etype = item.get("event_type")
        if not isinstance(src, str) or not src.strip():
            raise ValueError(f"Event {idx} missing non-empty 'source'.")
        if not isinstance(etype, str) or not etype.strip():
            raise ValueError(f"Event {idx} missing non-empty 'event_type'.")
        ts = _parse_ts(item.get("timestamp"))
        normalized = dict(item)
        normalized["_ts"] = ts
        events.append(normalized)
        observed_sources.add(src.strip())

    # Sort chronologically so delayed/out-of-order telemetry evaluates deterministically.
    events.sort(key=lambda e: e["_ts"])

    present_raw = payload.get("present_sources")
    if present_raw is None:
        available_sources = set(observed_sources)
    else:
        if not isinstance(present_raw, list) or not all(isinstance(s, str) and s.strip() for s in present_raw):
            raise ValueError("'present_sources' must be a list of non-empty strings.")
        available_sources = {s.strip() for s in present_raw} | observed_sources

    approved_raw = payload.get("approved_changes", [])
    if not isinstance(approved_raw, list) or not all(isinstance(a, dict) for a in approved_raw):
        raise ValueError("'approved_changes' must be a list of objects.")

    policy = payload.get("policy", {})
    if not isinstance(policy, dict):
        raise ValueError("'policy' must be a JSON object.")

    return events, available_sources, approved_raw, policy


def _has_approval(
    approved_changes: list[dict[str, Any]],
    chain_id: str,
    change_record_id: str | None = None,
    match_fields: dict[str, Any] | None = None,
) -> bool:
    for rec in approved_changes:
        rec_chain = rec.get("chain_id")
        if rec_chain is not None and rec_chain != chain_id:
            continue
        if change_record_id and rec.get("change_record_id") == change_record_id:
            if not match_fields:
                return True
            if all(rec.get(k) in (None, v) for k, v in match_fields.items()):
                return True
        elif match_fields and rec.get("approved") is True:
            if all(rec.get(k) == v for k, v in match_fields.items()):
                return True
    return False


# --- Pack 1: Identity Lifecycle (CHAIN-001, CHAIN-002, CHAIN-003) ---

def _eval_chain_001(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    window = float(policy.get("window_seconds", DEFAULT_WINDOW_SECONDS))
    findings: list[dict[str, Any]] = []
    resets = [e for e in events if e["source"] == "itsm_recovery" and e["event_type"] in ("mfa_reset", "tap_issued", "recovery_exception")]
    enrolls = [e for e in events if e["source"] == "idp_audit" and e["event_type"] in ("factor_enrolled", "device_registered")]
    accesses = [e for e in events if e["source"] == "app_access" and e["event_type"] == "sensitive_app_login" and e.get("outcome") == "success"]

    for reset in resets:
        tenant = reset.get("tenant_id")
        subject = reset.get("subject_id")
        if not tenant or not subject:
            continue
        verified_proof = bool(reset.get("independent_proof_verified")) and reset.get("requester_id") != reset.get("approver_id")
        if verified_proof and _has_approval(
            approved,
            "CHAIN-001",
            change_record_id=reset.get("ticket_id"),
            match_fields={"tenant_id": tenant, "subject_id": subject},
        ):
            continue
        for enroll in enrolls:
            if enroll.get("tenant_id") != tenant or enroll.get("subject_id") != subject:
                continue
            if not (0 <= enroll["_ts"] - reset["_ts"] <= window):
                continue
            for login in accesses:
                if login.get("tenant_id") != tenant or login.get("subject_id") != subject:
                    continue
                if not (0 <= login["_ts"] - enroll["_ts"] <= window):
                    continue
                findings.append({
                    "tenant_id": tenant,
                    "subject_id": subject,
                    "ticket_id": reset.get("ticket_id"),
                    "device_id": enroll.get("device_id"),
                    "application": login.get("application"),
                    "reason": "Unverified or self-approved recovery reset followed by new factor enrollment and successful sensitive app login.",
                })
    return findings


def _eval_chain_002(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    trust_edits = [e for e in events if e["source"] == "idp_federation" and e["event_type"] in ("trust_modified", "issuer_updated", "signing_cert_changed")]
    cloud_uses = [e for e in events if e["source"] == "cloud_iam" and e["event_type"] in ("federated_role_assumed", "cloud_role_created") and e.get("outcome") == "success"]
    suspensions = [e for e in events if e["source"] == "idp_lifecycle" and e["event_type"] == "user_suspended"]

    for edit in trust_edits:
        tenant = edit.get("tenant_id")
        issuer = edit.get("issuer_id")
        trust_id = edit.get("trust_id")
        if not tenant or not trust_id:
            continue
        is_approved = _has_approval(
            approved,
            "CHAIN-002",
            change_record_id=edit.get("change_record_id"),
            match_fields={"tenant_id": tenant, "trust_id": trust_id},
        )
        for use in cloud_uses:
            if use.get("tenant_id") != tenant or use.get("trust_id") != trust_id:
                continue
            if issuer and use.get("issuer_id") and use.get("issuer_id") != issuer:
                continue
            if use["_ts"] < edit["_ts"]:
                continue
            post_suspension = any(
                s.get("tenant_id") == tenant
                and s.get("subject_id") == edit.get("actor_id")
                and use["_ts"] >= s["_ts"]
                for s in suspensions
            )
            if not is_approved or post_suspension:
                findings.append({
                    "tenant_id": tenant,
                    "trust_id": trust_id,
                    "issuer_id": issuer,
                    "derived_principal_id": use.get("derived_principal_id"),
                    "post_suspension_use": post_suspension,
                    "reason": (
                        "Derived federated cloud identity remained active after originating user suspension."
                        if post_suspension
                        else "Privileged cloud access succeeded under an unapproved federation trust change."
                    ),
                })
    return findings


def _eval_chain_003(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    window = float(policy.get("window_seconds", 86400.0))
    sensitive_scopes = set(policy.get("sensitive_oauth_scopes", ["Mail.Read", "Files.Read.All", "offline_access", "Directory.Read.All"]))
    approved_clients = set(policy.get("approved_oauth_clients", []))
    findings: list[dict[str, Any]] = []

    grants = [e for e in events if e["source"] == "idp_oauth" and e["event_type"] in ("device_code_grant", "delegated_consent_grant") and e.get("outcome") == "success"]
    reads = [e for e in events if e["source"] == "saas_api_access" and e["event_type"] in ("mailbox_read", "drive_read", "repo_read") and e.get("outcome") == "success"]

    for grant in grants:
        tenant = grant.get("tenant_id")
        subject = grant.get("subject_id")
        client_id = grant.get("client_id")
        grant_id = grant.get("grant_id")
        if not tenant or not subject or not client_id:
            continue
        if client_id in approved_clients:
            continue
        if _has_approval(
            approved,
            "CHAIN-003",
            change_record_id=grant.get("change_record_id"),
            match_fields={"tenant_id": tenant, "client_id": client_id},
        ):
            continue
        scopes = set(grant.get("scopes", []))
        is_device_flow = grant["event_type"] == "device_code_grant"
        if not is_device_flow and not (scopes & sensitive_scopes):
            continue
        for read in reads:
            if read.get("tenant_id") != tenant or read.get("subject_id") != subject:
                continue
            if grant_id and read.get("grant_id") and read.get("grant_id") != grant_id:
                continue
            if read.get("client_id") != client_id:
                continue
            if not (0 <= read["_ts"] - grant["_ts"] <= window):
                continue
            if read.get("interactive") is False or (grant.get("asn") and read.get("asn") and grant.get("asn") != read.get("asn")):
                findings.append({
                    "tenant_id": tenant,
                    "subject_id": subject,
                    "client_id": client_id,
                    "grant_id": grant_id,
                    "flow_type": grant["event_type"],
                    "resource": read.get("resource"),
                    "reason": "Unapproved OAuth device flow or sensitive delegated grant followed by non-interactive or divergent-ASN SaaS data read.",
                })
    return findings


# --- Pack 2: Tenant Continuity (CHAIN-009, CHAIN-010) ---

def _eval_chain_009(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    edge_events = {
        e.get("edge_request_id"): e
        for e in events
        if e["source"] == "edge_proxy_audit" and e.get("edge_request_id")
    }
    owner_events = [e for e in events if e["source"] == "response_owner_audit" and e["event_type"] == "response_served"]

    for resp in owner_events:
        if resp.get("cache_scope") == "public":
            continue
        req_id = resp.get("edge_request_id")
        edge = edge_events.get(req_id) if req_id else None
        req_tenant = resp.get("request_tenant_id") or (edge.get("request_tenant_id") if edge else None)
        owner_tenant = resp.get("response_owner_tenant_id")
        if not req_tenant or not owner_tenant:
            continue
        if req_tenant != owner_tenant and resp.get("outcome", "success") == "success":
            findings.append({
                "edge_request_id": req_id,
                "request_tenant_id": req_tenant,
                "response_owner_tenant_id": owner_tenant,
                "cache_hit": bool(resp.get("cache_hit") or (edge.get("cache_hit") if edge else False)),
                "parse_anomaly": bool(edge.get("parse_anomaly")) if edge else False,
                "reason": "Private response owned by one tenant was served to a different authenticated tenant context.",
            })
    return findings


def _eval_chain_010(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    grants = {
        e.get("grant_id"): e
        for e in events
        if e["source"] == "grant_audit" and e.get("grant_id")
    }
    worker_events = [
        e
        for e in events
        if e["source"] == "worker_execution_audit"
        and e["event_type"] in ("export_completed", "export_delivered", "worker_read")
        and e.get("outcome") == "success"
    ]

    for job in worker_events:
        grant_id = job.get("grant_id")
        obj_tenant = job.get("object_tenant_id")
        rec_tenant = job.get("recipient_tenant_id")
        grant = grants.get(grant_id) if grant_id else None

        if _has_approval(
            approved,
            "CHAIN-010",
            change_record_id=job.get("transfer_approval_id"),
            match_fields={"object_tenant_id": obj_tenant, "recipient_tenant_id": rec_tenant},
        ):
            continue

        expired = False
        if grant and grant.get("expires_at"):
            expired = job["_ts"] > _parse_ts(grant["expires_at"])
        missing_grant = bool(grant_id and grant is None) or (job.get("requires_grant") and grant is None)
        tenant_mismatch = bool(obj_tenant and rec_tenant and obj_tenant != rec_tenant)
        grant_tenant_mismatch = bool(grant and obj_tenant and grant.get("tenant_id") and grant.get("tenant_id") != obj_tenant)

        if expired or missing_grant or tenant_mismatch or grant_tenant_mismatch:
            reasons = []
            if expired:
                reasons.append("grant expired before execution/delivery")
            if missing_grant:
                reasons.append("missing attributable support/export grant")
            if tenant_mismatch:
                reasons.append("object tenant differs from recipient tenant")
            if grant_tenant_mismatch:
                reasons.append("grant tenant differs from accessed object tenant")
            findings.append({
                "job_id": job.get("job_id"),
                "grant_id": grant_id,
                "object_tenant_id": obj_tenant,
                "recipient_tenant_id": rec_tenant,
                "reason": "Async export or delegated worker violation: " + "; ".join(reasons) + ".",
            })
    return findings


# --- Pack 3: Telemetry Completeness Watchdog (CHAIN-014) ---

def _eval_chain_014(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    drop_threshold = float(policy.get("min_receipt_ratio", 0.5))
    findings: list[dict[str, Any]] = []
    heartbeats = {
        (e.get("tenant_id"), e.get("source_id"), e.get("interval_id")): e
        for e in events
        if e["source"] == "telemetry_heartbeat"
    }
    counters = [e for e in events if e["source"] == "source_counter" and e["event_type"] == "class_count"]
    receipts = {
        (e.get("tenant_id"), e.get("source_id"), e.get("event_class"), e.get("interval_id")): e
        for e in events
        if e["source"] == "archive_receipt" and e["event_type"] == "class_receipt"
    }

    for counter in counters:
        tenant = counter.get("tenant_id")
        source_id = counter.get("source_id")
        event_class = counter.get("event_class")
        interval_id = counter.get("interval_id")
        source_count = int(counter.get("count", 0))
        if source_count <= 0:
            # Confirmed empty source interval is clean.
            continue
        hb = heartbeats.get((tenant, source_id, interval_id))
        rcpt = receipts.get((tenant, source_id, event_class, interval_id))
        received_count = int(rcpt.get("count", 0)) if rcpt else 0
        ratio = received_count / source_count
        if ratio < drop_threshold:
            findings.append({
                "tenant_id": tenant,
                "source_id": source_id,
                "event_class": event_class,
                "interval_id": interval_id,
                "heartbeat_healthy": bool(hb.get("healthy")) if hb else False,
                "source_count": source_count,
                "archive_count": received_count,
                "reason": "Protected event class dropped between source counters and archive receipts despite active telemetry pipeline.",
            })
    return findings


# --- Pack 4: Release-to-Runtime Identity Binding (CHAIN-008, CHAIN-012) ---

def _eval_chain_008(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    approved_workflows = set(policy.get("approved_release_workflows", []))
    approved_branches = set(policy.get("approved_release_branches", ["refs/heads/main"]))
    findings: list[dict[str, Any]] = []

    builds = {
        e.get("artifact_digest"): e
        for e in events
        if e["source"] == "cicd_audit" and e.get("artifact_digest")
    }
    admissions = [
        e
        for e in events
        if e["source"] == "admission_audit"
        and e["event_type"] == "deployment_admission"
        and e.get("admission_decision") == "allow"
    ]

    for adm in admissions:
        digest = adm.get("artifact_digest")
        build = builds.get(digest) if digest else None
        if not digest:
            continue
        workflow = (build.get("workflow_ref") if build else None) or adm.get("builder_workflow_ref")
        branch = (build.get("git_ref") if build else None) or adm.get("git_ref")
        env_approved = bool(build.get("environment_approved")) if build is not None else bool(adm.get("environment_approved", False))
        sig_valid = bool(adm.get("signature_valid"))
        if _has_approval(
            approved,
            "CHAIN-008",
            change_record_id=adm.get("change_record_id"),
            match_fields={"artifact_digest": digest},
        ):
            continue
        workflow_bad = bool(approved_workflows) and (workflow not in approved_workflows)
        branch_bad = bool(branch) and (branch not in approved_branches)
        if workflow_bad or branch_bad or not env_approved or build is None:
            findings.append({
                "artifact_digest": digest,
                "workflow_ref": workflow,
                "git_ref": branch,
                "signature_valid": sig_valid,
                "environment_approved": env_approved,
                "reason": "Production admission allowed a release artifact whose builder workflow, branch, or approval provenance violated policy.",
            })
    return findings


def _eval_chain_012(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    raw_graph = policy.get("approved_workload_bindings", [])
    approved_graph = {
        (b.get("cluster_id"), b.get("namespace"), b.get("service_account"), b.get("cloud_role_arn"))
        for b in raw_graph
        if isinstance(b, dict)
    }
    findings: list[dict[str, Any]] = []
    bindings = [
        e
        for e in events
        if e["source"] == "k8s_audit"
        and e["event_type"] in ("service_account_binding_changed", "workload_identity_bound", "rolebinding_created")
    ]
    data_events = [
        e
        for e in events
        if e["source"] == "cloud_data_audit"
        and e["event_type"] in ("secret_accessed", "protected_data_read")
        and e.get("outcome") == "success"
    ]

    for bind in bindings:
        cluster = bind.get("cluster_id")
        ns = bind.get("namespace")
        sa = bind.get("service_account")
        role = bind.get("cloud_role_arn")
        workload_uid = bind.get("workload_uid")
        if (cluster, ns, sa, role) in approved_graph:
            continue
        if _has_approval(
            approved,
            "CHAIN-012",
            change_record_id=bind.get("change_record_id"),
            match_fields={"cluster_id": cluster, "namespace": ns, "service_account": sa, "cloud_role_arn": role},
        ):
            continue
        for access in data_events:
            if access.get("cloud_role_arn") != role:
                continue
            if workload_uid and access.get("workload_uid") and access.get("workload_uid") != workload_uid:
                continue
            if access["_ts"] < bind["_ts"]:
                continue
            findings.append({
                "cluster_id": cluster,
                "namespace": ns,
                "service_account": sa,
                "workload_uid": workload_uid,
                "cloud_role_arn": role,
                "resource": access.get("resource"),
                "reason": "Unapproved Kubernetes workload-to-cloud-role binding succeeded in accessing protected cloud data.",
            })
    return findings


# --- Pack 5: Effective Outbound Boundary (CHAIN-004, CHAIN-011, CHAIN-016) ---

def _eval_chain_004(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    approved_destinations = set(policy.get("approved_webhook_destinations", []))
    findings: list[dict[str, Any]] = []
    edits = [e for e in events if e["source"] == "connector_audit" and e["event_type"] == "destination_changed"]
    deliveries = [e for e in events if e["source"] == "delivery_log" and e["event_type"] == "webhook_delivery" and e.get("outcome") == "success"]

    for edit in edits:
        tenant = edit.get("tenant_id")
        integration_id = edit.get("integration_id")
        dest_fp = edit.get("destination_fingerprint")
        if not tenant or not integration_id or not dest_fp:
            continue
        if dest_fp in approved_destinations:
            continue
        if _has_approval(
            approved,
            "CHAIN-004",
            change_record_id=edit.get("change_record_id"),
            match_fields={"tenant_id": tenant, "integration_id": integration_id, "destination_fingerprint": dest_fp},
        ):
            continue
        for deliv in deliveries:
            if deliv.get("tenant_id") != tenant or deliv.get("integration_id") != integration_id:
                continue
            if deliv.get("destination_fingerprint") != dest_fp:
                continue
            if deliv["_ts"] < edit["_ts"]:
                continue
            findings.append({
                "tenant_id": tenant,
                "integration_id": integration_id,
                "destination_fingerprint": dest_fp,
                "sensitivity_class": deliv.get("sensitivity_class"),
                "reason": "Connector destination changed outside approval and successfully delivered records to an unapproved external endpoint.",
            })
    return findings


def _eval_chain_011(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    approved_accounts = set(policy.get("approved_org_accounts", []))
    findings: list[dict[str, Any]] = []

    shares = [e for e in events if e["source"] == "storage_snapshot_audit" and e["event_type"] in ("snapshot_shared", "dataset_shared")]
    transfers = [e for e in events if e["source"] == "storage_snapshot_audit" and e["event_type"] in ("snapshot_copied", "snapshot_restored") and e.get("outcome") == "success"]
    kms_grants = [e for e in events if e["source"] == "kms_audit" and e["event_type"] in ("kms_policy_updated", "kms_grant_created", "kms_preexisting_grant")]

    for share in shares:
        src_acct = share.get("source_account_id")
        tgt_acct = share.get("target_account_id")
        snap_id = share.get("snapshot_id")
        kms_key = share.get("kms_key_id")
        if not tgt_acct or tgt_acct in approved_accounts:
            continue
        if _has_approval(
            approved,
            "CHAIN-011",
            change_record_id=share.get("change_record_id"),
            match_fields={"source_account_id": src_acct, "target_account_id": tgt_acct, "snapshot_id": snap_id},
        ):
            continue
        # Evaluate KMS decrypt grant in EITHER chronological order (pre-existing or post-share).
        has_kms_access = any(
            g.get("kms_key_id") == kms_key and g.get("target_account_id") == tgt_acct
            for g in kms_grants
        )
        if not has_kms_access:
            continue
        confirmed_transfer = any(
            t.get("snapshot_id") == snap_id
            and t.get("target_account_id") == tgt_acct
            and t["_ts"] >= share["_ts"]
            for t in transfers
        )
        findings.append({
            "source_account_id": src_acct,
            "target_account_id": tgt_acct,
            "snapshot_id": snap_id,
            "kms_key_id": kms_key,
            "confirmed_transfer": confirmed_transfer,
            "reason": (
                "Confirmed cross-account snapshot transfer with effective KMS decrypt access outside approved accounts."
                if confirmed_transfer
                else "Effective cross-account snapshot plus KMS decrypt exposure outside approved accounts."
            ),
        })
    return findings


def _eval_chain_016(
    events: list[dict[str, Any]],
    approved: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    authorized_boundaries = set(policy.get("authorized_cui_boundaries", ["usg-enclave"]))
    marked_labels = set(policy.get("restricted_markings", ["CUI", "CUI//SP-CTI", "RESTRICTED"]))
    findings: list[dict[str, Any]] = []

    derivations = [e for e in events if e["source"] == "lineage_audit" and e["event_type"] == "derivative_created"]
    placements = [e for e in events if e["source"] == "boundary_audit" and e["event_type"] in ("asset_replicated", "asset_accessed") and e.get("outcome", "success") == "success"]

    for deriv in derivations:
        src_label = deriv.get("source_marking")
        child_id = deriv.get("derivative_asset_id")
        child_label = deriv.get("inherited_marking")
        if src_label not in marked_labels or not child_id:
            continue
        if _has_approval(
            approved,
            "CHAIN-016",
            change_record_id=deriv.get("declassification_record_id"),
            match_fields={"derivative_asset_id": child_id},
        ):
            continue
        label_dropped = child_label not in marked_labels
        for place in placements:
            if place.get("derivative_asset_id") != child_id:
                continue
            if place["_ts"] < deriv["_ts"]:
                continue
            dest_boundary = place.get("destination_boundary")
            boundary_violation = dest_boundary not in authorized_boundaries
            if label_dropped or boundary_violation:
                findings.append({
                    "source_asset_id": deriv.get("source_asset_id"),
                    "derivative_asset_id": child_id,
                    "source_marking": src_label,
                    "inherited_marking": child_label,
                    "destination_boundary": dest_boundary,
                    "reason": "Derived asset from marked CUI/restricted source lost classification marking or crossed outside authorized enclave boundary.",
                })
    return findings


CHAIN_EVALUATORS: dict[str, tuple[str, tuple[str, ...], Callable[[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]], list[dict[str, Any]]]]] = {
    "CHAIN-001": ("identity_lifecycle", ("itsm_recovery", "idp_audit", "app_access"), _eval_chain_001),
    "CHAIN-002": ("identity_lifecycle", ("idp_federation", "cloud_iam", "idp_lifecycle"), _eval_chain_002),
    "CHAIN-003": ("identity_lifecycle", ("idp_oauth", "saas_api_access"), _eval_chain_003),
    "CHAIN-004": ("effective_outbound_boundary", ("connector_audit", "delivery_log"), _eval_chain_004),
    "CHAIN-008": ("release_to_runtime_binding", ("cicd_audit", "admission_audit"), _eval_chain_008),
    "CHAIN-009": ("tenant_continuity", ("edge_proxy_audit", "response_owner_audit"), _eval_chain_009),
    "CHAIN-010": ("tenant_continuity", ("grant_audit", "worker_execution_audit"), _eval_chain_010),
    "CHAIN-011": ("effective_outbound_boundary", ("storage_snapshot_audit", "kms_audit"), _eval_chain_011),
    "CHAIN-012": ("release_to_runtime_binding", ("k8s_audit", "cloud_data_audit"), _eval_chain_012),
    "CHAIN-014": ("telemetry_completeness", ("telemetry_heartbeat", "source_counter", "archive_receipt"), _eval_chain_014),
    "CHAIN-016": ("effective_outbound_boundary", ("lineage_audit", "boundary_audit"), _eval_chain_016),
}


def correlate_events(
    payload: dict[str, Any],
    chain_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    events, available_sources, approved_changes, policy = _normalize_payload(payload)
    if chain_ids is None:
        selected = sorted(CHAIN_EVALUATORS)
    else:
        unknown_ids = [cid for cid in chain_ids if cid not in CHAIN_EVALUATORS]
        if unknown_ids:
            raise ValueError("Unsupported correlator chain ID(s): " + ", ".join(unknown_ids))
        selected = list(dict.fromkeys(chain_ids))

    results: list[dict[str, Any]] = []
    counts = {"alert": 0, "clean": 0, "unknown": 0}
    for cid in selected:
        pack, required_sources, fn = CHAIN_EVALUATORS[cid]
        missing = sorted(set(required_sources) - available_sources)
        if missing:
            status = "unknown"
            findings: list[dict[str, Any]] = []
            notes = "Missing required telemetry source(s); cannot assert clean posture."
        else:
            findings = fn(events, approved_changes, policy)
            status = "alert" if findings else "clean"
            notes = (
                f"Matched {len(findings)} unapproved multi-step chain finding(s)."
                if findings
                else "All required telemetry sources present; no unapproved multi-step violation detected."
            )
        counts[status] += 1
        results.append({
            "chain_id": cid,
            "pack": pack,
            "status": status,
            "required_sources": list(required_sources),
            "missing_sources": missing,
            "findings": findings,
            "notes": notes,
        })

    return {
        "schema_version": 2,
        "taxonomy_version": TAXONOMY_VERSION,
        "summary": {
            "evaluated_chains": len(results),
            "alerts": counts["alert"],
            "clean": counts["clean"],
            "unknown": counts["unknown"],
        },
        "available_sources": sorted(available_sources),
        "results": results,
        "limits": (
            "Offline deterministic correlation on normalized synthetic or exported JSON telemetry. "
            "Missing required telemetry sources always report unknown, never clean. "
            "Not a live SIEM deployment or compliance certification."
        ),
    }


def correlate_events_file(
    events_path: str | Path,
    chain_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    path = Path(events_path)
    if not path.exists() or path.is_symlink() or not path.is_file():
        raise ValueError("Events file must be an existing regular non-symlink JSON file.")
    payload = read_json(path)
    return correlate_events(payload, chain_ids=chain_ids)


def format_correlation_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2) + "\n"


def format_correlation_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Multi-step chain correlation report",
        "",
        f"Taxonomy: {report['taxonomy_version']}",
        f"Evaluated chains: {summary['evaluated_chains']} | Alerts: {summary['alerts']} | Clean: {summary['clean']} | Unknown: {summary['unknown']}",
        "Available sources: " + (", ".join(report["available_sources"]) or "none"),
        "",
        "| Chain ID | Pack | Status | Findings | Missing Sources |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["results"]:
        missing_text = ", ".join(row["missing_sources"]) or "none"
        lines.append(
            f"| {row['chain_id']} | {row['pack']} | {row['status']} | {len(row['findings'])} | {missing_text} |"
        )
    for row in report["results"]:
        if row["findings"]:
            lines.append("")
            lines.append(f"## {row['chain_id']} ({row['status']})")
            for finding in row["findings"]:
                lines.append("- " + finding.get("reason", "Chain match") + " (" + json.dumps(finding, sort_keys=True) + ")")
    lines += ["", "Limits: " + report["limits"]]
    return "\n".join(lines) + "\n"
