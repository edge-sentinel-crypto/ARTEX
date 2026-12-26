# Experimental Sigma detection pack (Enterprise ATT&CK 20.2)

All 35 `.yml` files use JSON-compatible YAML 1.2 syntax and are pinned to **Enterprise ATT&CK 20.2** (using `attack.t1685` / `attack.t1685.002` / `attack.t1685.005` / `attack.t1685.006` rather than superseded `T1562` / `T1070.001` / `T1070.002` primary tags). This format is valid YAML/Sigma syntax and permits dependency-free structural self-checks with Python's JSON parser, including duplicate-key rejection, while parsing cleanly with `yaml.safe_load` or pySigma. Conversion/backend pipelines and field names must be validated for the destination SIEM before deployment. These rules are not automatically installed or enabled.

## Complete rule index (35 templates)

### Core endpoint, backup, cloud, and network rules (13)

| Rule file | Primary ATT&CK 20.2 tags | Required source and normalization | Important limitation |
| --- | --- | --- | --- |
| `proc_edr_monitoring_termination_and_log_clearing.yml` | `t1685`, `t1685.006` | Linux EDR/audit process creation, full `Image`, `CommandLine` | Commands are indicators, not evidence of success; maintenance exceptions need approval. |
| `win_event_log_clear_and_monitoring_service_stop.yml` | `t1685`, `t1685.005` | Windows Security 1102, System 104 and SCM 7036; `EventID`, `Provider_Name`, `param1`, `param2` | Normalize XML and localized state strings; service names differ by product/version. |
| `proc_obfuscated_powershell_edr_tampering.yml` | `t1059.001`, `t1685` | Windows EDR or Sysmon process creation | Encoded arguments can be legitimate; add PowerShell Script Block 4104 and signer context. |
| `proc_lolbin_unusual_network_execution.yml` | `t1218` | Windows process creation | Narrow signed-binary triage rule, not all LOLBin use. |
| `proc_suspicious_package_postinstall_exec.yml` | `t1195.002`, `t1059.004` | Linux full parent/child process telemetry | Package managers frequently spawn an intermediate shell. Enrich process ancestry rather than assume every child directly names npm. |
| `file_dotenv_and_cloud_credential_harvesting.yml` | `t1552.001`, `t1567` | Linux process command line | Conjunctive heuristic; no file-read or successful exfiltration guarantee. |
| `proc_browser_credential_and_cookie_store_access.yml` | `t1555.003`, `t1539` | EDR file-read events mapped to `TargetFilename`, `Image` | Standard Sysmon file-create telemetry is insufficient. Default browser profile patterns are not exhaustive. Browser basename exclusions are not signature-based trust. |
| `file_backup_truncation_and_deletion_anomaly.yml` | `t1490`, `t1485` | Linux process creation with backup target paths | Does not establish actual file modification; retention pruning can be legitimate. |
| `backup_normalized_size_or_retention_anomaly.yml` | `t1490` | Trusted backup collector maps anomalies to `EventType` values | Custom normalized schema; implement baseline and retention logic upstream. Not a native Windows/Linux event. |
| `k8s_cryptomining_daemonset_and_pod_anomaly.yml` | `t1496`, `t1610` | Kubernetes Request/RequestResponse audit policy; serialize `requestObject` to `RequestObjectText` | Metadata-only policies do not provide bodies; miner keywords are incomplete and can appear in legitimate test workloads. |
| `net_smb_share_bulk_enumeration_and_access.yml` | `t1135`, `t1039` | Windows process creation | Single-event discovery/copy triage, **not** a count-based bulk-access detector. Add 5140/5145/4663 volume correlation in SIEM. |
| `cloud_gcp_iam_and_audit_log_sink_tampering.yml` | `t1685.002`, `t1098` | Raw Cloud Audit Logs `protoPayload.methodName` | No implicit ECS mapping; match approved change principals/windows downstream. IAM changes are not inherently unauthorized. |
| `proc_office_macro_suspicious_child_process.yml` | `t1566.001`, `t1204.002` | Windows parent/child process creation | Signed add-ins may be legitimate; correlate document origin, signer and ASR logs. |

### v2 identity, multi-cloud, Kubernetes, AI/MLOps, tenant-boundary, and chain rules (22)

| Rule file | Primary ATT&CK 20.2 tags | Required source and normalization | Important limitation |
| --- | --- | --- | --- |
| `ad_dcsync_directory_replication_and_gpo_drift.yml` | `t1003.006`, `t1484.001`, `t1558.003` | Windows Security Event IDs 4662, 5136, 5137, 5141 (`Properties`, `ObjectClass`, `SubjectUserName`) | Replace `$` suffix filter with an explicit domain-controller computer inventory and Entra Connect allowlist. |
| `ai_agent_untrusted_durable_write_and_protected_sink.yml` | `t1698`, `t1699`, `t1700`, `t1567.004` | Normalized AI gateway / MCP audit stream (`TaintLabel`, `Action`, `DataClassification`, `DestinationClass`, `ApprovalBound`) | Requires upstream taint-propagation labels and explicit human-approval binding metadata. |
| `async_export_authority_mismatch.yml` | `t1213.006`, `t1078`, `t1565.002` | Normalized application worker execution audit (`EventType`, `Outcome`, `AuthorityCheckStatus`) | Requires worker-side re-verification of grant expiry and object/recipient tenant match before delivery. |
| `audit_class_reconciliation_failure.yml` | `t1685`, `t1685.002`, `t1565.002` | Telemetry reconciliation watchdog (`EventType`, `HeartbeatHealthy`, `EventClass`) | Requires independent source-side event-class counters compared against SIEM/WORM archive receipts. |
| `cloud_cross_account_snapshot_and_kms_share.yml` | `t1578.001`, `t1537`, `t1530`, `t1490` | Normalized cloud storage and KMS control-plane logs (`EventName`, `TargetAccountScope`, `ApprovalStatus`) | Correlate across both chronological orders (pre-existing KMS grants plus snapshot share); tune approved DR accounts. |
| `cloud_multicloud_iam_escalation_and_cross_plane_pivot.yml` | `t1098.003`, `t1548.005`, `t1550.001`, `t1078.004` | Multi-cloud IAM/STS audit (`EventName`, `CrossCloudPivot`, `TrustPathApproved`) | Requires cross-cloud federation trust-path enrichment across AWS, GCP, and Azure control planes. |
| `connector_destination_boundary_change.yml` | `t1671`, `t1213`, `t1567.004` | SaaS connector audit (`EventType`, `DestinationTrustState`, `ChangeApproved`) | Pair with outbound webhook delivery telemetry to confirm whether sensitive records left the tenant boundary. |
| `derived_asset_boundary_mismatch.yml` | `t1537`, `t1567`, `t1552.001` | Data lineage and enclave boundary audit (`SourceMarking`, `EventType`, `DeclassificationApproved`) | Requires persistent classification-label propagation through search indexes, traces, previews, and support bundles. |
| `directory_unapproved_key_or_enrollment_change.yml` | `t1649`, `t1098`, `t1558`, `t1078.002` | Windows Security 5136 and AD CS CA 4886/4887/4898/4899 (`AttributeLDAPDisplayName`, `RequestAttributes`) | Enable AD CS audit logging on all issuing CAs and tune approved Windows Hello for Business enrollment accounts. |
| `dns_authoritative_zone_or_registrar_takeover.yml` | `t1584.001`, `t1584.002`, `t1557` | Authoritative DNS provider and registrar audit (`EventType`, `ChangeTicketVerified`) | Pair with Certificate Transparency and RPKI/BGP monitoring to catch hijack paths outside registrar logs. |
| `edge_response_owner_mismatch.yml` | `t1190`, `t1530`, `t1539`, `t1550.001` | Edge CDN/WAF and origin response-owner audit (`EventType`, `CacheScope`, `Outcome`) | Requires origin-stamped response-owner tenant metadata verified at the edge before serving cached responses. |
| `edge_unattested_admin_session.yml` | `t1133`, `t1556.004`, `t1090.002`, `t1021` | Edge VPN/firewall/appliance and AAA audit (`EventType`, `DeviceAttestation`, `MaintenanceWindowApproved`) | Forward appliance logs off-box in real time and cross-check with out-of-band NetFlow and bastion logs. |
| `endpoint_unauthorized_rmm_and_lots_tunnel.yml` | `t1219`, `t1102`, `t1021.001` | Windows process creation (`Image`, `CommandLine`, `ApprovedSoftwarePolicy`) | Maintain an up-to-date sanctioned RMM inventory; monitor egress DNS for unapproved relay domains. |
| `federation_unapproved_trust_delta.yml` | `t1484.002`, `t1556.007`, `t1606.002`, `t1078.004` | Identity provider federation audit (`EventType`, `ChangeApproved`) | Correlate with relying-party cloud STS role assumptions and post-suspension derived-identity activity. |
| `idp_helpdesk_mfa_reset_to_privileged_persistence.yml` | `t1684.001`, `t1556.006`, `t1098.005`, `t1078.004` | IdP and ITSM recovery audit (`EventType`, `IndependentProofVerified`) | Require independent out-of-band proofing metadata from ITSM tickets and correlate with subsequent factor enrollment. |
| `k8s_rbac_escape_and_workload_identity_drift.yml` | `t1611`, `t1552.007`, `t1098.006` | Kubernetes Request/RequestResponse audit with `RequestObjectText` serialization | Tune authorized GitOps controllers; correlate projected service-account tokens with cloud STS and data access logs. |
| `mail_unauthorized_delegation_or_external_forwarding.yml` | `t1098.002`, `t1114.003` | Cloud mail/Exchange audit (`Operation`, `Parameters`, `ChangeApproved`) | Normalize parameter arrays to string form and correlate against approved IT delegation tickets. |
| `mlops_unverified_model_and_data_lineage_tampering.yml` | `t1565.001`, `t1565.002`, `t1195`, `t1203` | MLOps lineage and model registry audit (`EventType`, `ReleaseGateOverrideApproved`) | Enforce safe weight formats (such as safetensors) and protected holdout-slice evaluation gates upstream. |
| `oauth_new_sensitive_grant_or_device_flow.yml` | `t1671`, `t1550.001`, `t1213`, `t1528` | Identity provider OAuth audit (`EventType`, `Outcome`, `Scopes`, `ClientApproved`) | Correlate newly granted tokens with non-interactive API reads and divergent-ASN mailbox/drive collection. |
| `release_unapproved_builder_identity.yml` | `t1677`, `t1195.002`, `t1550.001`, `t1078.004` | CI/CD and deployment admission audit (`EventType`, `AdmissionDecision`, `ProvenanceCheckStatus`) | Verify full SLSA builder identity (`workflow_ref`, `git_ref`, environment approval), not just artifact signature validity. |
| `saas_scim_connector_privileged_mutation.yml` | `t1199`, `t1136.003`, `t1098.001`, `t1530` | Identity provider SCIM audit (`EventType`, `TargetPrivilegeTier`, `ConnectorOriginStatus`) | Scope SCIM connectors out of Tier-0 groups and reconcile HRIS-to-IdP-to-SaaS membership continuously. |
| `virtualization_unapproved_management_change.yml` | `t1675`, `t1542.001`, `t1542.002`, `t1486` | Hypervisor, BMC/Redfish, and platform attestation logs (`EventType`, `MaintenanceWindowApproved`) | Collect ESXi/vCenter and BMC logs over isolated management networks with independent measured-boot attestation. |

## Safe rollout

1. Confirm legal authorization and telemetry retention requirements.
2. Map the exact source fields and verify actual event samples, including OS localization and process ancestry.
3. Convert via a maintained Sigma backend and the correct processing pipeline. Fail conversion on unsupported fields/modifiers.
4. Replay sanitized historical or synthetic events offline. Do not run attack commands or disable a security agent to test a rule.
5. Confirm at least one positive and negative event per deployed rule, then evaluate known benign administrative patterns.
6. Deploy alert-only in a limited scope. Record precision, missing telemetry, ingestion lag and approved exceptions.
7. Obtain owner approval before any automated response; this repository provides no containment or destructive action.

`self-check` and unit tests validate structure, Enterprise ATT&CK 20.2 tag compliance, and selected offline matching examples. They do not certify backend translation, SIEM correlation performance, or real-world detection coverage. Every rule is `experimental` until an environment owner completes that validation. [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) and [MITRE ATT&CK](https://attack.mitre.org/) provide format and taxonomy references.
