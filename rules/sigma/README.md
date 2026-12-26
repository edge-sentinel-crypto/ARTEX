# Experimental Sigma detection pack

All `.yml` files use JSON-compatible YAML 1.2 syntax. This is valid YAML/Sigma syntax and permits dependency-free structural self-checks with Python's JSON parser, including duplicate-key rejection. Optional independent parsing with PyYAML or pySigma is recommended. Conversion/backend pipelines and field names must be validated for the destination SIEM before deployment. These rules are not automatically installed or enabled.

## Required telemetry and known gaps

| Rule file | Required source and normalization | Important limitation |
| --- | --- | --- |
| `proc_edr_monitoring_termination_and_log_clearing.yml` | Linux EDR/audit process creation, full `Image`, `CommandLine` | Commands are indicators, not evidence of success; maintenance exceptions need approval. |
| `win_event_log_clear_and_monitoring_service_stop.yml` | Windows Security 1102, System 104 and SCM 7036; `EventID`, `Provider_Name`, `param1`, `param2` | Normalize XML and localized state strings; service names differ by product/version. |
| `proc_obfuscated_powershell_edr_tampering.yml` | Windows EDR or Sysmon process creation | Encoded arguments can be legitimate; add PowerShell Script Block 4104 and signer context. |
| `proc_lolbin_unusual_network_execution.yml` | Windows process creation | Narrow signed-binary triage rule, not all LOLBin use. |
| `proc_suspicious_package_postinstall_exec.yml` | Linux full parent/child process telemetry | Package managers frequently spawn an intermediate shell. Enrich process ancestry rather than assume every child directly names npm. |
| `file_dotenv_and_cloud_credential_harvesting.yml` | Linux process command line | Conjunctive heuristic; no file-read or successful exfiltration guarantee. |
| `proc_browser_credential_and_cookie_store_access.yml` | EDR file-read events mapped to `TargetFilename`, `Image` | Standard Sysmon file-create telemetry is insufficient. Default browser profile patterns are not exhaustive. Browser basename exclusions are not signature-based trust. |
| `file_backup_truncation_and_deletion_anomaly.yml` | Linux process creation with backup target paths | Does not establish actual file modification; retention pruning can be legitimate. |
| `backup_normalized_size_or_retention_anomaly.yml` | Trusted backup collector maps anomalies to `EventType` values | Custom normalized schema; implement baseline and retention logic upstream. Not a native Windows/Linux event. |
| `k8s_cryptomining_daemonset_and_pod_anomaly.yml` | Kubernetes Request/RequestResponse audit policy; serialize `requestObject` to `RequestObjectText` | Metadata-only policies do not provide bodies; miner keywords are incomplete and can appear in legitimate test workloads. |
| `net_smb_share_bulk_enumeration_and_access.yml` | Windows process creation | Single-event discovery/copy triage, **not** a count-based bulk-access detector. Add 5140/5145/4663 volume correlation in SIEM. |
| `cloud_gcp_iam_and_audit_log_sink_tampering.yml` | Raw Cloud Audit Logs `protoPayload.methodName` | No implicit ECS mapping; match approved change principals/windows downstream. IAM changes are not inherently unauthorized. |
| `proc_office_macro_suspicious_child_process.yml` | Windows parent/child process creation | Signed add-ins may be legitimate; correlate document origin, signer and ASR logs. |

## Safe rollout

1. Confirm legal authorization and telemetry retention requirements.
2. Map the exact source fields and verify actual event samples, including OS localization and process ancestry.
3. Convert via a maintained Sigma backend and the correct processing pipeline. Fail conversion on unsupported fields/modifiers.
4. Replay sanitized historical or synthetic events offline. Do not run attack commands or disable a security agent to test a rule.
5. Confirm at least one positive and negative event per deployed rule, then evaluate known benign administrative patterns.
6. Deploy alert-only in a limited scope. Record precision, missing telemetry, ingestion lag and approved exceptions.
7. Obtain owner approval before any automated response; this repository provides no containment or destructive action.

`self-check` and unit tests validate structure and selected offline matching examples. They do not certify backend translation, SIEM correlation performance, or real-world detection coverage. Every rule is `experimental` until an environment owner completes that validation. [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) and [MITRE ATT&CK](https://attack.mitre.org/) provide format and taxonomy references.
