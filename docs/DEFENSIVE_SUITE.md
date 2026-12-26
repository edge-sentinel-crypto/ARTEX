# Defensive Blue-Team Suite

This opt-in Python 3.10+ companion runs independently of the Go/Next.js ARTEX service. It does not register autonomous offensive tools, launch the service, install packages under review, modify a cloud resource, probe a network, or transmit discovered secrets. Runtime and tests use the Python standard library. Run from the repository root.

## Commands

```bash
python3 -m defensive_suite gcp-plan --project example-project --format md
python3 -m defensive_suite hygiene-scan ./authorized-directory --format json
python3 -m defensive_suite hygiene-scan --target ./authorized-directory --format json
python3 -m defensive_suite threats --scope network --mitre T1685 --format md
python3 -m defensive_suite threats --scope customer --format json
python3 -m defensive_suite threats --scope usg --format md
python3 -m defensive_suite chains --scope usg --priority P0 --format md
python3 -m defensive_suite correlate --events ./normalized_events.json --format md
python3 -m defensive_suite self-check
python3 -m unittest discover -s tests -p 'test_defensive_suite.py' -v
```

Output goes only to stdout. Use a locally approved redirect to retain a JSON or Markdown report. The scanner never writes changes to scanned files. Protect resulting reports: even redacted filenames and findings can be sensitive.

Exit codes: `0` means the selected operation completed, **not** that the system is secure. Findings do not change the hygiene-scan exit code. `2` means invalid inputs, failed/incomplete checks, a failed self-check, or missing/failed SDK execution. Empty threat filters return an empty list and `0`. Read the `skipped`, `limits`, `complete`, status, and finding fields before using any result.

## GCP: dry-run first

`gcp-plan` has no network side effects by default. It generates fixed argv vectors for project, Asset Inventory, compute/disks/network/firewall, storage, SQL, IAM, audit logs, sinks, subnet Flow Logs and local organization policies. Access Transparency is queried through Cloud Logging, not an invented SDK command. Inventory is limited to 100 records per command; logs use a 25-record, 24-hour default window.

Execution requires both flags and an existing SDK installation/credential context:

```bash
python3 -m defensive_suite gcp-plan --project example-project --execute --authorized --format json
```

Use least privilege and written project authorization. Inspect the dry-run commands first. All runner commands must exactly match a freshly regenerated fixed plan; additional flags, destinations or mutated commands are rejected. No login, credential export, role grant, update or deletion is performed. `gcloud` can read existing local credentials, refresh an existing token and update its own cache. Read-only does not mean zero billing/quota usage. Queries do not retrieve stored object contents.

Optional narrowing: `--bucket example-backups`, `--subnet private-subnet --region us-central1`, `--sink-name central-audit`; `--freshness 1h`, `--log-limit 10`, `--timeout 30`. Resource names must be plain names, not URLs or flags. A project is always explicit. The installed SDK's environment/configuration (including any authorized endpoint overrides) remains the operator's responsibility.

Only fixed-field aggregate counts, execution statuses and selected boolean indicators leave the SDK-output boundary. Raw payloads, principal addresses, credential values, stderr and arbitrary resource attributes are discarded. Output capture is bounded to 1 MiB per command and 30 seconds by default. The reporter does not silently convert permission errors, API unavailability, invalid JSON or empty telemetry into a clean posture verdict.

This is a bounded review aid, not a full cloud security posture management engine. Manually verify inherited IAM and organization policy, conditional bindings, public object access, data-access log enablement, sink delivery, retention locks and organization/network-level Flow Logs. Empty samples can mean low activity, missing privileges, missing logs or excluded time windows. Aggregate record counts alone do not establish control effectiveness. No live GCP access is necessary for the regression tests.

## Passive local review

```bash
python3 -m defensive_suite hygiene-scan ./authorized-directory \
  --backup-dir ./approved-snapshots --backup-baseline-bytes 4096 \
  --log-dir ./approved-logs --http-headers-file ./headers.json \
  --service-status-file ./services.json --expected-service auditd --format md
```

Each optional path is an explicit additional local scope. The scanner does not crawl SMB hosts or read browser stores outside that scope. Use on stable, trusted local snapshots, not a live attacker-controlled mount: link checks are not a complete filesystem race-isolation boundary. Symbolic-link paths, special files and symlink children are excluded. Permission failures and file-count/content-budget exhaustion are reported as incomplete checks. Defaults: 10,000 files per scope, 2 MiB per file, 64 MiB total content for the primary scope, and 10,000 findings. Override file size/count with `--max-file-bytes` and `--max-files` within documented CLI bounds. Excluded directories include `.git`, vendor/virtual-environment and generated build trees.

Checks include:

- Environment-file presence and AWS/GCP/provider/private-key/generic secret indicators. Values are fully replaced by `[REDACTED]`, not partially displayed. Synthetic examples also match. This is not a guarantee that every credential format will be detected. Do not upload raw scan targets.
- npm install lifecycle hooks, Python setup execution indicators and package-name similarity. Hooks are never executed. A heuristic is not evidence of a malicious dependency; review provenance, publisher and lockfiles.
- Empty backups, gzip header anomalies and shrinkage below 25% of an **explicit** baseline. Compare equivalent snapshots only. No heterogeneous-directory size median is treated as evidence of sabotage. A header/size check does not validate archive contents or restoreability.
- POSIX world-readable sensitive files, world-writable files, and sensitive-name/public-path combinations. File presence is not proof of internet exposure. Effective Windows/NFS/SMB ACLs and inheritance are outside this tool; export and review them separately.
- Configured log-directory freshness and empty logs, plus an optional monitoring-service health snapshot. Rotation, quiet workloads and remote-only logging can explain missing local activity. Correlate remote ingestion, agent inventory and heartbeat before escalating.
- Passive captured response-header policy: HSTS, CSP, content-type, referrer policy, cookie attributes and invalid credentialed wildcard CORS. A header snapshot cannot prove authentication, tenant isolation, absence of XSS, or exploitability. Browsers reject wildcard credentialed CORS; the scanner does not label it an automatic bypass.

### Snapshot schemas

Response headers accept JSON string/string-array values, preserving multiple cookies, or raw `Name: Value` lines. Never include live session tokens in examples or published reports. Example:

```json
{
  "Strict-Transport-Security": "max-age=31536000",
  "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer"
}
```

Service status is an operator-supplied inventory snapshot, not a probe of the host. Replace the epoch with the actual collector heartbeat timestamp:

```json
{"services": {"auditd": {"active": true, "heartbeat_epoch": 0}}}
```

An optional `--acl-snapshot-file ./share-acls.json` reviews normalized exported share grants without contacting a file server:

```json
{"shares": [{"sensitive": true, "grants": [{"principal": "Everyone", "type": "allow", "permissions": ["read"]}]}]}
```

Accepted permissions: `read`, `list`, `write`, `modify`, `full_control`. Grant types: `allow`, `deny`. Broad allow entries are triage findings, not a computed effective ACL: deny precedence, group membership, filesystem inheritance and live share permissions still require review. No share contents or principal names are emitted.

`--expected-service` is repeatable. Absent/inactive/stale services and future clock anomalies are indicators. `--stale-hours` defaults to 24. An old snapshot cannot establish current service health.

## Multi-step attack chains and offline correlation

The v2 catalog adds an 18-chain multi-step defensive attack chain registry (`defensive_suite/catalog/multistep_attack_chains.json`, `CHAIN-001` through `CHAIN-018`) and a deterministic offline correlation engine (`defensive_suite/chain_correlator.py`).

### Querying multi-step chains

```bash
python3 -m defensive_suite chains --scope all --format json
python3 -m defensive_suite chains --scope usg --priority P0 --format md
```

Each chain documents ordered defender telemetry stages across planes, correlation join keys, why single-layer defenses miss the sequence, linked `DEF-###` entries, linked experimental Sigma templates, and hardening controls.

### Running offline chain correlation (`correlate`)

```bash
python3 -m defensive_suite correlate --events ./normalized_events.json --format json
python3 -m defensive_suite correlate --events ./normalized_events.json --chain CHAIN-001 --chain CHAIN-014 --format md
```

`correlate` is strictly offline and stdlib-only (no network or subprocess calls). It evaluates 11 priority chains across five defensive packs:

- **Identity Lifecycle:** `CHAIN-001` (helpdesk/MFA recovery bypass), `CHAIN-002` (federation trust delta and post-suspension derived role use), `CHAIN-003` (OAuth device flow or high-scope delegated grant to non-interactive SaaS drain).
- **Tenant Continuity:** `CHAIN-009` (edge/cache private response tenant-owner mismatch), `CHAIN-010` (async export or delegated support worker grant expiry/tenant escape).
- **Telemetry Completeness:** `CHAIN-014` (selective protected event-class drop while collector heartbeats stay green).
- **Release-to-Runtime Binding:** `CHAIN-008` (validly signed artifact from an unapproved CI/CD workflow or branch), `CHAIN-012` (Kubernetes workload-identity binding drift reaching protected cloud data).
- **Effective Outbound Boundary:** `CHAIN-004` (SaaS connector webhook destination pivot), `CHAIN-011` (cross-account cloud snapshot share plus KMS decrypt access in either chronological order), `CHAIN-016` (marked CUI derivative losing labels or crossing outside authorized enclaves).

Input JSON schema (`--events`):

```json
{
  "present_sources": ["itsm_recovery", "idp_audit", "app_access"],
  "approved_changes": [],
  "policy": {},
  "events": [
    {"source": "itsm_recovery", "event_type": "mfa_reset", "timestamp": "2026-12-25T10:00:00Z", "tenant_id": "t1", "subject_id": "u1"}
  ]
}
```

Correlator guarantees and limits:

- Reports explicit per-chain status `alert`, `clean`, or `unknown`.
- Missing required telemetry sources always return `unknown`, never `clean`.
- Events are sorted chronologically by parsed UTC timestamp so delayed or out-of-order logs evaluate deterministically.
- Same-tenant correlation chains never join events across unrelated `tenant_id` values.
- Approved change records (`approved_changes`) suppress matching authorized maintenance windows while still alerting on unapproved activity.
- Offline correlation on normalized JSON streams is a validation and replay aid, not a live SIEM replacement.

## Catalog, rules and validation

See [the threat and control matrix](DEFENSIVE_THREAT_MATRIX.md) for all 61 generic defensive threat entries (`DEF-001` through `DEF-061`), all 18 multi-step chains (`CHAIN-001` through `CHAIN-018`), and [the Sigma integration guide](../rules/sigma/README.md) for event-source prerequisites across the expanded 35-rule experimental Sigma pack (`rules/sigma/*.yml`).

Both v2 catalogs and all 35 Sigma rules are pinned to **Enterprise ATT&CK 20.2**. Legacy defense-evasion and log-tampering tags (`T1562`, `T1562.001`, `T1562.008`, `T1070.001`, `T1070.002`) are replaced by current `T1685`, `T1685.002`, `T1685.005`, and `T1685.006` primary identifiers. `--mitre T1685` matches that parent and its subtechniques; `--mitre T1685.002` matches that specific subtechnique; and `threats --mitre` also retains backward-compatible lookup against `legacy_mitre_attack` aliases where applicable. ATT&CK mappings describe relevant attacker behavior, not a complete application vulnerability taxonomy.

The built-in `self-check` validates both schema v2 catalogs (`defensive_ttp_matrix.json` and `multistep_attack_chains.json`), scope coverage, `related_def_ids` and `sigma_rules` links, all 35 Sigma YAML rule structures, Enterprise ATT&CK 20.2 tag compliance (rejecting superseded primary ATT&CK tags), and release hygiene across this suite's owned files. It does not scan/rewrite inherited upstream history or certify government compliance. By default no custom identifier denylist is bundled; operators may optionally supply a local denylist via `--denylist-file` or the `DEFENSIVE_SUITE_DENYLIST` environment variable at runtime without committing private terms to the repository. The full test suite adds synthetic functional fixtures, redaction assertions, execution-policy rejection, negative cases, correlator scenarios, and offline Sigma rule-selection checks. Independent review and deployment-specific telemetry validation remain required before publishing or enabling detections.

NIST, CMMC, FedRAMP, CISA Zero Trust, SLSA and FIPS references are illustrative defensive alignment. Actual applicability depends on contract, authorization boundary, implementation evidence and the relevant assessment. Use established FIPS-validated modules and approved configurations when required; this suite provides no custom cryptographic implementation or cryptanalysis.
