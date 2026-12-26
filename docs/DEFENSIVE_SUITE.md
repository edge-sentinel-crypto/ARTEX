# Defensive Blue-Team Suite

This opt-in Python 3.10+ companion runs independently of the Go/Next.js ARTEX service. It does not register autonomous offensive tools, launch the service, install packages under review, modify a cloud resource, probe a network, or transmit discovered secrets. Runtime and tests use the Python standard library. Run from the repository root.

## Commands

```bash
python3 -m defensive_suite gcp-plan --project example-project --format md
python3 -m defensive_suite hygiene-scan ./authorized-directory --format json
python3 -m defensive_suite hygiene-scan --target ./authorized-directory --format json
python3 -m defensive_suite threats --scope network --mitre T1552 --format md
python3 -m defensive_suite threats --scope customer --format json
python3 -m defensive_suite threats --scope usg --format md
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

## Catalog, rules and validation

See [the threat and control matrix](DEFENSIVE_THREAT_MATRIX.md) for generic scenario coverage and [the Sigma integration guide](../rules/sigma/README.md) for event-source prerequisites. `--mitre T1552` includes that parent and its subtechniques; `--mitre T1552.001` matches that specific technique. ATT&CK mappings describe relevant attacker behavior, not a complete application vulnerability taxonomy.

The built-in self-check checks catalog schema, scope coverage, rule links/structure and release hygiene of this suite's owned files. It does not scan/rewrite inherited upstream history or certify government compliance. By default no custom identifier denylist is bundled; operators may optionally supply a local denylist via `--denylist-file` or the `DEFENSIVE_SUITE_DENYLIST` environment variable at runtime without committing private terms to the repository. The full test suite adds synthetic functional fixtures, redaction assertions, execution-policy rejection, negative cases and rule-selection examples. Independent cold QA and deployment-specific telemetry validation remain required before publishing or enabling detections.

NIST, CMMC, FedRAMP, CISA Zero Trust, SLSA and FIPS references are illustrative defensive alignment. Actual applicability depends on contract, authorization boundary, implementation evidence and the relevant assessment. Use established FIPS-validated modules and approved configurations when required; this suite provides no custom cryptographic implementation or cryptanalysis.
