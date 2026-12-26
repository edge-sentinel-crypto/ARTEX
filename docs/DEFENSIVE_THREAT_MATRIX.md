# ARTEX Defensive Threat Matrix and Hardening Guide (v2)

**Catalog Version:** 2 (`defensive_suite/catalog/defensive_ttp_matrix.json`, `defensive_suite/catalog/multistep_attack_chains.json`)
**Taxonomy Pin:** Enterprise ATT&CK 20.2
**Last Updated:** 2026-12-25
**Coverage:** 61 defensive threat entries (`DEF-001` through `DEF-061`) across Network (49 entries), Customer SaaS (38 entries), and USG (51 entries) scopes; 18 multi-step defensive attack chains (`CHAIN-001` through `CHAIN-018`) across Network (15), Customer SaaS (15), and USG (18) scopes; and 35 experimental Sigma detection templates (`rules/sigma/*.yml`).

## 1. Overview

This guide accompanies the ARTEX v2 defensive threat catalog (`defensive_suite/catalog/defensive_ttp_matrix.json`) and multi-step attack chain registry (`defensive_suite/catalog/multistep_attack_chains.json`). Both catalogs are pinned to **Enterprise ATT&CK 20.2**, migrating legacy defense-evasion/log-tampering identifiers (`T1562`, `T1562.001`, `T1562.008`, `T1070.001`, `T1070.002`) to current `T1685` / `T1685.002` / `T1685.005` / `T1685.006` primary tags (with backward-compatible `legacy_mitre_attack` lookup aliases in the threat catalog) and adopting ATT&CK 20.2 coverage for AI prompt injection/tool misuse (`T1698`, `T1699`, `T1700`), helpdesk/recovery bypass (`T1684.001`), OAuth/connected SaaS abuse (`T1671`), CI/CD workflow abuse (`T1677`), and virtualization/hypervisor management (`T1675`).

Coverage spans three operational scopes:

- **Network (`network`):** Corporate endpoints, identity and Active Directory infrastructure (DCSync, GPO drift, AD CS), internal file shares, RMM/LOTS tunnels, edge appliances, hypervisors/BMCs, compute/GPU clusters, Kubernetes workloads, multi-cloud IAM, and backup/KMS recovery.
- **Customer SaaS (`customer`):** Multi-tenant web and API surfaces (GraphQL, gRPC, BOPLA, TOCTOU, shared-cache/vector-DB isolation, async worker exports), authentication federation, SCIM/OAuth governance, CI/CD release provenance, authoritative DNS/registrar hygiene, and AI/MLOps pipelines.
- **USG (`usg`):** High-assurance and regulated environments handling Controlled Unclassified Information (CUI), CUI derivative lineage and boundary enforcement, phishing-resistant MFA (FIDO2/PIV), FIPS 140-3 validated cryptography, WORM audit logging with event-class reconciliation, SLSA provenance verification, physical/hardware interdiction controls, and AI tool isolation.

## 2. Safety, Scope, and Limitations

Use these catalogs, the offline correlator, and the companion CLI strictly for authorized defensive engineering, posture auditing, and hardening on systems you own or have explicit written authorization to assess.

- **Defensive-Only Scope:** This guide contains no exploit code, attack payloads, phishing kits, credential harvesting tools, destructive commands, or cryptanalysis. Cryptographic guidance covers configuration of FIPS 140-3 validated modules in approved modes only.
- **No Compliance or Certification Guarantee:** Mappings to NIST SP 800-53 Rev. 5, CMMC 2.0, FedRAMP High, and the CISA Zero Trust Maturity Model are conservative, illustrative alignments only. They do not establish compliance, certification, or Authority to Operate (ATO). CMMC assessment levels differ by contract, and each system's tailored System Security Plan (SSP) baseline governs.
- **Approximate Framework Mappings:** MITRE ATT&CK 20.2 technique and subtechnique IDs provide high-level behavioral framing and do not map 1:1 to every application logic flaw, privacy exposure, AI/MLOps failure mode, or cryptographic module rule. Mappings for BOLA/IDOR (`DEF-031`), SSRF (`DEF-033`), modern API logic gaps (`DEF-054`), cross-tenant cache/vector-DB isolation (`DEF-056`), document/web privacy tracking (`DEF-001`, `DEF-002`), web hygiene (`DEF-021`), dangling DNS (`DEF-036`), API scraping (`DEF-037`), and FIPS 140-3 validation (`DEF-040`) are illustrative behavioral anchors.
- **Passive HTTP Headers Limitation:** Reviewing exported HTTP response headers verifies header presence only; it cannot prove backend authentication enforcement, session integrity, or cross-tenant isolation.
- **File Permissions Limitation:** Local POSIX file mode checks do not evaluate effective Windows NTFS ACLs, inheritance masks, or share-level permissions.
- **Backup Size Limitation:** Comparing backup archive byte sizes against an explicit baseline flags empty or unusually small candidates, but cannot confirm truncation; it is not restore verification and does not confirm recoverability or KMS key usability (`DEF-060`).
- **Read-Only GCP Audit Limitation:** Running `gcp-plan` with `--execute --authorized` performs read-only cloud API calls that can still consume project API quotas and rely on existing local SDK credentials and credential caches.
- **Offline Correlator Limitation:** `correlate` evaluates normalized exported or synthetic JSON telemetry streams offline. Missing required telemetry sources always yield `unknown`, never `clean`. It is not a live SIEM replacement.
- **Experimental Sigma Rules:** All 35 linked `rules/sigma/*.yml` files are experimental detection templates. They require validated telemetry pipelines, field-name normalization, and environment tuning before operational alerting, and they are not deployed automatically.
- **Dual-Use Privacy Infrastructure:** Commercial VPNs and proxies (`DEF-020`) are commonly used for legitimate privacy and are not inherently malicious. Access controls should prioritize strong identity and device posture rather than static IP blocking alone.

## 3. CLI Usage Examples

Run commands from the repository root with Python 3:

```bash
# Generate a read-only GCP posture audit plan (dry run by default)
python3 -m defensive_suite gcp-plan --project example-project --format md

# Execute explicit read-only GCP checks when authorized (uses local SDK credentials/cache)
python3 -m defensive_suite gcp-plan --project example-project --format md --execute --authorized

# Run local hygiene audit against an authorized directory with optional artifacts
python3 -m defensive_suite hygiene-scan ./authorized-directory --format json \
  --backup-dir ./snapshots --backup-baseline-bytes 4096 \
  --log-dir ./logs --http-headers-file ./headers.json \
  --service-status-file ./services.json --expected-service auditd

# Query the 61-entry threat catalog by scope and Enterprise ATT&CK 20.2 technique (or legacy alias)
python3 -m defensive_suite threats --scope network --mitre T1685 --format md
python3 -m defensive_suite threats --scope customer --format json
python3 -m defensive_suite threats --scope usg --format md

# Query the 18 multi-step defensive attack chains by scope and priority
python3 -m defensive_suite chains --scope usg --priority P0 --format md
python3 -m defensive_suite chains --scope all --format json

# Run offline deterministic multi-step chain correlation on normalized JSON events
python3 -m defensive_suite correlate --events ./normalized_events.json --format md
python3 -m defensive_suite correlate --events ./normalized_events.json --chain CHAIN-001 --format json

# Verify both v2 catalogs, all 35 Sigma rules, ATT&CK 20.2 tag compliance, and release hygiene
python3 -m defensive_suite self-check
```

## 4. Scoped Threat Matrices (61 DEF Entries)

Entries can apply to multiple scopes and appear in each applicable matrix below.

### 4.1 Network Scope Matrix (49 Entries)

| ID | Prio | Threat Title | ATT&CK 20.2 | Key Detection Telemetry | Key Preventive Controls |
| --- | --- | --- | --- | --- | --- |
| DEF-001 | P2 | Document Open Beacon Privacy Exposure | T1598 | Outbound DNS and proxy logs from document viewer hosts; Email gateway and content inspection alerts for external document links | Disable automatic remote content loading in document and mail clients; Strip external resource references during document sanitization |
| DEF-002 | P2 | Stealth Browser and Website Tracking Exposure | T1592 | Content Security Policy violation telemetry; Web asset inventory and third-party script change logs | Enforce strict Content Security Policy and Subresource Integrity; Apply managed browser tracking protection and extension allowlists |
| DEF-003 | P0 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | T1685.002, T1098 | Cloud control-plane audit logs for IAM and logging sink changes; Periodic cloud asset and posture drift inventory snapshots | Enforce least-privilege IAM with separation of duties on log sinks; Require centralized immutable audit logging across all cloud projects |
| DEF-004 | P0 | Dependency Installation Callback Execution | T1195.002, T1059 | Endpoint process telemetry showing package managers spawning shells; Build-host egress proxy logs during dependency install stages | Disable automatic install lifecycle scripts in package managers where feasible; Pin dependency digests and restrict build-host outbound egress |
| DEF-005 | P1 | Unauthorized GPU Job and Compute Process Interference | T1489, T1496 | GPU scheduler job submission and termination audit logs; Host GPU utilization and process-owner telemetry | Enforce per-user cgroup and scheduler isolation on GPU clusters; Restrict host-level process signaling to authorized cluster administrators |
| DEF-006 | P0 | Environment File and Cloud Secret Leakage | T1552.001 | File access telemetry on local secret stores and cloud credential paths; Automated secret-scanning alerts across repositories and build logs | Replace static long-lived keys with short-lived workload identity federation; Enforce pre-commit secret scanning and restrictive file permissions |
| DEF-007 | P0 | Browser Credential and Session Cookie Store Exposure | T1555.003, T1539 | Endpoint file-access telemetry targeting browser profile credential files; Identity provider alerts for session token reuse from new devices | Disable built-in browser password saving in favor of managed enterprise vaults; Enforce short session lifetimes and device-bound authentication tokens |
| DEF-008 | P0 | SSO Credential Phishing and Authentication Abuse | T1566, T1078 | Identity provider sign-in risk and anomalous geolocation alerts; Email gateway and DNS filtering logs for newly registered lookalike domains | Enforce phishing-resistant FIDO2 or PIV authentication for SSO; Require managed, compliant devices via conditional access policies |
| DEF-009 | P0 | Sensitive Shared-Drive and Cloud Storage Exposure | T1530, T1039 | Cloud storage policy modification and public-access audit logs; DLP and collaboration sharing alerts for external link creation | Enforce organization-wide public access prevention on storage buckets; Apply data classification labels and periodic entitlement reviews |
| DEF-011 | P1 | SMB Share Discovery and Bulk Data Access | T1135, T1039 | File server SMB session and share access audit logs; Network flow telemetry showing unusual east-west SMB transfer volume | Enforce SMB signing, encryption, and least-privilege NTFS share ACLs; Segment workstation subnets from direct administrative share access |
| DEF-012 | P0 | Obfuscated Scripting, Native Utility Abuse, and EDR Tampering | T1059.001, T1218, T1685 | Script interpreter block logging and process command-line telemetry; EDR tamper-protection and configuration change alerts | Enforce constrained script execution and signed script policies; Enable EDR tamper protection and restrict local administrator rights |
| DEF-013 | P1 | Typosquatted Package and Install Hook Abuse | T1195.002, T1036 | Artifact registry proxy logs for newly introduced external packages; Endpoint process alerts for unexpected install-time child processes | Route all package downloads through a curated internal artifact proxy; Reserve internal package namespaces and require lockfile reviews in PRs |
| DEF-014 | P0 | Office Document Macro Child Process Execution | T1204.002, T1059.005 | Endpoint process-tree telemetry showing office apps spawning interpreters; Email and web gateway telemetry for macro-enabled attachments | Block macros from internet-origin files by default via endpoint policy; Enforce attack surface reduction rules preventing office child processes |
| DEF-015 | P0 | Security Monitoring Termination and Audit Log Clearing | T1685, T1685.005, T1685.006 | Central SIEM heartbeat alerts for missing host telemetry; Host audit logs recording service stop or log-clear operations | Forward logs in real time to an external write-protected SIEM; Protect security daemons with tamper prevention and privilege separation |
| DEF-016 | P1 | Kubernetes Unauthorized Compute and Cryptomining Abuse | T1496, T1610 | Kubernetes API audit logs for pod and DaemonSet creation; Cluster runtime CPU/GPU anomaly and egress DNS alerts | Enforce admission policies requiring signed images from trusted registries; Apply Pod Security Standards, resource quotas, and egress network policies |
| DEF-017 | P0 | Empty, Truncated, or Overwritten Backup Anomalies | T1490, T1485 | Backup job completion, archive size delta, and checksum logs; Storage object deletion and retention-policy change audit logs | Store backups in immutable WORM vaults under separate administrative accounts; Automate integrity verification and periodic full restore drills |
| DEF-018 | P1 | Disguised Document and Archive Information Theft | T1204.002, T1036, T1041 | DLP content and file-type mismatch alerts at egress proxies; Endpoint telemetry for bulk archiving of sensitive directories | Enforce content-aware DLP with true file-type inspection; Apply sensitivity labeling and restrict removable media and personal uploads |
| DEF-019 | P0 | Unauthorized Server and Administrative Service Access | T1021, T1078 | Bastion and host authentication logs for privileged login sessions; Network perimeter alerts for exposed management ports | Remove direct internet exposure from management ports using zero-trust access; Require short-lived SSH certificates and MFA for all administrative logins |
| DEF-020 | P2 | VPN and Proxy Identity Anonymization Risk | T1090 | Identity provider sign-in telemetry combining IP context with device posture; API and SaaS fraud analytics for impossible-travel or session anomalies | Require managed device certificates and phishing-resistant MFA for internal access; Apply risk-based step-up verification instead of blanket privacy-VPN lockouts |
| DEF-022 | P0 | Known Vulnerability Exposure and Patch Governance Gaps | T1190, T1203 | Authenticated vulnerability scanner and package inventory telemetry; CISA KEV and vendor advisory tracking alerts against asset SBOMs | Enforce risk-based patch SLAs prioritizing CISA KEV and internet-facing assets; Automate container image rebuilds and OS security updates |
| DEF-023 | P0 | Adversary-in-the-Middle Phishing and MFA Fatigue Abuse | T1557, T1621, T1539 | Identity provider logs for repeated MFA denials followed by approval; Session anomalies showing sign-in origin mismatch with token replay | Deploy domain-bound FIDO2 or PIV phishing-resistant MFA; Enable number matching, rate limits, and context display if push MFA remains during migration |
| DEF-024 | P0 | Kerberos Service Ticket Abuse and NTLM Relay Exposure | T1558.003, T1557.001 | Directory service logs for bulk service ticket requests or legacy RC4 encryption; Internal network telemetry for NTLM authentication fallback events | Use Group Managed Service Accounts with AES-only Kerberos encryption; Enforce SMB signing, LDAP signing, and EPA while phasing out NTLM |
| DEF-025 | P0 | Lateral Movement via SMB, RDP, and WMI | T1021.002, T1021.001, T1047 | Host authentication logs for unusual peer-to-peer remote logons; EDR process telemetry for remote WMI or service-based execution | Enforce host-based firewalls blocking workstation-to-workstation SMB, RDP, and WMI; Deploy unique managed local administrator credentials and tiered administration |
| DEF-026 | P0 | Vulnerable Kernel Driver Abuse and EDR Blinding | T1068, T1685 | Operating system kernel driver load and signature telemetry; EDR sensor health and unexpected telemetry gap alerts | Enable OS vulnerable driver blocklists and memory integrity controls; Restrict driver installation privileges and enforce Secure Boot |
| DEF-027 | P0 | Local Secret Store and DPAPI Credential Extraction | T1555, T1003.001 | EDR alerts for suspicious access to OS credential vault and LSASS memory; Audit logs for unauthorized backup or export of local key material | Enable hardware-backed credential isolation and Protected Process Light; Eliminate persistent privileged logons on standard workstations |
| DEF-028 | P1 | Covert DNS and HTTPS Data Exfiltration | T1048, T1041, T1071.004, T1071.001 | Protective DNS logs monitoring query length, entropy, and rare domains; Egress proxy logs for anomalous upload-to-download volume ratios | Force all DNS and web egress through inspected internal resolvers and proxies; Apply egress allowlists for sensitive server and data-processing subnets |
| DEF-029 | P1 | Insider Misuse and GPU Cluster Scheduling Abuse | T1078, T1496 | Scheduler accounting logs tracking per-user GPU hours and queue overrides; Cluster telemetry comparing running containers against approved job records | Enforce hard resource quotas, role-based queue admission, and chargeback alerts; Disable direct SSH execution on compute nodes outside managed schedulers |
| DEF-030 | P0 | Ransomware Impact and Immutable Backup Sabotage | T1486, T1490 | EDR behavioral alerts for rapid mass file modification or shadow copy deletion; Backup control-plane alerts for retention lock changes or mass deletions | Maintain offline or WORM-locked backups with multi-party approval for deletion; Isolate backup management identities from primary corporate directory domains |
| DEF-032 | P0 | JWT, OIDC, and Federated SSO Configuration Failure | T1606, T1550.001 | Identity gateway logs for invalid JWT signatures, algorithms, or issuer claims; Audit logs for changes to SSO trust metadata and redirect allowlists | Pin allowed asymmetric signing algorithms and strictly validate iss, aud, and exp claims; Enforce exact-match OIDC redirect URIs with PKCE and state validation |
| DEF-033 | P0 | SSRF and Cloud Instance Metadata Service Exposure | T1552.005, T1190 | Cloud IAM audit logs for workload tokens used outside originating instances; Application egress proxy logs flagging requests to link-local or RFC1918 ranges | Require IMDSv2 or metadata headers and disable legacy metadata endpoints; Enforce URL allowlists and egress proxies blocking link-local and private IP ranges |
| DEF-035 | P0 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | T1195.002, T1677 | CI/CD audit logs for workflow definition and secret-access changes; Build runner egress and unexpected post-install process telemetry | Use ephemeral isolated build runners with OIDC short-lived deployment tokens; Pin third-party CI actions by full commit SHA and require branch protection |
| DEF-039 | P0 | Phishing-Resistant MFA Gaps (FIDO2 and PIV Enforcement) | T1078, T1111 | Identity provider authentication-method assurance level logs; Alerts for MFA policy fallback or enrollment of weak authenticator types | Mandate PIV smartcards or FIDO2 security keys for all interactive and privileged logins; Disable fallback to SMS, email, or voice one-time passcodes |
| DEF-041 | P0 | SIEM Audit Integrity and WORM Log Retention Gaps | T1070, T1685.002 | Cloud storage retention-lock and SIEM pipeline health alerts; Audit logs for SIEM role changes or log-sink configuration edits | Enforce WORM retention locks on central log archives in isolated accounts; Restrict SIEM administrative roles with separation of duties and MFA |
| DEF-043 | P1 | Insufficient Network Microsegmentation and Vendor Access Sprawl | T1199, T1021 | East-west firewall and service-mesh policy violation logs; Vendor account session duration and off-hours access audit telemetry | Enforce zero-trust microsegmentation with mTLS between sensitive workloads; Replace standing vendor access with time-bound, ticket-approved JIT sessions |
| DEF-044 | P0 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | T1698, T1699, T1700, T1059, T1567 | AI gateway and tool-invocation audit logs tracking sensitive parameter flows; Egress DLP and policy-engine alerts on unapproved tool destinations | Apply least-privilege tool scoping, human approval for sensitive writes, and output filtering; Enforce strict tenant isolation and egress allowlists on AI tool runtimes |
| DEF-045 | P0 | Unauthorized Mailbox Delegation and External Forwarding Abuse | T1098.002, T1114.003 | Mail service audit logs for mailbox delegation, transport rules, and external forwarding changes; Alert correlation comparing newly added delegates against approved IT change tickets | Disable automatic external email forwarding tenant-wide except for explicitly approved gateways; Require administrative review and periodic recertification of mailbox delegate permissions |
| DEF-046 | P0 | Directory Replication Privilege Misuse (DCSync) | T1003.006 | Domain controller security logs (Event ID 4662) for DS-Replication-Get-Changes-All requests from non-DC hosts; Active Directory ACL change logs (Event ID 5136) modifying replication permissions on domain objects | Restrict directory replication permissions exclusively to Domain Controllers and approved Tier-0 sync accounts; Monitor and alert immediately on any ACL modification granting replication rights |
| DEF-047 | P0 | Group Policy and Endpoint Fleet Policy Drift | T1484.001 | Directory audit logs (Event IDs 5136, 5137, 5141) tracking GPO edits and link changes; MDM and fleet configuration-management diff telemetry comparing policy versions against approved change records | Require dual-party review, version control, and staged ring rollout for all GPO and MDM policy updates; Restrict GPO edit and link privileges strictly to Tier-0 administrative roles |
| DEF-048 | P0 | Orphaned Identities, SCIM Deprovisioning Failure, and Non-Human Identity Sprawl | T1078, T1552, T1098.001 | SCIM provisioning failure logs and HR-to-IdP-to-SaaS reconciliation diffs; Non-human identity (NHI) inventory telemetry tracking credential age, owner status, and anomalous API behavior | Continuously reconcile authoritative HR disablement against downstream SaaS and cloud memberships; Maintain a centralized NHI registry requiring accountable owners, short-lived workload federation, and automated expiry |
| DEF-049 | P1 | Privileged Access Exceptions Without Expiry or Review | T1548.005, T1078.004 | Privileged identity management activation and expiry audit logs; Conditional-access policy exclusion diffs and break-glass account sign-in alerts | Enforce mandatory automated TTL expiration on all JIT elevations and policy exemptions; Require dual approval and independent post-use review for every break-glass or emergency exception |
| DEF-050 | P0 | Unauthorized Signed RMM Tools and Living-off-the-Trusted-Site (LOTS) C2 | T1219, T1102 | Endpoint process and installer telemetry for unapproved RMM binaries and reverse-tunnel utilities; DNS and egress proxy logs flagging newly observed RMM management tenants or tunnel relay domains | Enforce an explicit software allowlist restricting RMM tools to approved publishers and corporate management tenants; Block unapproved RMM domains and generic reverse-tunnel services at protective DNS and egress proxies |
| DEF-051 | P0 | Kubernetes RBAC Escalation, Service-Account Token Theft, and Container Escape | T1611, T1552.007, T1098.006 | Kubernetes API audit logs for RoleBinding/ClusterRoleBinding creation, pods/exec, impersonation, and secret reads; Node-level eBPF/runtime telemetry for privileged container launches, host namespace mounts, and unexpected host access | Enforce Kubernetes Pod Security Standards (restricted profile) and deny hostPath/hostPID/privileged pods; Disable default service-account token automounting and continuously audit RBAC escalation verbs |
| DEF-052 | P0 | Multi-Cloud IAM Privilege Escalation Primitives (PassRole, actAs, Managed Identity) | T1098.003, T1548.005, T1078.004 | Multi-cloud control-plane audit logs (CloudTrail, GCP Audit Logs, Azure Activity/Entra) for delegation and role-chaining events; Continuous IAM attack-path graph analysis tracking transitive privilege elevation routes | Enforce permission boundaries, AWS SCPs, GCP Organization Policies, and Azure Policy constraining PassRole/actAs targets; Separate compute/serverless deployment roles from high-privilege identity administration |
| DEF-053 | P1 | Malicious or Ownership-Transferred Browser Extensions (In-Browser Session Hijacking) | T1176, T1185 | Managed browser extension inventory diffs and manifest permission-escalation telemetry on auto-update; Endpoint and proxy telemetry for unexpected outbound requests originating from browser extension contexts | Enforce deny-by-default enterprise browser extension allowlists pinning approved extension IDs and versions; Block extensions requesting broad host permissions or cookie/webRequest interception on corporate apps |
| DEF-057 | P0 | Secrets and CUI Sprawl in Chat, Ticketing, CI Logs, and Observability Pipelines | T1552.001, T1213 | Continuous DLP and secret-scanning alerts across collaboration chat, ticketing systems, CI logs, and APM pipelines; Derived-artifact boundary audits detecting marked data entering non-accredited observability tiers | Enforce ingestion-time secret and CUI redaction filters across logging, CI, and APM telemetry pipelines; Automate secret revocation and quarantine workflows when credentials or marked data appear in chat or tickets |
| DEF-058 | P0 | Authoritative DNS Registrar/Zone Takeover, BGP/RPKI Hijacking, and Email Auth Spoofing | T1584.001, T1584.002, T1557 | Authoritative DNS zone, registrar lock, and NS/MX/TXT/CAA change audit alerts; Certificate Transparency and BGP/RPKI route-origin monitoring alerts | Enable registrar registry-lock with hardware FIDO2 multi-party approval, DNSSEC, and strict CAA records; Publish RPKI ROAs for owned IP prefixes and enforce DMARC p=reject with DKIM and MTA-STS |
| DEF-059 | P1 | Service-Dependency and Single-Tenant Resource Exhaustion Contention | T1499.003 | Per-tenant queue depth, saturation, retry amplification, and bulkhead rejection metrics; Service-dependency circuit-breaker and latency SLA degradation alerts | Enforce per-tenant resource bulkheads, fair-share queue scheduling, and bounded exponential retry budgets; Isolate critical control-plane and high-assurance workloads from noisy commercial tenant pools |
| DEF-060 | P0 | Recovery Lockout Despite Intact Backups (Restore Authorization and KMS Key Lockout) | T1490 | KMS key schedule-deletion, disablement, and policy-lockout audit alerts; Backup vault restore-identity IAM change alerts and clean-room restore drill failure logs | Separate backup storage, KMS recovery key, and primary corporate IdP administrative planes; Protect recovery KMS keys with mandatory waiting periods, multi-party deletion approval, and out-of-band break-glass credentials |
| DEF-061 | P1 | Physical, Removable-Media, and Hardware-Interface Interdiction (USB HID, DMA, Evil Maid) | T1200, T1091, T1542 | Endpoint device-control logs for newly attached USB HID, storage, or PCIe/Thunderbolt devices; Measured boot (TPM/PCR) attestation drift alerts and chassis-intrusion hardware telemetry | Enforce USB device-class allowlisting, Kernel DMA Protection (IOMMU), and TPM 2.0 full-disk encryption with pre-boot PIN; Apply tamper-evident hardware supply-chain and travel procedures for privileged and USG endpoints |

### 4.2 Customer SaaS Scope Matrix (38 Entries)

| ID | Prio | Threat Title | ATT&CK 20.2 | Key Detection Telemetry | Key Preventive Controls |
| --- | --- | --- | --- | --- | --- |
| DEF-001 | P2 | Document Open Beacon Privacy Exposure | T1598 | Outbound DNS and proxy logs from document viewer hosts; Email gateway and content inspection alerts for external document links | Disable automatic remote content loading in document and mail clients; Strip external resource references during document sanitization |
| DEF-002 | P2 | Stealth Browser and Website Tracking Exposure | T1592 | Content Security Policy violation telemetry; Web asset inventory and third-party script change logs | Enforce strict Content Security Policy and Subresource Integrity; Apply managed browser tracking protection and extension allowlists |
| DEF-003 | P0 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | T1685.002, T1098 | Cloud control-plane audit logs for IAM and logging sink changes; Periodic cloud asset and posture drift inventory snapshots | Enforce least-privilege IAM with separation of duties on log sinks; Require centralized immutable audit logging across all cloud projects |
| DEF-004 | P0 | Dependency Installation Callback Execution | T1195.002, T1059 | Endpoint process telemetry showing package managers spawning shells; Build-host egress proxy logs during dependency install stages | Disable automatic install lifecycle scripts in package managers where feasible; Pin dependency digests and restrict build-host outbound egress |
| DEF-006 | P0 | Environment File and Cloud Secret Leakage | T1552.001 | File access telemetry on local secret stores and cloud credential paths; Automated secret-scanning alerts across repositories and build logs | Replace static long-lived keys with short-lived workload identity federation; Enforce pre-commit secret scanning and restrictive file permissions |
| DEF-008 | P0 | SSO Credential Phishing and Authentication Abuse | T1566, T1078 | Identity provider sign-in risk and anomalous geolocation alerts; Email gateway and DNS filtering logs for newly registered lookalike domains | Enforce phishing-resistant FIDO2 or PIV authentication for SSO; Require managed, compliant devices via conditional access policies |
| DEF-009 | P0 | Sensitive Shared-Drive and Cloud Storage Exposure | T1530, T1039 | Cloud storage policy modification and public-access audit logs; DLP and collaboration sharing alerts for external link creation | Enforce organization-wide public access prevention on storage buckets; Apply data classification labels and periodic entitlement reviews |
| DEF-010 | P0 | API Authentication and Access Control Failure | T1190, T1078 | API gateway authentication failure and authorization denial logs; Anomalous API token usage across unexpected client endpoints | Enforce centralized deny-by-default authentication on all API gateways; Scope API tokens to minimal permissions with automated rotation |
| DEF-013 | P1 | Typosquatted Package and Install Hook Abuse | T1195.002, T1036 | Artifact registry proxy logs for newly introduced external packages; Endpoint process alerts for unexpected install-time child processes | Route all package downloads through a curated internal artifact proxy; Reserve internal package namespaces and require lockfile reviews in PRs |
| DEF-016 | P1 | Kubernetes Unauthorized Compute and Cryptomining Abuse | T1496, T1610 | Kubernetes API audit logs for pod and DaemonSet creation; Cluster runtime CPU/GPU anomaly and egress DNS alerts | Enforce admission policies requiring signed images from trusted registries; Apply Pod Security Standards, resource quotas, and egress network policies |
| DEF-017 | P0 | Empty, Truncated, or Overwritten Backup Anomalies | T1490, T1485 | Backup job completion, archive size delta, and checksum logs; Storage object deletion and retention-policy change audit logs | Store backups in immutable WORM vaults under separate administrative accounts; Automate integrity verification and periodic full restore drills |
| DEF-020 | P2 | VPN and Proxy Identity Anonymization Risk | T1090 | Identity provider sign-in telemetry combining IP context with device posture; API and SaaS fraud analytics for impossible-travel or session anomalies | Require managed device certificates and phishing-resistant MFA for internal access; Apply risk-based step-up verification instead of blanket privacy-VPN lockouts |
| DEF-021 | P1 | Authorized Website Vulnerability Management Coverage Gaps | T1190 | Authorized external attack-surface inventory and TLS expiry telemetry; Automated security header and configuration drift checks | Maintain an authoritative web asset registry with scheduled authorized scans; Enforce standard TLS baselines and defensive HTTP security headers |
| DEF-022 | P0 | Known Vulnerability Exposure and Patch Governance Gaps | T1190, T1203 | Authenticated vulnerability scanner and package inventory telemetry; CISA KEV and vendor advisory tracking alerts against asset SBOMs | Enforce risk-based patch SLAs prioritizing CISA KEV and internet-facing assets; Automate container image rebuilds and OS security updates |
| DEF-030 | P0 | Ransomware Impact and Immutable Backup Sabotage | T1486, T1490 | EDR behavioral alerts for rapid mass file modification or shadow copy deletion; Backup control-plane alerts for retention lock changes or mass deletions | Maintain offline or WORM-locked backups with multi-party approval for deletion; Isolate backup management identities from primary corporate directory domains |
| DEF-031 | P0 | BOLA/IDOR and Cross-Tenant Isolation Failure | T1190 | Application authorization denial logs for cross-tenant identifier mismatches; Database query audit telemetry monitoring tenant-scoped row access | Enforce tenant ID scoping in both service middleware and database row-level security; Derive tenant context strictly from signed server-side session claims |
| DEF-032 | P0 | JWT, OIDC, and Federated SSO Configuration Failure | T1606, T1550.001 | Identity gateway logs for invalid JWT signatures, algorithms, or issuer claims; Audit logs for changes to SSO trust metadata and redirect allowlists | Pin allowed asymmetric signing algorithms and strictly validate iss, aud, and exp claims; Enforce exact-match OIDC redirect URIs with PKCE and state validation |
| DEF-033 | P0 | SSRF and Cloud Instance Metadata Service Exposure | T1552.005, T1190 | Cloud IAM audit logs for workload tokens used outside originating instances; Application egress proxy logs flagging requests to link-local or RFC1918 ranges | Require IMDSv2 or metadata headers and disable legacy metadata endpoints; Enforce URL allowlists and egress proxies blocking link-local and private IP ranges |
| DEF-034 | P0 | Injection Flaws (SQLi/NoSQLi) and Remote Code Execution Risk | T1190, T1059 | WAF and application error telemetry for malformed query syntax anomalies; Container runtime alerts for unexpected shell processes inside app workloads | Use parameterized queries, strict schema validation, and safe deserialization; Run application containers as non-root with read-only root filesystems |
| DEF-035 | P0 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | T1195.002, T1677 | CI/CD audit logs for workflow definition and secret-access changes; Build runner egress and unexpected post-install process telemetry | Use ephemeral isolated build runners with OIDC short-lived deployment tokens; Pin third-party CI actions by full commit SHA and require branch protection |
| DEF-036 | P1 | Subdomain Takeover and Dangling DNS Record Exposure | T1584.001 | Scheduled DNS zone audits checking unresolved third-party CNAME targets; Certificate transparency monitoring alerts for unexpected subdomain certificates | Remove DNS records prior to deprovisioning cloud hosting endpoints; Manage DNS zones via version-controlled infrastructure-as-code with drift checks |
| DEF-037 | P1 | Automated API Scraping, Enumeration, and Business Logic Abuse | T1530, T1110 | API gateway rate-limit, pagination-depth, and behavioral anomaly logs; WAF and bot-management telemetry for automated client patterns | Enforce per-tenant quotas, adaptive rate limits, and cursor-based pagination; Use opaque non-sequential resource identifiers and bot mitigation controls |
| DEF-040 | P0 | Non-FIPS Cryptographic Module Configuration and Weak Transport | T1557 | OS and runtime configuration compliance telemetry for FIPS mode status; TLS handshake and cipher-suite negotiation audit logs | Configure OS, load balancers, and libraries to use FIPS 140-3 validated modules in approved modes; Disable legacy TLS versions and weak ciphers without writing custom cryptography |
| DEF-042 | P1 | Software Provenance, SBOM Verification, and SLSA Governance Gaps | T1195.002 | Deployment admission logs for unsigned or unverified release artifacts; SBOM ingestion alerts flagging prohibited licenses or vulnerable components | Generate SPDX or CycloneDX SBOMs and SLSA provenance attestations in CI; Require cryptographic signature verification before production deployment |
| DEF-044 | P0 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | T1698, T1699, T1700, T1059, T1567 | AI gateway and tool-invocation audit logs tracking sensitive parameter flows; Egress DLP and policy-engine alerts on unapproved tool destinations | Apply least-privilege tool scoping, human approval for sensitive writes, and output filtering; Enforce strict tenant isolation and egress allowlists on AI tool runtimes |
| DEF-045 | P0 | Unauthorized Mailbox Delegation and External Forwarding Abuse | T1098.002, T1114.003 | Mail service audit logs for mailbox delegation, transport rules, and external forwarding changes; Alert correlation comparing newly added delegates against approved IT change tickets | Disable automatic external email forwarding tenant-wide except for explicitly approved gateways; Require administrative review and periodic recertification of mailbox delegate permissions |
| DEF-048 | P0 | Orphaned Identities, SCIM Deprovisioning Failure, and Non-Human Identity Sprawl | T1078, T1552, T1098.001 | SCIM provisioning failure logs and HR-to-IdP-to-SaaS reconciliation diffs; Non-human identity (NHI) inventory telemetry tracking credential age, owner status, and anomalous API behavior | Continuously reconcile authoritative HR disablement against downstream SaaS and cloud memberships; Maintain a centralized NHI registry requiring accountable owners, short-lived workload federation, and automated expiry |
| DEF-049 | P1 | Privileged Access Exceptions Without Expiry or Review | T1548.005, T1078.004 | Privileged identity management activation and expiry audit logs; Conditional-access policy exclusion diffs and break-glass account sign-in alerts | Enforce mandatory automated TTL expiration on all JIT elevations and policy exemptions; Require dual approval and independent post-use review for every break-glass or emergency exception |
| DEF-051 | P0 | Kubernetes RBAC Escalation, Service-Account Token Theft, and Container Escape | T1611, T1552.007, T1098.006 | Kubernetes API audit logs for RoleBinding/ClusterRoleBinding creation, pods/exec, impersonation, and secret reads; Node-level eBPF/runtime telemetry for privileged container launches, host namespace mounts, and unexpected host access | Enforce Kubernetes Pod Security Standards (restricted profile) and deny hostPath/hostPID/privileged pods; Disable default service-account token automounting and continuously audit RBAC escalation verbs |
| DEF-052 | P0 | Multi-Cloud IAM Privilege Escalation Primitives (PassRole, actAs, Managed Identity) | T1098.003, T1548.005, T1078.004 | Multi-cloud control-plane audit logs (CloudTrail, GCP Audit Logs, Azure Activity/Entra) for delegation and role-chaining events; Continuous IAM attack-path graph analysis tracking transitive privilege elevation routes | Enforce permission boundaries, AWS SCPs, GCP Organization Policies, and Azure Policy constraining PassRole/actAs targets; Separate compute/serverless deployment roles from high-privilege identity administration |
| DEF-053 | P1 | Malicious or Ownership-Transferred Browser Extensions (In-Browser Session Hijacking) | T1176, T1185 | Managed browser extension inventory diffs and manifest permission-escalation telemetry on auto-update; Endpoint and proxy telemetry for unexpected outbound requests originating from browser extension contexts | Enforce deny-by-default enterprise browser extension allowlists pinning approved extension IDs and versions; Block extensions requesting broad host permissions or cookie/webRequest interception on corporate apps |
| DEF-054 | P0 | Modern API Logic Gaps: GraphQL, gRPC, BOPLA, TOCTOU, and Business Event Replay | T1190, T1530 | API gateway and application telemetry for duplicate idempotency keys, abnormal GraphQL depth/cost, and rejected mass-assignment fields; Transactional audit logs flagging duplicate settlement or state transitions for a single immutable event ID | Enforce strict allowlisted DTO schemas, disable GraphQL/gRPC introspection in production, and apply query complexity budgets; Enforce tenant-scoped idempotency keys and atomic database transactions for all state-changing operations |
| DEF-055 | P0 | Database Snapshot-Independent Bulk Collection and Native Export Abuse | T1213.006 | Database-native audit logs capturing bulk export commands, full-table scans, and rows-returned anomalies by principal; Correlation between database export jobs, data classification tags, and outbound storage destinations | Separate bulk export privileges from normal application query roles and require explicit approval for export jobs; Restrict database export destinations to organization-owned encrypted buckets with egress VPC Service Controls |
| DEF-056 | P0 | Cross-Tenant Shared Cache, Search Index, and Vector-DB Isolation Failures | T1530, T1190 | Cache, search, and vector-DB query audit logs validating mandatory tenant namespace prefixes and response-owner labels; KMS decryption audit telemetry verifying per-tenant encryption context alignment | Enforce mandatory server-derived tenant namespaces/indexes in caches, search engines, and vector databases; Apply per-tenant KMS encryption contexts so a query bug cannot decrypt another tenant's ciphertext |
| DEF-057 | P0 | Secrets and CUI Sprawl in Chat, Ticketing, CI Logs, and Observability Pipelines | T1552.001, T1213 | Continuous DLP and secret-scanning alerts across collaboration chat, ticketing systems, CI logs, and APM pipelines; Derived-artifact boundary audits detecting marked data entering non-accredited observability tiers | Enforce ingestion-time secret and CUI redaction filters across logging, CI, and APM telemetry pipelines; Automate secret revocation and quarantine workflows when credentials or marked data appear in chat or tickets |
| DEF-058 | P0 | Authoritative DNS Registrar/Zone Takeover, BGP/RPKI Hijacking, and Email Auth Spoofing | T1584.001, T1584.002, T1557 | Authoritative DNS zone, registrar lock, and NS/MX/TXT/CAA change audit alerts; Certificate Transparency and BGP/RPKI route-origin monitoring alerts | Enable registrar registry-lock with hardware FIDO2 multi-party approval, DNSSEC, and strict CAA records; Publish RPKI ROAs for owned IP prefixes and enforce DMARC p=reject with DKIM and MTA-STS |
| DEF-059 | P1 | Service-Dependency and Single-Tenant Resource Exhaustion Contention | T1499.003 | Per-tenant queue depth, saturation, retry amplification, and bulkhead rejection metrics; Service-dependency circuit-breaker and latency SLA degradation alerts | Enforce per-tenant resource bulkheads, fair-share queue scheduling, and bounded exponential retry budgets; Isolate critical control-plane and high-assurance workloads from noisy commercial tenant pools |
| DEF-060 | P0 | Recovery Lockout Despite Intact Backups (Restore Authorization and KMS Key Lockout) | T1490 | KMS key schedule-deletion, disablement, and policy-lockout audit alerts; Backup vault restore-identity IAM change alerts and clean-room restore drill failure logs | Separate backup storage, KMS recovery key, and primary corporate IdP administrative planes; Protect recovery KMS keys with mandatory waiting periods, multi-party deletion approval, and out-of-band break-glass credentials |

### 4.3 USG and High-Assurance Scope Matrix (51 Entries)

| ID | Prio | Threat Title | ATT&CK 20.2 | Key Detection Telemetry | Key Preventive Controls |
| --- | --- | --- | --- | --- | --- |
| DEF-003 | P0 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | T1685.002, T1098 | Cloud control-plane audit logs for IAM and logging sink changes; Periodic cloud asset and posture drift inventory snapshots | Enforce least-privilege IAM with separation of duties on log sinks; Require centralized immutable audit logging across all cloud projects |
| DEF-005 | P1 | Unauthorized GPU Job and Compute Process Interference | T1489, T1496 | GPU scheduler job submission and termination audit logs; Host GPU utilization and process-owner telemetry | Enforce per-user cgroup and scheduler isolation on GPU clusters; Restrict host-level process signaling to authorized cluster administrators |
| DEF-006 | P0 | Environment File and Cloud Secret Leakage | T1552.001 | File access telemetry on local secret stores and cloud credential paths; Automated secret-scanning alerts across repositories and build logs | Replace static long-lived keys with short-lived workload identity federation; Enforce pre-commit secret scanning and restrictive file permissions |
| DEF-007 | P0 | Browser Credential and Session Cookie Store Exposure | T1555.003, T1539 | Endpoint file-access telemetry targeting browser profile credential files; Identity provider alerts for session token reuse from new devices | Disable built-in browser password saving in favor of managed enterprise vaults; Enforce short session lifetimes and device-bound authentication tokens |
| DEF-008 | P0 | SSO Credential Phishing and Authentication Abuse | T1566, T1078 | Identity provider sign-in risk and anomalous geolocation alerts; Email gateway and DNS filtering logs for newly registered lookalike domains | Enforce phishing-resistant FIDO2 or PIV authentication for SSO; Require managed, compliant devices via conditional access policies |
| DEF-009 | P0 | Sensitive Shared-Drive and Cloud Storage Exposure | T1530, T1039 | Cloud storage policy modification and public-access audit logs; DLP and collaboration sharing alerts for external link creation | Enforce organization-wide public access prevention on storage buckets; Apply data classification labels and periodic entitlement reviews |
| DEF-010 | P0 | API Authentication and Access Control Failure | T1190, T1078 | API gateway authentication failure and authorization denial logs; Anomalous API token usage across unexpected client endpoints | Enforce centralized deny-by-default authentication on all API gateways; Scope API tokens to minimal permissions with automated rotation |
| DEF-011 | P1 | SMB Share Discovery and Bulk Data Access | T1135, T1039 | File server SMB session and share access audit logs; Network flow telemetry showing unusual east-west SMB transfer volume | Enforce SMB signing, encryption, and least-privilege NTFS share ACLs; Segment workstation subnets from direct administrative share access |
| DEF-012 | P0 | Obfuscated Scripting, Native Utility Abuse, and EDR Tampering | T1059.001, T1218, T1685 | Script interpreter block logging and process command-line telemetry; EDR tamper-protection and configuration change alerts | Enforce constrained script execution and signed script policies; Enable EDR tamper protection and restrict local administrator rights |
| DEF-014 | P0 | Office Document Macro Child Process Execution | T1204.002, T1059.005 | Endpoint process-tree telemetry showing office apps spawning interpreters; Email and web gateway telemetry for macro-enabled attachments | Block macros from internet-origin files by default via endpoint policy; Enforce attack surface reduction rules preventing office child processes |
| DEF-015 | P0 | Security Monitoring Termination and Audit Log Clearing | T1685, T1685.005, T1685.006 | Central SIEM heartbeat alerts for missing host telemetry; Host audit logs recording service stop or log-clear operations | Forward logs in real time to an external write-protected SIEM; Protect security daemons with tamper prevention and privilege separation |
| DEF-017 | P0 | Empty, Truncated, or Overwritten Backup Anomalies | T1490, T1485 | Backup job completion, archive size delta, and checksum logs; Storage object deletion and retention-policy change audit logs | Store backups in immutable WORM vaults under separate administrative accounts; Automate integrity verification and periodic full restore drills |
| DEF-018 | P1 | Disguised Document and Archive Information Theft | T1204.002, T1036, T1041 | DLP content and file-type mismatch alerts at egress proxies; Endpoint telemetry for bulk archiving of sensitive directories | Enforce content-aware DLP with true file-type inspection; Apply sensitivity labeling and restrict removable media and personal uploads |
| DEF-019 | P0 | Unauthorized Server and Administrative Service Access | T1021, T1078 | Bastion and host authentication logs for privileged login sessions; Network perimeter alerts for exposed management ports | Remove direct internet exposure from management ports using zero-trust access; Require short-lived SSH certificates and MFA for all administrative logins |
| DEF-020 | P2 | VPN and Proxy Identity Anonymization Risk | T1090 | Identity provider sign-in telemetry combining IP context with device posture; API and SaaS fraud analytics for impossible-travel or session anomalies | Require managed device certificates and phishing-resistant MFA for internal access; Apply risk-based step-up verification instead of blanket privacy-VPN lockouts |
| DEF-022 | P0 | Known Vulnerability Exposure and Patch Governance Gaps | T1190, T1203 | Authenticated vulnerability scanner and package inventory telemetry; CISA KEV and vendor advisory tracking alerts against asset SBOMs | Enforce risk-based patch SLAs prioritizing CISA KEV and internet-facing assets; Automate container image rebuilds and OS security updates |
| DEF-023 | P0 | Adversary-in-the-Middle Phishing and MFA Fatigue Abuse | T1557, T1621, T1539 | Identity provider logs for repeated MFA denials followed by approval; Session anomalies showing sign-in origin mismatch with token replay | Deploy domain-bound FIDO2 or PIV phishing-resistant MFA; Enable number matching, rate limits, and context display if push MFA remains during migration |
| DEF-024 | P0 | Kerberos Service Ticket Abuse and NTLM Relay Exposure | T1558.003, T1557.001 | Directory service logs for bulk service ticket requests or legacy RC4 encryption; Internal network telemetry for NTLM authentication fallback events | Use Group Managed Service Accounts with AES-only Kerberos encryption; Enforce SMB signing, LDAP signing, and EPA while phasing out NTLM |
| DEF-025 | P0 | Lateral Movement via SMB, RDP, and WMI | T1021.002, T1021.001, T1047 | Host authentication logs for unusual peer-to-peer remote logons; EDR process telemetry for remote WMI or service-based execution | Enforce host-based firewalls blocking workstation-to-workstation SMB, RDP, and WMI; Deploy unique managed local administrator credentials and tiered administration |
| DEF-026 | P0 | Vulnerable Kernel Driver Abuse and EDR Blinding | T1068, T1685 | Operating system kernel driver load and signature telemetry; EDR sensor health and unexpected telemetry gap alerts | Enable OS vulnerable driver blocklists and memory integrity controls; Restrict driver installation privileges and enforce Secure Boot |
| DEF-027 | P0 | Local Secret Store and DPAPI Credential Extraction | T1555, T1003.001 | EDR alerts for suspicious access to OS credential vault and LSASS memory; Audit logs for unauthorized backup or export of local key material | Enable hardware-backed credential isolation and Protected Process Light; Eliminate persistent privileged logons on standard workstations |
| DEF-028 | P1 | Covert DNS and HTTPS Data Exfiltration | T1048, T1041, T1071.004, T1071.001 | Protective DNS logs monitoring query length, entropy, and rare domains; Egress proxy logs for anomalous upload-to-download volume ratios | Force all DNS and web egress through inspected internal resolvers and proxies; Apply egress allowlists for sensitive server and data-processing subnets |
| DEF-029 | P1 | Insider Misuse and GPU Cluster Scheduling Abuse | T1078, T1496 | Scheduler accounting logs tracking per-user GPU hours and queue overrides; Cluster telemetry comparing running containers against approved job records | Enforce hard resource quotas, role-based queue admission, and chargeback alerts; Disable direct SSH execution on compute nodes outside managed schedulers |
| DEF-030 | P0 | Ransomware Impact and Immutable Backup Sabotage | T1486, T1490 | EDR behavioral alerts for rapid mass file modification or shadow copy deletion; Backup control-plane alerts for retention lock changes or mass deletions | Maintain offline or WORM-locked backups with multi-party approval for deletion; Isolate backup management identities from primary corporate directory domains |
| DEF-031 | P0 | BOLA/IDOR and Cross-Tenant Isolation Failure | T1190 | Application authorization denial logs for cross-tenant identifier mismatches; Database query audit telemetry monitoring tenant-scoped row access | Enforce tenant ID scoping in both service middleware and database row-level security; Derive tenant context strictly from signed server-side session claims |
| DEF-032 | P0 | JWT, OIDC, and Federated SSO Configuration Failure | T1606, T1550.001 | Identity gateway logs for invalid JWT signatures, algorithms, or issuer claims; Audit logs for changes to SSO trust metadata and redirect allowlists | Pin allowed asymmetric signing algorithms and strictly validate iss, aud, and exp claims; Enforce exact-match OIDC redirect URIs with PKCE and state validation |
| DEF-035 | P0 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | T1195.002, T1677 | CI/CD audit logs for workflow definition and secret-access changes; Build runner egress and unexpected post-install process telemetry | Use ephemeral isolated build runners with OIDC short-lived deployment tokens; Pin third-party CI actions by full commit SHA and require branch protection |
| DEF-038 | P0 | CUI Boundary Leakage and Data Residency Violations | T1567, T1537 | Cloud organization-policy and region-restriction violation logs; DLP alerts for CUI-marked data crossing boundary egress points | Enforce cloud region constraints and strict network boundary isolation for CUI enclaves; Apply mandatory CUI marking, encryption, and egress DLP enforcement |
| DEF-039 | P0 | Phishing-Resistant MFA Gaps (FIDO2 and PIV Enforcement) | T1078, T1111 | Identity provider authentication-method assurance level logs; Alerts for MFA policy fallback or enrollment of weak authenticator types | Mandate PIV smartcards or FIDO2 security keys for all interactive and privileged logins; Disable fallback to SMS, email, or voice one-time passcodes |
| DEF-040 | P0 | Non-FIPS Cryptographic Module Configuration and Weak Transport | T1557 | OS and runtime configuration compliance telemetry for FIPS mode status; TLS handshake and cipher-suite negotiation audit logs | Configure OS, load balancers, and libraries to use FIPS 140-3 validated modules in approved modes; Disable legacy TLS versions and weak ciphers without writing custom cryptography |
| DEF-041 | P0 | SIEM Audit Integrity and WORM Log Retention Gaps | T1070, T1685.002 | Cloud storage retention-lock and SIEM pipeline health alerts; Audit logs for SIEM role changes or log-sink configuration edits | Enforce WORM retention locks on central log archives in isolated accounts; Restrict SIEM administrative roles with separation of duties and MFA |
| DEF-042 | P1 | Software Provenance, SBOM Verification, and SLSA Governance Gaps | T1195.002 | Deployment admission logs for unsigned or unverified release artifacts; SBOM ingestion alerts flagging prohibited licenses or vulnerable components | Generate SPDX or CycloneDX SBOMs and SLSA provenance attestations in CI; Require cryptographic signature verification before production deployment |
| DEF-043 | P1 | Insufficient Network Microsegmentation and Vendor Access Sprawl | T1199, T1021 | East-west firewall and service-mesh policy violation logs; Vendor account session duration and off-hours access audit telemetry | Enforce zero-trust microsegmentation with mTLS between sensitive workloads; Replace standing vendor access with time-bound, ticket-approved JIT sessions |
| DEF-044 | P0 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | T1698, T1699, T1700, T1059, T1567 | AI gateway and tool-invocation audit logs tracking sensitive parameter flows; Egress DLP and policy-engine alerts on unapproved tool destinations | Apply least-privilege tool scoping, human approval for sensitive writes, and output filtering; Enforce strict tenant isolation and egress allowlists on AI tool runtimes |
| DEF-045 | P0 | Unauthorized Mailbox Delegation and External Forwarding Abuse | T1098.002, T1114.003 | Mail service audit logs for mailbox delegation, transport rules, and external forwarding changes; Alert correlation comparing newly added delegates against approved IT change tickets | Disable automatic external email forwarding tenant-wide except for explicitly approved gateways; Require administrative review and periodic recertification of mailbox delegate permissions |
| DEF-046 | P0 | Directory Replication Privilege Misuse (DCSync) | T1003.006 | Domain controller security logs (Event ID 4662) for DS-Replication-Get-Changes-All requests from non-DC hosts; Active Directory ACL change logs (Event ID 5136) modifying replication permissions on domain objects | Restrict directory replication permissions exclusively to Domain Controllers and approved Tier-0 sync accounts; Monitor and alert immediately on any ACL modification granting replication rights |
| DEF-047 | P0 | Group Policy and Endpoint Fleet Policy Drift | T1484.001 | Directory audit logs (Event IDs 5136, 5137, 5141) tracking GPO edits and link changes; MDM and fleet configuration-management diff telemetry comparing policy versions against approved change records | Require dual-party review, version control, and staged ring rollout for all GPO and MDM policy updates; Restrict GPO edit and link privileges strictly to Tier-0 administrative roles |
| DEF-048 | P0 | Orphaned Identities, SCIM Deprovisioning Failure, and Non-Human Identity Sprawl | T1078, T1552, T1098.001 | SCIM provisioning failure logs and HR-to-IdP-to-SaaS reconciliation diffs; Non-human identity (NHI) inventory telemetry tracking credential age, owner status, and anomalous API behavior | Continuously reconcile authoritative HR disablement against downstream SaaS and cloud memberships; Maintain a centralized NHI registry requiring accountable owners, short-lived workload federation, and automated expiry |
| DEF-049 | P1 | Privileged Access Exceptions Without Expiry or Review | T1548.005, T1078.004 | Privileged identity management activation and expiry audit logs; Conditional-access policy exclusion diffs and break-glass account sign-in alerts | Enforce mandatory automated TTL expiration on all JIT elevations and policy exemptions; Require dual approval and independent post-use review for every break-glass or emergency exception |
| DEF-050 | P0 | Unauthorized Signed RMM Tools and Living-off-the-Trusted-Site (LOTS) C2 | T1219, T1102 | Endpoint process and installer telemetry for unapproved RMM binaries and reverse-tunnel utilities; DNS and egress proxy logs flagging newly observed RMM management tenants or tunnel relay domains | Enforce an explicit software allowlist restricting RMM tools to approved publishers and corporate management tenants; Block unapproved RMM domains and generic reverse-tunnel services at protective DNS and egress proxies |
| DEF-051 | P0 | Kubernetes RBAC Escalation, Service-Account Token Theft, and Container Escape | T1611, T1552.007, T1098.006 | Kubernetes API audit logs for RoleBinding/ClusterRoleBinding creation, pods/exec, impersonation, and secret reads; Node-level eBPF/runtime telemetry for privileged container launches, host namespace mounts, and unexpected host access | Enforce Kubernetes Pod Security Standards (restricted profile) and deny hostPath/hostPID/privileged pods; Disable default service-account token automounting and continuously audit RBAC escalation verbs |
| DEF-052 | P0 | Multi-Cloud IAM Privilege Escalation Primitives (PassRole, actAs, Managed Identity) | T1098.003, T1548.005, T1078.004 | Multi-cloud control-plane audit logs (CloudTrail, GCP Audit Logs, Azure Activity/Entra) for delegation and role-chaining events; Continuous IAM attack-path graph analysis tracking transitive privilege elevation routes | Enforce permission boundaries, AWS SCPs, GCP Organization Policies, and Azure Policy constraining PassRole/actAs targets; Separate compute/serverless deployment roles from high-privilege identity administration |
| DEF-053 | P1 | Malicious or Ownership-Transferred Browser Extensions (In-Browser Session Hijacking) | T1176, T1185 | Managed browser extension inventory diffs and manifest permission-escalation telemetry on auto-update; Endpoint and proxy telemetry for unexpected outbound requests originating from browser extension contexts | Enforce deny-by-default enterprise browser extension allowlists pinning approved extension IDs and versions; Block extensions requesting broad host permissions or cookie/webRequest interception on corporate apps |
| DEF-054 | P0 | Modern API Logic Gaps: GraphQL, gRPC, BOPLA, TOCTOU, and Business Event Replay | T1190, T1530 | API gateway and application telemetry for duplicate idempotency keys, abnormal GraphQL depth/cost, and rejected mass-assignment fields; Transactional audit logs flagging duplicate settlement or state transitions for a single immutable event ID | Enforce strict allowlisted DTO schemas, disable GraphQL/gRPC introspection in production, and apply query complexity budgets; Enforce tenant-scoped idempotency keys and atomic database transactions for all state-changing operations |
| DEF-055 | P0 | Database Snapshot-Independent Bulk Collection and Native Export Abuse | T1213.006 | Database-native audit logs capturing bulk export commands, full-table scans, and rows-returned anomalies by principal; Correlation between database export jobs, data classification tags, and outbound storage destinations | Separate bulk export privileges from normal application query roles and require explicit approval for export jobs; Restrict database export destinations to organization-owned encrypted buckets with egress VPC Service Controls |
| DEF-056 | P0 | Cross-Tenant Shared Cache, Search Index, and Vector-DB Isolation Failures | T1530, T1190 | Cache, search, and vector-DB query audit logs validating mandatory tenant namespace prefixes and response-owner labels; KMS decryption audit telemetry verifying per-tenant encryption context alignment | Enforce mandatory server-derived tenant namespaces/indexes in caches, search engines, and vector databases; Apply per-tenant KMS encryption contexts so a query bug cannot decrypt another tenant's ciphertext |
| DEF-057 | P0 | Secrets and CUI Sprawl in Chat, Ticketing, CI Logs, and Observability Pipelines | T1552.001, T1213 | Continuous DLP and secret-scanning alerts across collaboration chat, ticketing systems, CI logs, and APM pipelines; Derived-artifact boundary audits detecting marked data entering non-accredited observability tiers | Enforce ingestion-time secret and CUI redaction filters across logging, CI, and APM telemetry pipelines; Automate secret revocation and quarantine workflows when credentials or marked data appear in chat or tickets |
| DEF-058 | P0 | Authoritative DNS Registrar/Zone Takeover, BGP/RPKI Hijacking, and Email Auth Spoofing | T1584.001, T1584.002, T1557 | Authoritative DNS zone, registrar lock, and NS/MX/TXT/CAA change audit alerts; Certificate Transparency and BGP/RPKI route-origin monitoring alerts | Enable registrar registry-lock with hardware FIDO2 multi-party approval, DNSSEC, and strict CAA records; Publish RPKI ROAs for owned IP prefixes and enforce DMARC p=reject with DKIM and MTA-STS |
| DEF-059 | P1 | Service-Dependency and Single-Tenant Resource Exhaustion Contention | T1499.003 | Per-tenant queue depth, saturation, retry amplification, and bulkhead rejection metrics; Service-dependency circuit-breaker and latency SLA degradation alerts | Enforce per-tenant resource bulkheads, fair-share queue scheduling, and bounded exponential retry budgets; Isolate critical control-plane and high-assurance workloads from noisy commercial tenant pools |
| DEF-060 | P0 | Recovery Lockout Despite Intact Backups (Restore Authorization and KMS Key Lockout) | T1490 | KMS key schedule-deletion, disablement, and policy-lockout audit alerts; Backup vault restore-identity IAM change alerts and clean-room restore drill failure logs | Separate backup storage, KMS recovery key, and primary corporate IdP administrative planes; Protect recovery KMS keys with mandatory waiting periods, multi-party deletion approval, and out-of-band break-glass credentials |
| DEF-061 | P1 | Physical, Removable-Media, and Hardware-Interface Interdiction (USB HID, DMA, Evil Maid) | T1200, T1091, T1542 | Endpoint device-control logs for newly attached USB HID, storage, or PCIe/Thunderbolt devices; Measured boot (TPM/PCR) attestation drift alerts and chassis-intrusion hardware telemetry | Enforce USB device-class allowlisting, Kernel DMA Protection (IOMMU), and TPM 2.0 full-disk encryption with pre-boot PIN; Apply tamper-evident hardware supply-chain and travel procedures for privileged and USG endpoints |

## 5. Multi-Step Defensive Attack Chains (CHAIN-001 to CHAIN-018)

Single-layer alerts often miss cross-plane attacks because every individual action can appear plausible within its own plane. The 18 chains below (`defensive_suite/catalog/multistep_attack_chains.json`) capture ordered defender telemetry sequences, join keys, single-layer blind spots, linked Sigma templates, and hardening controls. Eleven chains across five priority packs are also evaluated offline by `python3 -m defensive_suite correlate`.

| Chain ID | Prio | Scopes | Title | Related DEF IDs | ATT&CK 20.2 | Correlator |
| --- | --- | --- | --- | --- | --- | --- |
| CHAIN-001 | P0 | network, customer, usg | Helpdesk and MFA Recovery Bypass to Durable Account Access | DEF-008, DEF-023, DEF-039, DEF-049 | T1684.001, T1556.006, T1098.005, T1078.004 | Yes |
| CHAIN-002 | P0 | network, customer, usg | Federation Trust Modification and Golden SAML Persistence Surviving User Remediation | DEF-003, DEF-008, DEF-032 | T1484.002, T1556.007, T1098.003, T1606.002, T1078.004 | Yes |
| CHAIN-003 | P0 | network, customer, usg | OAuth Device-Code or Delegated Consent Grant to Silent Independent SaaS Drain | DEF-007, DEF-008, DEF-010, DEF-032, DEF-045 | T1671, T1550.001, T1213, T1528 | Yes |
| CHAIN-004 | P0 | network, customer, usg | Connected SaaS-to-SaaS Integration Webhook Destination Pivot | DEF-009, DEF-028, DEF-038, DEF-057 | T1671, T1213, T1567.004 | Yes |
| CHAIN-005 | P0 | network, usg | AD CS Certificate Enrollment Abuse (ESC1-ESC8) and Shadow Credentials Alternate Login Path | DEF-024, DEF-027, DEF-039, DEF-046 | T1649, T1098, T1558, T1078.002 | Catalog + Sigma |
| CHAIN-006 | P0 | network, usg | Edge VPN, Firewall, and SOHO Appliance Living-off-the-Edge (LotE) Persistence | DEF-019, DEF-020, DEF-022, DEF-025, DEF-043 | T1133, T1556.004, T1090.002, T1021 | Catalog + Sigma |
| CHAIN-007 | P0 | network, usg | Hypervisor (ESXi/vCenter), BMC, and UEFI Below-OS Pivot | DEF-019, DEF-026, DEF-030, DEF-060, DEF-061 | T1078, T1675, T1542.001, T1542.002, T1486 | Catalog + Sigma |
| CHAIN-008 | P0 | network, customer, usg | Validly Signed CI/CD Release from Wrong Workflow via Over-Broad OIDC Trust | DEF-004, DEF-006, DEF-013, DEF-035, DEF-042 | T1677, T1195.002, T1550.001, T1078.004 | Yes |
| CHAIN-009 | P0 | customer, usg | HTTP Request Smuggling and Shared-Cache Reuse Crossing Tenant Boundaries | DEF-010, DEF-021, DEF-031, DEF-034, DEF-056 | T1190, T1557, T1539, T1550.001 | Yes |
| CHAIN-010 | P0 | customer, usg | Delegated Support or Async Queue Worker Tenant Context Escape | DEF-010, DEF-031, DEF-033, DEF-037, DEF-043 | T1078, T1213.006, T1565.002 | Yes |
| CHAIN-011 | P0 | network, customer, usg | Zero-Egress Cloud Snapshot and KMS Cross-Account Transfer | DEF-003, DEF-009, DEF-017, DEF-030, DEF-038, DEF-052 | T1578.001, T1537, T1530, T1098 | Yes |
| CHAIN-012 | P0 | network, customer, usg | Kubernetes Workload-Identity Binding Drift Changing Effective Cloud Boundary | DEF-003, DEF-006, DEF-016, DEF-033, DEF-051, DEF-052 | T1098.006, T1098.003, T1078.004, T1552.007 | Yes |
| CHAIN-013 | P0 | network, customer, usg | Data, Sensor, and ML Model Pipeline Poisoning Passing Standard Release Checks | DEF-005, DEF-029, DEF-035, DEF-042, DEF-044 | T1565.001, T1565.002, T1195, T1203 | Catalog + Sigma |
| CHAIN-014 | P0 | network, customer, usg | Selective Telemetry-Class Loss Preserving Healthy Heartbeats | DEF-003, DEF-012, DEF-015, DEF-026, DEF-041 | T1685, T1685.002, T1565.002 | Yes |
| CHAIN-015 | P0 | network, customer, usg | Cross-Session AI Indirect Prompt Injection to Durable Memory and MCP Tool Chaining | DEF-044, DEF-056, DEF-057 | T1698, T1699, T1700, T1565.001, T1567.004 | Catalog + Sigma |
| CHAIN-016 | P0 | customer, usg | Approved Boundary Transfer Producing an Unlabeled CUI Derivative Leak | DEF-009, DEF-038, DEF-041, DEF-044, DEF-057 | T1537, T1567 | Yes |
| CHAIN-017 | P0 | network, customer, usg | Compromised Third-Party SCIM Connector to Shadow Privileged Access | DEF-043, DEF-048, DEF-049 | T1199, T1136.003, T1098.001, T1530 | Catalog + Sigma |
| CHAIN-018 | P0 | network, customer, usg | Multi-Cloud Cross-Plane IAM and Workload Credential Pivot | DEF-003, DEF-006, DEF-033, DEF-048, DEF-052 | T1098.003, T1548.005, T1550.001, T1078.004 | Catalog + Sigma |

### CHAIN-001: Helpdesk and MFA Recovery Bypass to Durable Account Access (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-008, DEF-023, DEF-039, DEF-049
- **ATT&CK 20.2:** T1684.001, T1556.006, T1098.005, T1078.004
- **Correlation Join Keys:** tenant_id, subject_id, ticket_id, device_id, session_id
- **Why Single-Layer Defenses Miss It:** Phishing-resistant FIDO2/PIV protects normal authentication flows, not human-mediated account recovery and enrollment workflows. The subsequent sign-in satisfies MFA while EDR sees no malware on any managed endpoint.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`helpdesk_recovery` / `itsm_recovery`): IT helpdesk MFA reset, Temporary Access Pass issuance, or recovery ticket recorded without independent verification.
  - Stage 2 (`identity_provider` / `idp_audit`): Strong factor is reset, recovery exception is granted, and a new authenticator or device is enrolled.
  - Stage 3 (`application_and_cloud` / `app_access`): Account opens sensitive applications, password vaults, or IAM administration before independent re-verification.
- **Linked Sigma Template(s):** `idp_helpdesk_mfa_reset_to_privileged_persistence.yml`
- **Hardening Controls:** Require independent live visual verification plus out-of-band manager dual approval for MFA resets; Invalidate active sessions, notify prior verified contact channels, and enforce temporary action limits after recovery; Prohibit SMS, voice, or self-service recovery overrides for privileged and administrative accounts
- **USG Control Alignment:** NIST SP 800-53 IA-2, IA-5, AC-6; CMMC 2.0 IA.L2-3.5.3; FedRAMP High IA-2, AC-6; CISA Zero Trust Identity

### CHAIN-002: Federation Trust Modification and Golden SAML Persistence Surviving User Remediation (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-003, DEF-008, DEF-032
- **ATT&CK 20.2:** T1484.002, T1556.007, T1098.003, T1606.002, T1078.004
- **Correlation Join Keys:** tenant_id, issuer_id, trust_id, subject_id, derived_principal_id
- **Why Single-Layer Defenses Miss It:** Assertion signature validation succeeds against an unauthorized trust configuration or exported signing key. Suspending or resetting the human user does not revoke downstream federated assertions or newly created cloud roles.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`identity_federation` / `idp_federation`): Directory or federation administrator modifies an identity trust, token-signing certificate, issuer, or role mapping.
  - Stage 2 (`cloud_iam` / `cloud_iam`): Relying party accepts a federated session under the changed trust and provisions an elevated cloud role or durable app identity.
  - Stage 3 (`identity_lifecycle` / `idp_lifecycle`): Derived cloud role or federated identity continues authenticating after the originating user account is suspended.
- **Linked Sigma Template(s):** `federation_unapproved_trust_delta.yml`
- **Hardening Controls:** Separate federation metadata administration from cloud IAM role administration with out-of-band change review; Store federation token-signing keys in FIPS 140-3 validated HSMs and pin approved issuer-to-role mappings; Enumerate and revoke derived cloud roles and app credentials whenever an originating admin is contained
- **USG Control Alignment:** NIST SP 800-53 IA-8, AC-5, SC-12; CMMC 2.0 IA.L2-3.5.1, AC.L2-3.1.4; FedRAMP High IA-8, AC-6; CISA Zero Trust Identity

### CHAIN-003: OAuth Device-Code or Delegated Consent Grant to Silent Independent SaaS Drain (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-007, DEF-008, DEF-010, DEF-032, DEF-045
- **ATT&CK 20.2:** T1671, T1550.001, T1213, T1528
- **Correlation Join Keys:** tenant_id, subject_id, client_id, grant_id, asn
- **Why Single-Layer Defenses Miss It:** Authentication occurs on the legitimate IdP domain and satisfies FIDO2/PIV. No browser cookie store is read on disk, and non-interactive API polling under a valid OAuth grant bypasses interactive login anomaly rules.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`identity_oauth` / `idp_oauth`): OAuth device authorization flow succeeds or a new high-scope external delegated consent grant is recorded.
  - Stage 2 (`saas_api` / `saas_api_access`): Consented client reads mailboxes, drives, or repositories outside the user's normal client set and ASN.
  - Stage 3 (`saas_api` / `saas_api_access`): Non-interactive token refresh and collection continue independently without another interactive sign-in.
- **Linked Sigma Template(s):** `oauth_new_sensitive_grant_or_device_flow.yml`
- **Hardening Controls:** Block OAuth Device Code flows globally except for explicitly exempted managed devices; Disable end-user OAuth consent and require admin-reviewed publisher verification with minimal scope ceilings; Enforce token binding, Continuous Access Evaluation, and automated revocation of dormant grants
- **USG Control Alignment:** NIST SP 800-53 AC-3, IA-2, SC-23; CMMC 2.0 AC.L2-3.1.2, IA.L2-3.5.3; FedRAMP High AC-3, IA-2; CISA Zero Trust Identity, Application and Workload

### CHAIN-004: Connected SaaS-to-SaaS Integration Webhook Destination Pivot (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-009, DEF-028, DEF-038, DEF-057
- **ATT&CK 20.2:** T1671, T1213, T1567.004
- **Correlation Join Keys:** tenant_id, integration_id, workflow_run_id, destination_fingerprint
- **Why Single-Layer Defenses Miss It:** Both SaaS platforms can remain on corporate allowlists and no new OAuth grant is created. Server-to-server webhook delivery never traverses endpoint proxies or corporate egress DNS.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`saas_integration` / `connector_audit`): An approved SaaS connector owner, linked workspace, or webhook forwarding target changes.
  - Stage 2 (`saas_data` / `connector_audit`): The connector service identity reads sensitive or marked records from the source workspace.
  - Stage 3 (`webhook_delivery` / `delivery_log`): Server-to-server webhook delivery succeeds to an unapproved external destination or foreign tenant.
- **Linked Sigma Template(s):** `connector_destination_boundary_change.yml`
- **Hardening Controls:** Require reauthorization and ownership verification whenever connector destinations or targets change; Propagate data classification labels through intermediate connectors and deny unapproved external webhook deliveries; Log destination fingerprints and delivery status without retaining webhook secrets in central telemetry
- **USG Control Alignment:** NIST SP 800-53 AC-4, SC-7; CMMC 2.0 AC.L2-3.1.3, SC.L2-3.13.1; FedRAMP High AC-4, SC-7; CISA Zero Trust Data, Application and Workload

### CHAIN-005: AD CS Certificate Enrollment Abuse (ESC1-ESC8) and Shadow Credentials Alternate Login Path (P0)
- **Scopes:** network, usg
- **Related DEF IDs:** DEF-024, DEF-027, DEF-039, DEF-046
- **ATT&CK 20.2:** T1649, T1098, T1558, T1078.002
- **Correlation Join Keys:** domain, account_object_id, ca_request_id, cert_serial, issuer
- **Why Single-Layer Defenses Miss It:** Kerberoasting and LSASS monitors do not inspect PKI template authorization or directory key bindings. Shadow credentials occur without any CA issuance event, and certificate authentications survive account password resets.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`active_directory_pki` / `ad_directory_audit`): AD CS certificate template policy, PKI ACL, or msDS-KeyCredentialLink deviates from baseline.
  - Stage 2 (`certificate_authority` / `adcs_ca_audit`): Authentication certificate is issued with mismatched SAN/UPN or unapproved key credential is bound to a Tier-0 account.
  - Stage 3 (`kerberos_auth` / `dc_kerberos_audit`): PKINIT certificate or key-backed Kerberos TGT succeeds and persists across subsequent password resets.
- **Linked Sigma Template(s):** `directory_unapproved_key_or_enrollment_change.yml`
- **Hardening Controls:** Audit AD CS templates against ESC1 through ESC8: disable enrollee-supplied SAN on auth templates and enforce EPA/HTTPS on web enrollment; Enforce strong certificate-to-account mapping and restrict write access to msDS-KeyCredentialLink; Include certificate revocation and key-credential cleanup in every privileged incident containment playbook
- **USG Control Alignment:** NIST SP 800-53 IA-5, PKI/SC-17, AC-6; CMMC 2.0 IA.L2-3.5.10, AC.L2-3.1.5; FedRAMP High IA-5, SC-17; CISA Zero Trust Identity

### CHAIN-006: Edge VPN, Firewall, and SOHO Appliance Living-off-the-Edge (LotE) Persistence (P0)
- **Scopes:** network, usg
- **Related DEF IDs:** DEF-019, DEF-020, DEF-022, DEF-025, DEF-043
- **ATT&CK 20.2:** T1133, T1556.004, T1090.002, T1021
- **Correlation Join Keys:** appliance_id, session_id, assigned_ip, subject_id, target_host
- **Why Single-Layer Defenses Miss It:** Proprietary edge appliances and unmanaged SOHO routers cannot run endpoint EDR. Internal firewalls trust authenticated sessions emerging from the VPN concentrator, while low-frequency admin flows evade volume baselines.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`network_edge` / `edge_appliance_audit`): Edge VPN, firewall, or appliance config, local admin, or vendor integrity state changes outside maintenance.
  - Stage 2 (`remote_access` / `vpn_aaa_audit`): Remote administrative or VPN session authenticates without expected managed-device attestation or from unapproved egress.
  - Stage 3 (`internal_network` / `netflow_and_bastion`): New internal management peer relationship recurs across session renewals or after vendor access expiry.
- **Linked Sigma Template(s):** `edge_unattested_admin_session.yml`
- **Hardening Controls:** Migrate legacy perimeter VPNs to device-attested ZTNA brokers and enforce strict outbound egress deny rules on edge appliances; Maintain independent out-of-band configuration snapshots, signed image verification, and external passive network taps; Isolate appliance administration on dedicated management networks with expiring vendor entitlements
- **USG Control Alignment:** NIST SP 800-53 AC-17, SC-7, SI-7; CMMC 2.0 AC.L2-3.1.12, SC.L2-3.13.1; FedRAMP High AC-17, SC-7, SI-7; CISA Zero Trust Network, Device

### CHAIN-007: Hypervisor (ESXi/vCenter), BMC, and UEFI Below-OS Pivot (P0)
- **Scopes:** network, usg
- **Related DEF IDs:** DEF-019, DEF-026, DEF-030, DEF-060, DEF-061
- **ATT&CK 20.2:** T1078, T1675, T1542.001, T1542.002, T1486
- **Correlation Join Keys:** hardware_serial, host_uuid, vm_uuid, bmc_id, change_record_id
- **Why Single-Layer Defenses Miss It:** Guest OS EDR agents, Windows Security logs, and in-guest ransomware monitors cannot observe datastore-level VMDK reads, ESXi shell commands, or BMC/UEFI modifications. Rebuilding guest VMs does not remove host or firmware drift.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`virtualization_oob` / `hypervisor_and_bmc_audit`): Unapproved hypervisor admin session, ESXi SSH/Shell enablement, or BMC/Redfish console login occurs.
  - Stage 2 (`host_firmware_and_datastore` / `hypervisor_and_bmc_audit`): Unsigned VIB, BMC virtual media mount, firmware change, or off-schedule datastore VMDK export executes.
  - Stage 3 (`below_os_impact` / `platform_attestation`): Measured boot attestation diverges or guest VM disks are extracted/encrypted beneath guest EDR visibility.
- **Linked Sigma Template(s):** `virtualization_unapproved_management_change.yml`
- **Hardening Controls:** Isolate vCenter, ESXi, and BMC/iDRAC/iLO management networks from corporate Active Directory with dedicated FIDO2 identities; Disable ESXi SSH/Shell by default, enforce execInstalledOnly, UEFI Secure Boot, and TPM 2.0 measured boot attestation; Physically or logically segregate immutable backup storage networks from hypervisor management hosts
- **USG Control Alignment:** NIST SP 800-53 SI-7, CM-7, AC-6; CMMC 2.0 CM.L2-3.4.6, SI.L2-3.14.6; FedRAMP High SI-7, CP-9; CISA Zero Trust Device, Network

### CHAIN-008: Validly Signed CI/CD Release from Wrong Workflow via Over-Broad OIDC Trust (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-004, DEF-006, DEF-013, DEF-035, DEF-042
- **ATT&CK 20.2:** T1677, T1195.002, T1550.001, T1078.004
- **Correlation Join Keys:** repo_id, workflow_ref, run_id, oidc_sub, artifact_digest
- **Why Single-Layer Defenses Miss It:** Secret scanners see zero static keys, runners are ephemeral, and signature verification passes because the genuine signing pipeline signed the artifact. Only binding release identity to the exact approved workflow, branch, and environment exposes the violation.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`cicd_pipeline` / `cicd_audit`): Workflow definition, reusable action reference, or PR-triggered job runs outside the approved protected release path.
  - Stage 2 (`cloud_oidc_sts` / `cloud_sts_audit`): Workload identity federation issues a production deployment or signing role token to a non-protected branch or workflow.
  - Stage 3 (`release_admission` / `admission_audit`): Production admission deploys a validly signed artifact digest whose builder provenance mismatches approved release policy.
- **Linked Sigma Template(s):** `release_unapproved_builder_identity.yml`
- **Hardening Controls:** Pin cloud OIDC trust policies to exact repository, protected ref, workflow file, and reviewer-gated environment claims; Pin third-party CI actions by immutable commit SHA and isolate PR build caches from release-signing runners; Enforce admission policy verifying exact expected builder identity, source revision, and artifact digest
- **USG Control Alignment:** NIST SP 800-53 SA-10, SR-3, SR-4; CMMC 2.0 CM.L2-3.4.3, CM.L2-3.4.8; FedRAMP High SA-10, SR-4; CISA Zero Trust Application and Workload, Identity

### CHAIN-009: HTTP Request Smuggling and Shared-Cache Reuse Crossing Tenant Boundaries (P0)
- **Scopes:** customer, usg
- **Related DEF IDs:** DEF-010, DEF-021, DEF-031, DEF-034, DEF-056
- **ATT&CK 20.2:** T1190, T1557, T1539, T1550.001
- **Correlation Join Keys:** edge_request_id, cache_key_hash, request_tenant_id, response_owner_tenant_id
- **Why Single-Layer Defenses Miss It:** Origin authorization checks and database row-level security never execute on a shared edge cache hit. Passive HTTP header reviews cannot detect H2.CL/CL.TE parser differentials or incomplete tenant cache partitioning.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`edge_proxy` / `edge_proxy_audit`): Edge CDN/WAF and origin disagree on HTTP request framing/routing, or a cache entry lacks tenant isolation context.
  - Stage 2 (`cache_and_response` / `response_owner_audit`): Private response owner label diverges from the authenticated request tenant context.
  - Stage 3 (`tenant_session` / `edge_proxy_audit`): Shared cache or intermediary serves private data to another tenant without invoking origin authorization.
- **Linked Sigma Template(s):** `edge_response_owner_mismatch.yml`
- **Hardening Controls:** Enforce end-to-end HTTP/2 between edge proxies and origins and reject ambiguous framing headers strictly; Default authenticated API responses to private/no-store and partition shared cache keys by server-verified tenant context; Emit response-owner vs request-recipient tenant telemetry at edge proxies for private object routes
- **USG Control Alignment:** NIST SP 800-53 SC-4, SC-7, SI-10; CMMC 2.0 AC.L2-3.1.2, SC.L2-3.13.1; FedRAMP High SC-4, SI-10; CISA Zero Trust Application and Workload, Network

### CHAIN-010: Delegated Support or Async Queue Worker Tenant Context Escape (P0)
- **Scopes:** customer, usg
- **Related DEF IDs:** DEF-010, DEF-031, DEF-033, DEF-037, DEF-043
- **ATT&CK 20.2:** T1078, T1213.006, T1565.002
- **Correlation Join Keys:** job_id, grant_id, actor_id, object_tenant_id, recipient_tenant_id
- **Why Single-Layer Defenses Miss It:** Front-door API authentication and BOLA tests pass when the job is initially enqueued. The background worker runs later under a broad service identity that does not re-verify current grant validity or tenant ownership at execution and download time.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`support_and_api` / `grant_audit`): Temporary delegated support grant is issued or an asynchronous bulk export job is queued.
  - Stage 2 (`async_worker` / `worker_execution_audit`): Background worker resumes under a shared service identity where grant expiry, object tenant, or destination differs.
  - Stage 3 (`artifact_delivery` / `worker_execution_audit`): Export download or webhook delivery succeeds after grant expiration or to an unauthorized tenant recipient.
- **Linked Sigma Template(s):** `async_export_authority_mismatch.yml`
- **Hardening Controls:** Cryptographically sign async job envelopes with tenant_id, actor_id, purpose, and grant_expiry and re-verify at execution and redemption; Replace shared cross-tenant worker super-identities with short-lived per-tenant database sessions and KMS contexts; Isolate outbound customer webhooks in a zero-privilege egress proxy validating resolved IPs at connect time without redirects
- **USG Control Alignment:** NIST SP 800-53 AC-3, AC-6, SC-4; CMMC 2.0 AC.L2-3.1.2, AC.L2-3.1.5; FedRAMP High AC-3, SC-4; CISA Zero Trust Application and Workload, Data

### CHAIN-011: Zero-Egress Cloud Snapshot and KMS Cross-Account Transfer (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-003, DEF-009, DEF-017, DEF-030, DEF-038, DEF-052
- **ATT&CK 20.2:** T1578.001, T1537, T1530, T1098
- **Correlation Join Keys:** source_account_id, snapshot_id, kms_key_id, target_account_id
- **Why Single-Layer Defenses Miss It:** Data moves over the cloud provider backbone with zero corporate network egress, zero public buckets, and intact source backups. Checking either snapshot ACLs or KMS policies alone misses effective cross-account access, and scheduled CSPM scans miss rapid revert windows.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`cloud_storage_control` / `storage_snapshot_audit`): Volume, database snapshot, AMI, or dataset sharing permission is modified to include an external account.
  - Stage 2 (`cloud_kms` / `kms_audit`): KMS key policy or pre-existing grant authorizes decryption by the external account principal (in either chronological order).
  - Stage 3 (`cross_account_transfer` / `storage_snapshot_audit`): Snapshot copy, restore, or export succeeds outside approved organization recovery accounts, optionally followed by rapid cleanup.
- **Linked Sigma Template(s):** `cloud_cross_account_snapshot_and_kms_share.yml`
- **Hardening Controls:** Enforce AWS SCPs, GCP Organization Policies, and Azure Policy prohibiting cross-organization snapshot sharing and external KMS grants; Separate KMS key-administration duties from storage and database engineering roles with dual-party approval; Evaluate effective combined storage plus KMS entitlements in real time across either event ordering
- **USG Control Alignment:** NIST SP 800-53 AC-4, SC-12, CP-9; CMMC 2.0 AC.L2-3.1.3, SC.L2-3.13.10; FedRAMP High AC-4, SC-12; CISA Zero Trust Data, Identity

### CHAIN-012: Kubernetes Workload-Identity Binding Drift Changing Effective Cloud Boundary (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-003, DEF-006, DEF-016, DEF-033, DEF-051, DEF-052
- **ATT&CK 20.2:** T1098.006, T1098.003, T1078.004, T1552.007
- **Correlation Join Keys:** cluster_id, namespace, service_account_uid, workload_uid, cloud_role_arn
- **Why Single-Layer Defenses Miss It:** The container image can be validly signed, compute utilization normal, and STS tokens short-lived. Image provenance and pod quotas do not validate whether a specific namespace and service account are authorized for a sensitive cloud role.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`kubernetes_control` / `k8s_audit`): Service-account annotation, RBAC binding, namespace trust, or admission exemption changes.
  - Stage 2 (`workload_federation` / `cloud_sts_audit`): Workload exchanges projected service-account token for a cloud IAM session outside its approved deployment graph.
  - Stage 3 (`cloud_data` / `cloud_data_audit`): Secret store or protected cloud data service records successful access from the drifted workload identity.
- **Linked Sigma Template(s):** `k8s_rbac_escape_and_workload_identity_drift.yml`
- **Hardening Controls:** Bind cloud workload identity strictly to exact cluster, namespace, service-account UID, and audience claims; Separate Kubernetes RBAC and workload-identity binding administration from application deployment roles; Disable automatic service-account token mounting and enforce Pod Security Standards (restricted profile)
- **USG Control Alignment:** NIST SP 800-53 AC-6, SC-39, IA-2; CMMC 2.0 AC.L2-3.1.5, CM.L2-3.4.6; FedRAMP High AC-6, SC-39; CISA Zero Trust Application and Workload, Identity

### CHAIN-013: Data, Sensor, and ML Model Pipeline Poisoning Passing Standard Release Checks (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-005, DEF-029, DEF-035, DEF-042, DEF-044
- **ATT&CK 20.2:** T1565.001, T1565.002, T1195, T1203
- **Correlation Join Keys:** dataset_manifest_id, transform_digest, training_run_id, model_artifact_digest
- **Why Single-Layer Defenses Miss It:** Software SBOMs and code signing verify build scripts, not training corpora, sensor feeds, or model weights. Headline benchmark averages hide targeted backdoor triggers, and standard EDR rarely inspects model checkpoint serialization opcodes.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`data_and_sensor_ingest` / `mlops_lineage_audit`): Upstream data source, sensor feed, annotation policy, or feature-store dataset changes outside approved lineage.
  - Stage 2 (`training_and_serialization` / `mlops_registry_audit`): Training run consumes unapproved dataset revision or imports unsafe serialized weights (such as pickle opcodes).
  - Stage 3 (`model_promotion` / `mlops_registry_audit`): Aggregate accuracy looks healthy while a protected holdout slice degrades, yet the model promotes to production.
- **Linked Sigma Template(s):** `mlops_unverified_model_and_data_lineage_tampering.yml`
- **Hardening Controls:** Mandate safe tensor formats (safetensors or verified ONNX) and prohibit pickle checkpoint loading in production inference; Enforce signed ML-BOMs binding immutable dataset manifests, training commits, and protected per-slice holdout evaluations; Run inference workloads with read-only filesystems, zero outbound egress, and rollback capability to verified data/weights
- **USG Control Alignment:** NIST SP 800-53 SI-7, SR-4, SA-10; CMMC 2.0 SI.L2-3.14.1, CM.L2-3.4.8; FedRAMP High SI-7, SR-4; CISA Zero Trust Data, Application and Workload

### CHAIN-014: Selective Telemetry-Class Loss Preserving Healthy Heartbeats (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-003, DEF-012, DEF-015, DEF-026, DEF-041
- **ATT&CK 20.2:** T1685, T1685.002, T1565.002
- **Correlation Join Keys:** tenant_id, source_id, event_class, region, interval_id
- **Why Single-Layer Defenses Miss It:** WORM archives preserve only events that arrive, and green host heartbeats prove transport liveness rather than per-class completeness or schema fidelity. Without independent source-to-archive reconciliation, silent blindness looks identical to quiet normal activity.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`telemetry_pipeline` / `telemetry_heartbeat`): Collector filter, parser rule, redaction pipeline, or SIEM exclusion changes (or fails silently).
  - Stage 2 (`source_reconciliation` / `source_counter`): Independent source counters record non-zero events for a protected telemetry class while heartbeats remain green.
  - Stage 3 (`siem_archive` / `archive_receipt`): Central SIEM and immutable archive receipts omit that event class or drop required schema fields, blinding downstream rules.
- **Linked Sigma Template(s):** `audit_class_reconciliation_failure.yml`
- **Hardening Controls:** Preserve raw immutable copies prior to pipeline filtering and separate collector administration from SIEM rule administration; Run an independent completeness watchdog reconciling source counters, schema null rates, and archive receipts per event class; Inject harmless end-to-end telemetry canaries and report missing reconciliation sources as unknown rather than clean
- **USG Control Alignment:** NIST SP 800-53 AU-5, AU-9, SI-4; CMMC 2.0 AU.L2-3.3.4, AU.L2-3.3.8; FedRAMP High AU-5, AU-9, SI-4; CISA Zero Trust Visibility and Analytics

### CHAIN-015: Cross-Session AI Indirect Prompt Injection to Durable Memory and MCP Tool Chaining (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-044, DEF-056, DEF-057
- **ATT&CK 20.2:** T1698, T1699, T1700, T1565.001, T1567.004
- **Correlation Join Keys:** tenant_id, memory_record_id, memory_version, origin_trust, tool_server_id
- **Why Single-Layer Defenses Miss It:** Single-turn prompt filters lose provenance across sessions. Stage 2 uses a legitimate memory write tool before sensitive data is present, and Stage 3 chains individually permitted read and egress/rendering tools without an end-to-end combined approval check.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`ai_ingestion` / `ai_gateway_audit`): Agent ingests untrusted external content (ticket, email, document, PR, or MCP tool description) carrying taint label.
  - Stage 2 (`durable_memory` / `ai_memory_audit`): Tainted session writes a sleeper instruction into persistent agent memory, shared RAG index, or unpinned tool config.
  - Stage 3 (`cross_session_mcp` / `mcp_tool_audit`): Later session retrieves poisoned record, reads protected data via MCP tool, and writes to an external sink without bound approval.
- **Linked Sigma Template(s):** `ai_agent_untrusted_durable_write_and_protected_sink.yml`
- **Hardening Controls:** Enforce provenance-aware taint isolation blocking automatic writes to durable memory or shared RAG during untrusted-input turns; Cryptographically pin MCP tool manifests and partition memory/vector stores strictly by tenant and CUI enclave; Require independent authorization binding data classification, source lineage, action, and destination on every external sink
- **USG Control Alignment:** NIST SP 800-53 AC-3, AC-4, SI-10; CMMC 2.0 AC.L2-3.1.2, AC.L2-3.1.3; FedRAMP High AC-3, AC-4, SI-10; CISA Zero Trust Application and Workload, Data

### CHAIN-016: Approved Boundary Transfer Producing an Unlabeled CUI Derivative Leak (P0)
- **Scopes:** customer, usg
- **Related DEF IDs:** DEF-009, DEF-038, DEF-041, DEF-044, DEF-057
- **ATT&CK 20.2:** T1537, T1567
- **Correlation Join Keys:** source_asset_id, derivative_asset_id, transform_job_id, inherited_marking, destination_boundary
- **Why Single-Layer Defenses Miss It:** Primary storage remains inside the accredited US enclave and region locks pass. Secondary derived products (search indexes, telemetry traces, support bundles) follow independent replication rules and lose reference to the original marked record.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`enclave_processing` / `lineage_audit`): Marked CUI or regulated source record enters an authorized processing, indexing, or support workflow.
  - Stage 2 (`derivative_generation` / `lineage_audit`): Derivative artifact (search index, trace, preview, temp export, or support bundle) loses inherited classification markings.
  - Stage 3 (`boundary_replication` / `boundary_audit`): Default replication or commercial support routing places the unlabeled derivative outside the authorized enclave boundary.
- **Linked Sigma Template(s):** `derived_asset_boundary_mismatch.yml`
- **Hardening Controls:** Enforce mandatory classification inheritance defaulting any unlabeled derivative from marked inputs to restricted; Require explicit recorded declassification or boundary-release approval before derivatives leave the enclave; Minimize support bundle payloads and apply identical enclave residency and retention rules to all derived indexes and traces
- **USG Control Alignment:** NIST SP 800-53 AC-4, SC-7, MP-3; NIST SP 800-171 3.1.3, 3.8.4; CMMC 2.0 AC.L2-3.1.3, MP.L2-3.8.4; FedRAMP High AC-4, SC-7; CISA Zero Trust Data

### CHAIN-017: Compromised Third-Party SCIM Connector to Shadow Privileged Access (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-043, DEF-048, DEF-049
- **ATT&CK 20.2:** T1199, T1136.003, T1098.001, T1530
- **Correlation Join Keys:** tenant_id, connector_principal_id, target_user_id, group_id, hr_batch_id
- **Why Single-Layer Defenses Miss It:** Network microsegmentation and interactive FIDO2 do not constrain machine-to-machine SCIM provisioning APIs. Provisioning writes from a trusted HR/IT connector blend into routine onboarding traffic unless privileged groups are architecturally excluded.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`third_party_saas` / `idp_scim_audit`): Connected HRIS, ITSM, or automation vendor SCIM/OAuth integration token is abused or invoked from an unapproved ASN.
  - Stage 2 (`identity_provisioning` / `idp_scim_audit`): SCIM connector creates shadow account, alters dynamic-group attributes, or modifies privileged security group membership.
  - Stage 3 (`enterprise_data` / `saas_api_access`): Provisioned shadow account or integration principal accesses repositories, customer support records, or enclave apps.
- **Linked Sigma Template(s):** `saas_scim_connector_privileged_mutation.yml`
- **Hardening Controls:** Architecturally prohibit external SCIM connectors from mutating Tier-0, cloud-admin, or security-sensitive groups; Bind SCIM and SaaS integration tokens to short-lived OAuth credentials with mTLS or vendor IP/ASN pinning; Reconcile authoritative HR rosters against IdP accounts and group memberships daily to catch out-of-band shadow accounts
- **USG Control Alignment:** NIST SP 800-53 AC-2, SR-6, IA-5; CMMC 2.0 AC.L2-3.1.1, AC.L2-3.1.5; FedRAMP High AC-2, SR-6; CISA Zero Trust Identity

### CHAIN-018: Multi-Cloud Cross-Plane IAM and Workload Credential Pivot (P0)
- **Scopes:** network, customer, usg
- **Related DEF IDs:** DEF-003, DEF-006, DEF-033, DEF-048, DEF-052
- **ATT&CK 20.2:** T1098.003, T1548.005, T1550.001, T1078.004
- **Correlation Join Keys:** session_chain_id, source_principal, federated_subject, target_cloud_account, target_role
- **Why Single-Layer Defenses Miss It:** Single-cloud CSPM tools and provider-specific log monitors analyze AWS, GCP, and Azure in isolation. Chaining a low-privilege delegation primitive in Cloud A into a federated workload trust in Cloud B conceals the initiating actor across planes.
- **Ordered Defender Telemetry Sequence:**
  - Stage 1 (`source_cloud_iam` / `cloud_iam_audit`): Principal invokes cloud delegation primitive (PassRole, actAs, Managed Identity, or role chaining) to elevate locally.
  - Stage 2 (`cross_cloud_federation` / `cloud_sts_audit`): Elevated workload identity exchanges OIDC/federated assertion into a second cloud provider or control plane.
  - Stage 3 (`target_cloud_data` / `cloud_data_audit`): Cross-plane session modifies target IAM policies, reads secrets, or accesses production data outside approved trust paths.
- **Linked Sigma Template(s):** `cloud_multicloud_iam_escalation_and_cross_plane_pivot.yml`
- **Hardening Controls:** Enforce permission boundaries, SCPs, and Organization Policies restricting PassRole, actAs, and cross-cloud trust issuers; Run unified multi-cloud IAM attack-path graph analysis tracking transitive cross-provider role assumptions; Correlate federated STS session tags and workload subjects across AWS, GCP, and Azure in one central SIEM
- **USG Control Alignment:** NIST SP 800-53 AC-5, AC-6, IA-8; CMMC 2.0 AC.L2-3.1.4, AC.L2-3.1.5; FedRAMP High AC-6, IA-8; CISA Zero Trust Identity, Visibility and Analytics

## 6. Complete DEF-to-Sigma Coverage Index (DEF-001 to DEF-061)

| Catalog ID | Title | Scopes | Prio | ATT&CK 20.2 (Legacy Aliases) | Linked Sigma Template(s) |
| --- | --- | --- | --- | --- | --- |
| DEF-001 | Document Open Beacon Privacy Exposure | customer, network | P2 | T1598 | None (policy/telemetry control) |
| DEF-002 | Stealth Browser and Website Tracking Exposure | customer, network | P2 | T1592 | None (policy/telemetry control) |
| DEF-003 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | network, customer, usg | P0 | T1685.002, T1098 (legacy: T1562.008) | `cloud_gcp_iam_and_audit_log_sink_tampering.yml`, `cloud_cross_account_snapshot_and_kms_share.yml`, `cloud_multicloud_iam_escalation_and_cross_plane_pivot.yml`, `audit_class_reconciliation_failure.yml` |
| DEF-004 | Dependency Installation Callback Execution | network, customer | P0 | T1195.002, T1059 | `proc_suspicious_package_postinstall_exec.yml` |
| DEF-005 | Unauthorized GPU Job and Compute Process Interference | network, usg | P1 | T1489, T1496 | None (policy/telemetry control) |
| DEF-006 | Environment File and Cloud Secret Leakage | network, customer, usg | P0 | T1552.001 | `file_dotenv_and_cloud_credential_harvesting.yml` |
| DEF-007 | Browser Credential and Session Cookie Store Exposure | network, usg | P0 | T1555.003, T1539 | `proc_browser_credential_and_cookie_store_access.yml` |
| DEF-008 | SSO Credential Phishing and Authentication Abuse | network, customer, usg | P0 | T1566, T1078 | `idp_helpdesk_mfa_reset_to_privileged_persistence.yml`, `federation_unapproved_trust_delta.yml`, `oauth_new_sensitive_grant_or_device_flow.yml` |
| DEF-009 | Sensitive Shared-Drive and Cloud Storage Exposure | network, customer, usg | P0 | T1530, T1039 | `connector_destination_boundary_change.yml`, `cloud_cross_account_snapshot_and_kms_share.yml` |
| DEF-010 | API Authentication and Access Control Failure | customer, usg | P0 | T1190, T1078 | `edge_response_owner_mismatch.yml`, `async_export_authority_mismatch.yml` |
| DEF-011 | SMB Share Discovery and Bulk Data Access | network, usg | P1 | T1135, T1039 | `net_smb_share_bulk_enumeration_and_access.yml` |
| DEF-012 | Obfuscated Scripting, Native Utility Abuse, and EDR Tampering | network, usg | P0 | T1059.001, T1218, T1685 (legacy: T1562.001) | `proc_obfuscated_powershell_edr_tampering.yml`, `proc_lolbin_unusual_network_execution.yml` |
| DEF-013 | Typosquatted Package and Install Hook Abuse | network, customer | P1 | T1195.002, T1036 | `proc_suspicious_package_postinstall_exec.yml` |
| DEF-014 | Office Document Macro Child Process Execution | network, usg | P0 | T1204.002, T1059.005 | `proc_office_macro_suspicious_child_process.yml` |
| DEF-015 | Security Monitoring Termination and Audit Log Clearing | network, usg | P0 | T1685, T1685.005, T1685.006 (legacy: T1562.001, T1070.001, T1070.002) | `proc_edr_monitoring_termination_and_log_clearing.yml`, `win_event_log_clear_and_monitoring_service_stop.yml`, `audit_class_reconciliation_failure.yml` |
| DEF-016 | Kubernetes Unauthorized Compute and Cryptomining Abuse | network, customer | P1 | T1496, T1610 | `k8s_cryptomining_daemonset_and_pod_anomaly.yml`, `k8s_rbac_escape_and_workload_identity_drift.yml` |
| DEF-017 | Empty, Truncated, or Overwritten Backup Anomalies | network, customer, usg | P0 | T1490, T1485 | `file_backup_truncation_and_deletion_anomaly.yml`, `backup_normalized_size_or_retention_anomaly.yml`, `cloud_cross_account_snapshot_and_kms_share.yml` |
| DEF-018 | Disguised Document and Archive Information Theft | network, usg | P1 | T1204.002, T1036, T1041 | None (policy/telemetry control) |
| DEF-019 | Unauthorized Server and Administrative Service Access | network, usg | P0 | T1021, T1078 | `edge_unattested_admin_session.yml`, `virtualization_unapproved_management_change.yml` |
| DEF-020 | VPN and Proxy Identity Anonymization Risk | network, customer, usg | P2 | T1090 | None (policy/telemetry control) |
| DEF-021 | Authorized Website Vulnerability Management Coverage Gaps | customer | P1 | T1190 | None (policy/telemetry control) |
| DEF-022 | Known Vulnerability Exposure and Patch Governance Gaps | network, customer, usg | P0 | T1190, T1203 | `edge_unattested_admin_session.yml` |
| DEF-023 | Adversary-in-the-Middle Phishing and MFA Fatigue Abuse | network, usg | P0 | T1557, T1621, T1539 | `idp_helpdesk_mfa_reset_to_privileged_persistence.yml`, `oauth_new_sensitive_grant_or_device_flow.yml` |
| DEF-024 | Kerberos Service Ticket Abuse and NTLM Relay Exposure | network, usg | P0 | T1558.003, T1557.001 | `directory_unapproved_key_or_enrollment_change.yml`, `ad_dcsync_directory_replication_and_gpo_drift.yml` |
| DEF-025 | Lateral Movement via SMB, RDP, and WMI | network, usg | P0 | T1021.002, T1021.001, T1047 | `endpoint_unauthorized_rmm_and_lots_tunnel.yml` |
| DEF-026 | Vulnerable Kernel Driver Abuse and EDR Blinding | network, usg | P0 | T1068, T1685 (legacy: T1562) | `virtualization_unapproved_management_change.yml` |
| DEF-027 | Local Secret Store and DPAPI Credential Extraction | network, usg | P0 | T1555, T1003.001 | `ad_dcsync_directory_replication_and_gpo_drift.yml` |
| DEF-028 | Covert DNS and HTTPS Data Exfiltration | network, usg | P1 | T1048, T1041, T1071.004, T1071.001 | None (policy/telemetry control) |
| DEF-029 | Insider Misuse and GPU Cluster Scheduling Abuse | network, usg | P1 | T1078, T1496 | None (policy/telemetry control) |
| DEF-030 | Ransomware Impact and Immutable Backup Sabotage | network, customer, usg | P0 | T1486, T1490 | `file_backup_truncation_and_deletion_anomaly.yml`, `backup_normalized_size_or_retention_anomaly.yml`, `virtualization_unapproved_management_change.yml` |
| DEF-031 | BOLA/IDOR and Cross-Tenant Isolation Failure | customer, usg | P0 | T1190 | `edge_response_owner_mismatch.yml`, `async_export_authority_mismatch.yml` |
| DEF-032 | JWT, OIDC, and Federated SSO Configuration Failure | customer, network, usg | P0 | T1606, T1550.001 | `federation_unapproved_trust_delta.yml`, `oauth_new_sensitive_grant_or_device_flow.yml` |
| DEF-033 | SSRF and Cloud Instance Metadata Service Exposure | customer, network | P0 | T1552.005, T1190 | `async_export_authority_mismatch.yml`, `cloud_multicloud_iam_escalation_and_cross_plane_pivot.yml` |
| DEF-034 | Injection Flaws (SQLi/NoSQLi) and Remote Code Execution Risk | customer | P0 | T1190, T1059 | None (policy/telemetry control) |
| DEF-035 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | customer, network, usg | P0 | T1195.002, T1677 | `proc_suspicious_package_postinstall_exec.yml`, `release_unapproved_builder_identity.yml`, `mlops_unverified_model_and_data_lineage_tampering.yml` |
| DEF-036 | Subdomain Takeover and Dangling DNS Record Exposure | customer | P1 | T1584.001 | `dns_authoritative_zone_or_registrar_takeover.yml` |
| DEF-037 | Automated API Scraping, Enumeration, and Business Logic Abuse | customer | P1 | T1530, T1110 | None (policy/telemetry control) |
| DEF-038 | CUI Boundary Leakage and Data Residency Violations | usg | P0 | T1567, T1537 | `connector_destination_boundary_change.yml`, `cloud_cross_account_snapshot_and_kms_share.yml`, `derived_asset_boundary_mismatch.yml` |
| DEF-039 | Phishing-Resistant MFA Gaps (FIDO2 and PIV Enforcement) | usg, network | P0 | T1078, T1111 | `idp_helpdesk_mfa_reset_to_privileged_persistence.yml` |
| DEF-040 | Non-FIPS Cryptographic Module Configuration and Weak Transport | usg, customer | P0 | T1557 | None (policy/telemetry control) |
| DEF-041 | SIEM Audit Integrity and WORM Log Retention Gaps | usg, network | P0 | T1070, T1685.002 (legacy: T1562.008) | `cloud_gcp_iam_and_audit_log_sink_tampering.yml`, `proc_edr_monitoring_termination_and_log_clearing.yml`, `win_event_log_clear_and_monitoring_service_stop.yml`, `audit_class_reconciliation_failure.yml` |
| DEF-042 | Software Provenance, SBOM Verification, and SLSA Governance Gaps | usg, customer | P1 | T1195.002 | `release_unapproved_builder_identity.yml`, `mlops_unverified_model_and_data_lineage_tampering.yml` |
| DEF-043 | Insufficient Network Microsegmentation and Vendor Access Sprawl | usg, network | P1 | T1199, T1021 | `saas_scim_connector_privileged_mutation.yml` |
| DEF-044 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | usg, customer, network | P0 | T1698, T1699, T1700, T1059, T1567 | `ai_agent_untrusted_durable_write_and_protected_sink.yml`, `mlops_unverified_model_and_data_lineage_tampering.yml` |
| DEF-045 | Unauthorized Mailbox Delegation and External Forwarding Abuse | network, customer, usg | P0 | T1098.002, T1114.003 | `mail_unauthorized_delegation_or_external_forwarding.yml` |
| DEF-046 | Directory Replication Privilege Misuse (DCSync) | network, usg | P0 | T1003.006 | `ad_dcsync_directory_replication_and_gpo_drift.yml` |
| DEF-047 | Group Policy and Endpoint Fleet Policy Drift | network, usg | P0 | T1484.001 | `ad_dcsync_directory_replication_and_gpo_drift.yml` |
| DEF-048 | Orphaned Identities, SCIM Deprovisioning Failure, and Non-Human Identity Sprawl | network, customer, usg | P0 | T1078, T1552, T1098.001 | `saas_scim_connector_privileged_mutation.yml` |
| DEF-049 | Privileged Access Exceptions Without Expiry or Review | network, customer, usg | P1 | T1548.005, T1078.004 | `idp_helpdesk_mfa_reset_to_privileged_persistence.yml` |
| DEF-050 | Unauthorized Signed RMM Tools and Living-off-the-Trusted-Site (LOTS) C2 | network, usg | P0 | T1219, T1102 | `endpoint_unauthorized_rmm_and_lots_tunnel.yml` |
| DEF-051 | Kubernetes RBAC Escalation, Service-Account Token Theft, and Container Escape | network, customer, usg | P0 | T1611, T1552.007, T1098.006 | `k8s_rbac_escape_and_workload_identity_drift.yml` |
| DEF-052 | Multi-Cloud IAM Privilege Escalation Primitives (PassRole, actAs, Managed Identity) | network, customer, usg | P0 | T1098.003, T1548.005, T1078.004 | `cloud_multicloud_iam_escalation_and_cross_plane_pivot.yml` |
| DEF-053 | Malicious or Ownership-Transferred Browser Extensions (In-Browser Session Hijacking) | network, customer, usg | P1 | T1176, T1185 | None (policy/telemetry control) |
| DEF-054 | Modern API Logic Gaps: GraphQL, gRPC, BOPLA, TOCTOU, and Business Event Replay | customer, usg | P0 | T1190, T1530 | `edge_response_owner_mismatch.yml` |
| DEF-055 | Database Snapshot-Independent Bulk Collection and Native Export Abuse | customer, usg | P0 | T1213.006 | `async_export_authority_mismatch.yml` |
| DEF-056 | Cross-Tenant Shared Cache, Search Index, and Vector-DB Isolation Failures | customer, usg | P0 | T1530, T1190 | `edge_response_owner_mismatch.yml` |
| DEF-057 | Secrets and CUI Sprawl in Chat, Ticketing, CI Logs, and Observability Pipelines | network, customer, usg | P0 | T1552.001, T1213 | `derived_asset_boundary_mismatch.yml` |
| DEF-058 | Authoritative DNS Registrar/Zone Takeover, BGP/RPKI Hijacking, and Email Auth Spoofing | network, customer, usg | P0 | T1584.001, T1584.002, T1557 | `dns_authoritative_zone_or_registrar_takeover.yml` |
| DEF-059 | Service-Dependency and Single-Tenant Resource Exhaustion Contention | network, customer, usg | P1 | T1499.003 | None (policy/telemetry control) |
| DEF-060 | Recovery Lockout Despite Intact Backups (Restore Authorization and KMS Key Lockout) | network, customer, usg | P0 | T1490 | `cloud_cross_account_snapshot_and_kms_share.yml`, `virtualization_unapproved_management_change.yml` |
| DEF-061 | Physical, Removable-Media, and Hardware-Interface Interdiction (USB HID, DMA, Evil Maid) | network, usg | P1 | T1200, T1091, T1542 | None (policy/telemetry control) |

## 7. Prioritized Hardening Checklists

### 7.1 Network Hardening Checklist

- **P0 (Immediate):**
  - Enforce FIDO2/PIV phishing-resistant MFA, compliant device attestation, and out-of-band identity proofing for all helpdesk MFA resets and recovery exceptions (`DEF-008`, `DEF-023`, `DEF-039`, `CHAIN-001`).
  - Lock down cloud IAM least privilege, multi-cloud delegation boundaries (PassRole, actAs, Managed Identity), organization public-storage blocks, and cross-account snapshot/KMS policies (`DEF-003`, `DEF-009`, `DEF-052`, `CHAIN-011`, `CHAIN-018`).
  - Deploy real-time WORM SIEM log forwarding with independent event-class reconciliation counters to detect selective pipeline drops even when heartbeats stay green (`DEF-015`, `DEF-041`, `CHAIN-014`).
  - Harden Active Directory Tier-0 paths: disable legacy RC4/NTLM fallback, audit DCSync replication ACLs and GPO drift, remediate AD CS ESC1-ESC8 templates, and monitor `msDS-KeyCredentialLink` (`DEF-024`, `DEF-027`, `DEF-046`, `DEF-047`, `CHAIN-005`).
  - Restrict signed RMM tools and reverse-tunnel utilities via application allowlisting and egress policy; audit mailbox delegation and silent external forwarding rules (`DEF-045`, `DEF-050`).
  - Eliminate static local secret files and secrets/CUI sprawl across chat, ticketing, CI logs, and observability pipelines; disable browser password stores (`DEF-006`, `DEF-007`, `DEF-057`).
  - Block internet Office macros, enforce constrained scripting, enable EDR tamper protection, Secure Boot, HVCI, and vulnerable driver blocklists (`DEF-012`, `DEF-014`, `DEF-026`).
  - Harden edge VPN/firewall appliances, hypervisors (ESXi/vCenter), and BMC/Redfish interfaces on isolated management networks with measured-boot attestation and KEV patch SLAs (`DEF-019`, `DEF-022`, `CHAIN-006`, `CHAIN-007`).
  - Maintain immutable WORM backups in an isolated identity plane AND protect backup restore-role IAM and KMS key deletion/lockout controls (`DEF-017`, `DEF-030`, `DEF-060`).
  - Lock down authoritative DNS/registrar locks (DNSSEC, CAA, SPF/DKIM/DMARC, RPKI), SCIM connector privilege scoping, Kubernetes RBAC/workload-identity bindings, CI/CD OIDC builder verification, and AI tool taint/egress gates (`DEF-004`, `DEF-032`, `DEF-033`, `DEF-035`, `DEF-044`, `DEF-048`, `DEF-051`, `DEF-058`, `CHAIN-002`, `CHAIN-003`, `CHAIN-004`, `CHAIN-008`, `CHAIN-012`, `CHAIN-013`, `CHAIN-015`, `CHAIN-017`).
- **P1 (Short Term):**
  - Enforce SMB share least privilege, east-west microsegmentation with mTLS, time-bound JIT vendor access, and expiring privileged-access exceptions (`DEF-011`, `DEF-043`, `DEF-049`).
  - Enforce browser extension allowlists, GPU scheduler cgroup isolation and quotas, Kubernetes signed-image admission, and curated internal package proxies (`DEF-005`, `DEF-013`, `DEF-016`, `DEF-029`, `DEF-053`).
  - Force sensitive subnets through protective DNS, egress proxies, content-aware DLP, and physical/USB/DMA hardware protections (`DEF-018`, `DEF-028`, `DEF-061`).
- **P2 (Hygiene):**
  - Block automatic remote content in document viewers, apply managed browser tracking protections, and use risk-based device attestation rather than blanket VPN IP blocks (`DEF-001`, `DEF-002`, `DEF-020`).

### 7.2 Customer SaaS Hardening Checklist

- **P0 (Immediate):**
  - Enforce deny-by-default API authentication, server-derived tenant ID scoping, database row-level security, GraphQL/gRPC depth and field allowlists, and idempotency-key replay protection (`DEF-010`, `DEF-031`, `DEF-054`).
  - Enforce tenant-keyed edge/origin caching, strict HTTP framing alignment, response-owner verification, and tenant-namespaced search/vector-DB indexes with per-tenant KMS contexts (`DEF-056`, `CHAIN-009`).
  - Re-verify delegated support grants, grant expiry, and object-to-recipient tenant alignment inside asynchronous export workers and database native bulk-export paths (`DEF-055`, `CHAIN-010`).
  - Pin asymmetric JWT algorithms, enforce exact OIDC redirects with PKCE, lock federation trust modifications, and restrict OAuth device-code/delegated grants and SaaS webhook destinations (`DEF-008`, `DEF-032`, `DEF-045`, `CHAIN-001`, `CHAIN-002`, `CHAIN-003`, `CHAIN-004`).
  - Enforce parameterized queries, non-root read-only containers, IMDSv2, SSRF egress allowlists, Kubernetes workload-identity binding policies, and multi-cloud IAM attack-path controls (`DEF-033`, `DEF-034`, `DEF-051`, `DEF-052`, `CHAIN-012`, `CHAIN-018`).
  - Harden cloud IAM/storage public-access blocks, cross-account snapshot/KMS sharing, secrets/CUI sprawl in logs/chat/tickets, authoritative DNS/registrar locks, CISA KEV patching, and immutable WORM backups with restore-authorization separation (`DEF-003`, `DEF-006`, `DEF-009`, `DEF-017`, `DEF-022`, `DEF-030`, `DEF-057`, `DEF-058`, `DEF-060`, `CHAIN-011`).
  - Secure CI/CD with ephemeral runners, constrained OIDC branch/workflow trust, verified SLSA builder provenance, disabled install hooks, and safe ML model serialization plus holdout-slice gates (`DEF-004`, `DEF-035`, `DEF-044`, `CHAIN-008`, `CHAIN-013`, `CHAIN-015`).
  - Enforce TLS 1.2+ with FIPS 140-3 validated crypto modules where required, SCIM connector scoping/reconciliation, and independent telemetry event-class reconciliation (`DEF-040`, `DEF-048`, `CHAIN-014`, `CHAIN-016`, `CHAIN-017`).
- **P1 (Short Term):**
  - Maintain an authoritative web asset inventory, defensive HTTP headers, IaC DNS lifecycle cleanup, per-tenant resource quotas/bulkheads, and browser extension governance (`DEF-021`, `DEF-036`, `DEF-037`, `DEF-049`, `DEF-053`, `DEF-059`).
  - Enforce curated internal package mirrors, K8s admission policies, and CI SBOM/SLSA provenance verification (`DEF-013`, `DEF-016`, `DEF-042`).
- **P2 (Hygiene):**
  - Enforce strict CSP/SRI against unapproved client scripts, sanitize external document links, and evaluate VPN/proxy traffic with behavioral fraud signals (`DEF-001`, `DEF-002`, `DEF-020`).

### 7.3 USG and High-Assurance Hardening Checklist

- **P0 (Immediate):**
  - Enforce CUI enclave boundaries, cloud region residency constraints, mandatory CUI markings, egress DLP, and inherited-marking enforcement across all derivative artifacts (search indexes, traces, previews, support bundles, and observability tiers) (`DEF-009`, `DEF-038`, `DEF-057`, `CHAIN-016`).
  - Mandate PIV smartcards or FIDO2 hardware keys with zero fallback to SMS/voice/push OTP and require independent out-of-band proofing for all helpdesk recovery workflows (`DEF-008`, `DEF-023`, `DEF-039`, `CHAIN-001`).
  - Operate OS, transport, and application cryptography using FIPS 140-3 validated modules in approved modes only (`DEF-040`).
  - Enforce compliance-mode WORM log retention in isolated audit accounts with continuous SIEM event-class reconciliation counters and tamper-protected EDR (`DEF-003`, `DEF-012`, `DEF-015`, `DEF-026`, `DEF-041`, `CHAIN-014`).
  - Enforce strict cross-tenant isolation across APIs, shared caches, vector databases, bulk DB exports, and async support workers (`DEF-010`, `DEF-031`, `DEF-054`, `DEF-055`, `DEF-056`, `CHAIN-009`, `CHAIN-010`).
  - Enforce federation trust locks, OAuth/SaaS webhook allowlists, SCIM deprovisioning reconciliation, Tier-0 AD/AD CS/GPO/DCSync hardening, RMM allowlisting, edge/hypervisor/BMC out-of-band isolation, multi-cloud/K8s workload-identity binding controls, authoritative DNS/RPKI locks, SLSA builder-identity enforcement, immutable backups with KMS key lockout protection, and AI/MLOps taint and lineage gates (`DEF-006`, `DEF-007`, `DEF-014`, `DEF-017`, `DEF-019`, `DEF-022`, `DEF-024`, `DEF-025`, `DEF-027`, `DEF-030`, `DEF-032`, `DEF-035`, `DEF-044`, `DEF-045`, `DEF-046`, `DEF-047`, `DEF-048`, `DEF-050`, `DEF-051`, `DEF-052`, `DEF-058`, `DEF-060`, `CHAIN-002` through `CHAIN-008`, `CHAIN-011` through `CHAIN-013`, `CHAIN-015`, `CHAIN-017`, `CHAIN-018`).
- **P1 (Short Term):**
  - Require SPDX/CycloneDX SBOMs and verified SLSA provenance before production deployment, plus expiring privileged-access exceptions and browser extension allowlists (`DEF-042`, `DEF-049`, `DEF-053`).
  - Enforce mTLS microsegmentation, JIT vendor access, protective DNS/egress allowlists, SMB signing, GPU scheduler quotas, per-tenant resource bulkheads, content-aware DLP, and physical/USB/DMA hardware protections (`DEF-005`, `DEF-011`, `DEF-018`, `DEF-028`, `DEF-029`, `DEF-043`, `DEF-059`, `DEF-061`).
- **P2 (Hygiene):**
  - Gate remote access on managed device certificates and PIV/FIDO2 assurance rather than static IP assumptions (`DEF-020`).

## 8. Validation and Evidence Requirements

Defensive validation must be non-destructive, explicitly authorized, and matched to the exact claim being verified:

- **Identity, Federation, and Access (`DEF-008`, `DEF-010`, `DEF-023`, `DEF-031`, `DEF-032`, `DEF-039`, `DEF-048`, `CHAIN-001` through `CHAIN-003`, `CHAIN-017`):** Collect IdP conditional-access policy exports, authentication-method assurance reports, ITSM recovery proofing audits, SCIM reconciliation diffs, and staging integration tests proving HTTP 401/403 enforcement and cross-tenant isolation. Do not rely on passive HTTP header files to prove authentication or tenant isolation.
- **Cloud, Multi-Cloud, Kubernetes, and Telemetry Integrity (`DEF-003`, `DEF-006`, `DEF-009`, `DEF-015`, `DEF-041`, `DEF-051`, `DEF-052`, `CHAIN-011`, `CHAIN-012`, `CHAIN-014`, `CHAIN-018`):** Capture read-only cloud IAM/sink exports (`gcp-plan`), local `hygiene-scan` JSON reports, SIEM source-vs-archive event-class reconciliation reports, and WORM retention lock status. Remember that POSIX file mode outputs do not replace Windows NTFS ACL audits.
- **Tenant Continuity and CUI Boundaries (`DEF-038`, `DEF-054` through `DEF-057`, `CHAIN-004`, `CHAIN-009`, `CHAIN-010`, `CHAIN-016`):** Verify cache tenant-key isolation, worker grant-expiry enforcement, database row-level security, and inherited classification-label preservation across derived indexes, traces, and support bundles.
- **Recovery and Resilience (`DEF-017`, `DEF-030`, `DEF-060`):** Pair automated snapshot size checks with scheduled clean-room restore drills verifying KMS key availability, isolated restore-role authorization, checksum integrity, and RTO/RPO adherence. File size checks alone do not prove recoverability.
- **Cryptography, Provenance, and AI/MLOps (`DEF-035`, `DEF-040`, `DEF-042`, `DEF-044`, `CHAIN-008`, `CHAIN-013`, `CHAIN-015`):** Retain host FIPS-mode kernel/runtime verification outputs, CMVP certificate references, CI workflow commit-SHA and OIDC trust-policy audits, signed SBOM/SLSA verification logs, safe model serialization checks, and AI tool taint/approval audit trails.
- **Detection Engineering and Offline Correlation:** Before enabling any of the 35 `rules/sigma/*.yml` templates in production, document the target log source, confirm schema field mappings, run offline replay validation with synthetic positive/negative events, and test `python3 -m defensive_suite correlate` against exported multi-plane event streams (confirming missing telemetry reports `unknown`, never `clean`).

## 9. Authoritative Standards and Public References

- MITRE ATT&CK Enterprise Matrix (v20.2): https://attack.mitre.org/
- NIST SP 800-53 Rev. 5 (Security and Privacy Controls): https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
- NIST SP 800-171 (Protecting CUI in Nonfederal Systems): https://csrc.nist.gov/publications/detail/sp/800-171/rev-2/final
- NIST SP 800-63-3 (Digital Identity Guidelines): https://pages.nist.gov/800-63-3/
- NIST Cryptographic Module Validation Program (FIPS 140-3): https://csrc.nist.gov/projects/cryptographic-module-validation-program
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework
- CISA Zero Trust Maturity Model: https://www.cisa.gov/zero-trust-maturity-model
- CISA Known Exploited Vulnerabilities (KEV) Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CISA Phishing-Resistant MFA Guidance: https://www.cisa.gov/resources-tools/resources/phishing-resistant-mfa
- CISA StopRansomware Guide: https://www.cisa.gov/stopransomware
- CISA Software Bill of Materials (SBOM): https://www.cisa.gov/sbom
- OWASP Top 10 / API Security / CI-CD / LLM Top 10: https://owasp.org/ and https://genai.owasp.org/llm-top-10/
- SLSA Supply-Chain Levels for Software Artifacts: https://slsa.dev/
- Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- Google Cloud Audit Logs Documentation: https://cloud.google.com/logging/docs/audit

*Notice: These references and illustrative mappings support engineering prioritization only and do not constitute formal legal, regulatory, or compliance certification.*
