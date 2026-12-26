# ARTEX Defensive Threat Matrix and Hardening Guide

**Catalog Version:** 1 (`defensive_suite/catalog/defensive_ttp_matrix.json`)
**Last Updated:** 2026-12-25
**Coverage:** 44 defensive threat entries (22 core baseline entries plus 22 extended enterprise/cloud/USG scenarios) across Network (35 entries), Customer SaaS (25 entries), and USG (34 entries) scopes.

## 1. Overview

This guide accompanies the ARTEX defensive threat catalog (`defensive_suite/catalog/defensive_ttp_matrix.json`). It organizes high-impact threats, detection telemetry, preventive controls, safe validation procedures, and illustrative framework alignments across three operational scopes:

- **Network (`network`):** Corporate endpoints, identity infrastructure, internal file shares, compute/GPU clusters, Kubernetes workloads, cloud control planes, and backup recovery.
- **Customer SaaS (`customer`):** Multi-tenant web and API surfaces, authentication federation, CI/CD build pipelines, web privacy hygiene, and external asset lifecycle.
- **USG (`usg`):** High-assurance and regulated environments handling Controlled Unclassified Information (CUI), phishing-resistant MFA, FIPS 140-3 validated cryptography, WORM audit logging, provenance verification, and AI tool isolation.

## 2. Safety, Scope, and Limitations

Use this catalog and the companion CLI strictly for authorized defensive engineering, posture auditing, and hardening on systems you own or have explicit written authorization to assess.

- **Defensive-Only Scope:** This guide contains no exploit code, attack payloads, phishing kits, credential harvesting tools, destructive commands, or cryptanalysis. Cryptographic guidance covers configuration of FIPS 140-3 validated modules in approved modes only.
- **No Compliance or Certification Guarantee:** Mappings to NIST SP 800-53 Rev. 5, CMMC 2.0, FedRAMP High, and the CISA Zero Trust Maturity Model are conservative, illustrative alignments only. They do not establish compliance, certification, or Authority to Operate (ATO). CMMC assessment levels differ by contract, and each system's tailored System Security Plan (SSP) baseline governs.
- **Approximate Framework Mappings:** MITRE ATT&CK technique and subtechnique IDs provide high-level behavioral framing and do not map 1:1 to every application logic flaw, privacy exposure, AI risk, or cryptographic module rule. Mappings for BOLA/IDOR (`DEF-031`), SSRF (`DEF-033`), LLM prompt injection (`DEF-044`), document/web privacy tracking (`DEF-001`, `DEF-002`), web hygiene (`DEF-021`), dangling DNS (`DEF-036`), API scraping (`DEF-037`), and FIPS 140-3 validation (`DEF-040`) are explicitly approximate.
- **Passive HTTP Headers Limitation:** Reviewing exported HTTP response headers verifies header presence only; it cannot prove backend authentication enforcement, session integrity, or cross-tenant isolation.
- **File Permissions Limitation:** Local POSIX file mode checks do not evaluate effective Windows NTFS ACLs, inheritance masks, or share-level permissions.
- **Backup Size Limitation:** Comparing backup archive byte sizes against an explicit baseline flags empty or unusually small candidates, but cannot confirm truncation; it is not restore verification and does not confirm recoverability.
- **Read-Only GCP Audit Limitation:** Running `gcp-plan` with `--execute --authorized` performs read-only cloud API calls that can still consume project API quotas and rely on existing local SDK credentials and credential caches.
- **Experimental Sigma Rules:** All 13 linked `rules/sigma/*.yml` files are experimental detection templates. They require validated telemetry pipelines, field-name normalization, and environment tuning before operational alerting, and they are not deployed automatically.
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

# Query the threat catalog by scope and MITRE ATT&CK technique
python3 -m defensive_suite threats --scope network --mitre T1552 --format md
python3 -m defensive_suite threats --scope customer --format json
python3 -m defensive_suite threats --scope usg --format md
python3 -m defensive_suite threats --scope all --format json

# Verify catalog schema, IDs, coverage, and referenced rule files
python3 -m defensive_suite self-check
```

## 4. Scoped Threat Matrices

Entries can apply to multiple scopes and appear in each applicable matrix below.

### 4.1 Network Scope Matrix (35 Entries)

| ID | Prio | Threat Title | ATT&CK | Key Detection Telemetry | Key Preventive Controls |
| --- | --- | --- | --- | --- | --- |
| DEF-001 | P2 | Document Open Beacon Privacy Exposure | T1598 | Outbound DNS/proxy logs; mail link alerts | Block remote content in viewers; strip external links |
| DEF-002 | P2 | Stealth Browser and Website Tracking Exposure | T1592 | CSP violation logs; script inventory diffs | Strict CSP/SRI; managed browser tracking protection |
| DEF-003 | P0 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | T1562.008, T1098 | Control-plane IAM/sink audit logs; asset drift | Least-privilege IAM; centralized immutable audit logs |
| DEF-004 | P0 | Dependency Installation Callback Execution | T1195.002, T1059 | Package-manager child process logs; build egress | Disable install scripts; pin digests and limit egress |
| DEF-005 | P1 | Unauthorized GPU Job and Compute Process Interference | T1489, T1496 | GPU scheduler audit logs; host GPU telemetry | Per-user cgroup/scheduler isolation; restrict signals |
| DEF-006 | P0 | Environment File and Cloud Secret Leakage | T1552.001 | Secret file access telemetry; repo secret scans | Short-lived workload federation; pre-commit scanning |
| DEF-007 | P0 | Browser Credential and Session Cookie Store Exposure | T1555.003, T1539 | Non-browser profile file reads; IdP session anomalies | Disable browser password store; device-bound tokens |
| DEF-008 | P0 | SSO Credential Phishing and Authentication Abuse | T1566, T1078 | IdP risk/geo alerts; lookalike domain DNS logs | Phishing-resistant FIDO2/PIV; compliant device policy |
| DEF-009 | P0 | Sensitive Shared-Drive and Cloud Storage Exposure | T1530, T1039 | Bucket policy change logs; external share DLP | Org public-access block; classification and reviews |
| DEF-011 | P1 | SMB Share Discovery and Bulk Data Access | T1135, T1039 | SMB share access logs; east-west flow volume | Enforce SMB signing/encryption; restrict share ACLs |
| DEF-012 | P0 | Obfuscated Scripting, Native Utility Abuse, and EDR Tampering | T1059.001, T1218, T1562.001 | Script block logs; EDR tamper alerts | Constrained/signed scripts; EDR tamper protection |
| DEF-013 | P1 | Typosquatted Package and Install Hook Abuse | T1195.002, T1036 | Registry proxy new-package logs; install alerts | Curated internal artifact proxy; namespace reservation |
| DEF-014 | P0 | Office Document Macro Child Process Execution | T1204.002, T1059.005 | Office child-process telemetry; mail attachment logs | Block internet macros; office child-process ASR rules |
| DEF-015 | P0 | Security Monitoring Termination and Audit Log Clearing | T1562.001, T1070.001, T1070.002 | SIEM missing-host heartbeats; service-stop logs | Real-time WORM SIEM forwarding; tamper protection |
| DEF-016 | P1 | Kubernetes Unauthorized Compute and Cryptomining Abuse | T1496, T1610 | K8s API pod/DaemonSet logs; cluster CPU/GPU spikes | Signed image admission; Pod Security Standards/quotas |
| DEF-017 | P0 | Empty, Truncated, or Overwritten Backup Anomalies | T1490, T1485 | Backup size delta/checksum logs; retention audits | Immutable WORM vaults; automated restore verification |
| DEF-018 | P1 | Disguised Document and Archive Information Theft | T1204.002, T1036, T1041 | DLP file-type mismatch logs; bulk archive alerts | Content-aware DLP; restrict removable media/uploads |
| DEF-019 | P0 | Unauthorized Server and Administrative Service Access | T1021, T1078 | Bastion/SSH auth logs; exposed port alerts | Zero-trust admin access; short-lived SSH certs + MFA |
| DEF-020 | P2 | VPN and Proxy Identity Anonymization Risk | T1090 | IdP device-posture sign-in logs; fraud analytics | Device certificates + strong MFA; risk-based step-up |
| DEF-022 | P0 | Known Vulnerability Exposure and Patch Governance Gaps | T1190, T1203 | Authenticated vuln scans; CISA KEV tracking | Risk-based KEV patch SLAs; automated image rebuilds |
| DEF-023 | P0 | Adversary-in-the-Middle Phishing and MFA Fatigue Abuse | T1557, T1621, T1539 | Repeated MFA push denials; session origin mismatch | Domain-bound FIDO2/PIV; number matching and rate limits |
| DEF-024 | P0 | Kerberos Service Ticket Abuse and NTLM Relay Exposure | T1558.003, T1557.001 | Bulk service ticket/RC4 logs; NTLM fallback events | gMSA with AES-only Kerberos; SMB/LDAP signing + EPA |
| DEF-025 | P0 | Lateral Movement via SMB, RDP, and WMI | T1021.002, T1021.001, T1047 | Peer-to-peer remote logons; remote WMI execution | Host firewalls blocking peer admin; tiered admin/LAPS |
| DEF-026 | P0 | Vulnerable Kernel Driver Abuse and EDR Blinding | T1068, T1562 | Kernel driver load telemetry; EDR health gaps | Vulnerable driver blocklists; Secure Boot/HVCI |
| DEF-027 | P0 | Local Secret Store and DPAPI Credential Extraction | T1555, T1003.001 | Credential vault/LSASS access alerts; key export logs | Hardware credential isolation/PPL; no admin on clients |
| DEF-028 | P1 | Covert DNS and HTTPS Data Exfiltration | T1048, T1041, T1071.004, T1071.001 | Protective DNS entropy logs; egress upload ratios | Forced internal DNS/proxy; strict server egress lists |
| DEF-029 | P1 | Insider Misuse and GPU Cluster Scheduling Abuse | T1078, T1496 | Scheduler GPU-hour accounting; unscheduled job diff | Hard GPU quotas and RBAC queues; disable direct SSH |
| DEF-030 | P0 | Ransomware Impact and Immutable Backup Sabotage | T1486, T1490 | Mass file-change EDR alerts; vault lock changes | Offline/WORM backups; isolated backup identity plane |
| DEF-032 | P0 | JWT, OIDC, and Federated SSO Configuration Failure | T1606, T1550.001 | Invalid JWT/issuer logs; SSO trust metadata audits | Pin asymmetric JWT algs; exact OIDC redirect + PKCE |
| DEF-033 | P0 | SSRF and Cloud Instance Metadata Service Exposure | T1552.005, T1190 | Out-of-instance token use; link-local egress logs | Enforce IMDSv2/headers; block private/link-local IPs |
| DEF-035 | P0 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | T1195.002 | CI workflow/secret audits; runner egress/process logs | Ephemeral runners with OIDC; SHA-pinned CI actions |
| DEF-039 | P0 | Phishing-Resistant MFA Gaps (FIDO2 and PIV Enforcement) | T1078, T1111 | IdP auth-assurance logs; weak MFA enrollment alerts | Mandate PIV or FIDO2; disable SMS/voice/email fallback |
| DEF-041 | P0 | SIEM Audit Integrity and WORM Log Retention Gaps | T1070, T1562.008 | Retention-lock alerts; SIEM sink/role audit logs | Compliance-mode WORM log archives; separated SIEM RBAC |
| DEF-043 | P1 | Insufficient Network Microsegmentation and Vendor Access Sprawl | T1199, T1021 | East-west policy denials; vendor session audits | Zero-trust mTLS microsegmentation; JIT vendor access |
| DEF-044 | P0 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | T1059, T1567 | AI tool-call audit logs; egress DLP policy alerts | Least-privilege tool scoping; approval gates + allowlists |

### 4.2 Customer SaaS Scope Matrix (25 Entries)

| ID | Prio | Threat Title | ATT&CK | Key Detection Telemetry | Key Preventive Controls |
| --- | --- | --- | --- | --- | --- |
| DEF-001 | P2 | Document Open Beacon Privacy Exposure | T1598 | Outbound DNS/proxy logs; mail link alerts | Block remote content; sanitize outbound/shared docs |
| DEF-002 | P2 | Stealth Browser and Website Tracking Exposure | T1592 | CSP violation telemetry; third-party script diffs | Strict CSP/SRI; approved third-party script governance |
| DEF-003 | P0 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | T1562.008, T1098 | Control-plane IAM/sink audit logs; asset drift | Least-privilege IAM; centralized immutable audit logs |
| DEF-004 | P0 | Dependency Installation Callback Execution | T1195.002, T1059 | Package-manager child process logs; build egress | Disable install scripts; pin digests and limit egress |
| DEF-006 | P0 | Environment File and Cloud Secret Leakage | T1552.001 | Secret file access telemetry; repo secret scans | Workload identity federation; pre-commit scanning |
| DEF-008 | P0 | SSO Credential Phishing and Authentication Abuse | T1566, T1078 | IdP risk/geo alerts; lookalike domain DNS logs | Phishing-resistant FIDO2/PIV; conditional access |
| DEF-009 | P0 | Sensitive Shared-Drive and Cloud Storage Exposure | T1530, T1039 | Bucket policy change logs; external share DLP | Org public-access block; tenant storage isolation |
| DEF-010 | P0 | API Authentication and Access Control Failure | T1190, T1078 | API gateway 401/403 logs; anomalous token usage | Deny-by-default API gateway auth; scoped rotated keys |
| DEF-013 | P1 | Typosquatted Package and Install Hook Abuse | T1195.002, T1036 | Registry proxy new-package logs; install alerts | Curated internal artifact proxy; lockfile PR reviews |
| DEF-016 | P1 | Kubernetes Unauthorized Compute and Cryptomining Abuse | T1496, T1610 | K8s API pod/DaemonSet logs; cluster CPU/GPU spikes | Signed image admission; Pod Security Standards/quotas |
| DEF-017 | P0 | Empty, Truncated, or Overwritten Backup Anomalies | T1490, T1485 | Backup size delta/checksum logs; retention audits | Immutable WORM vaults; periodic restore drills |
| DEF-020 | P2 | VPN and Proxy Identity Anonymization Risk | T1090 | IdP device-posture logs; SaaS fraud analytics | Risk-based step-up auth; avoid blanket privacy blocks |
| DEF-021 | P1 | Authorized Website Vulnerability Management Coverage Gaps | T1190 | External asset/TLS inventory; header drift checks | Authoritative web registry; TLS and security headers |
| DEF-022 | P0 | Known Vulnerability Exposure and Patch Governance Gaps | T1190, T1203 | Authenticated vuln scans; CISA KEV tracking | Risk-based KEV patch SLAs; automated image rebuilds |
| DEF-030 | P0 | Ransomware Impact and Immutable Backup Sabotage | T1486, T1490 | Mass file-change EDR alerts; vault lock changes | Offline/WORM backups; isolated backup admin accounts |
| DEF-031 | P0 | BOLA/IDOR and Cross-Tenant Isolation Failure | T1190 | Cross-tenant authz denials; DB row-access audits | Service + DB row-level tenant scoping from server claims |
| DEF-032 | P0 | JWT, OIDC, and Federated SSO Configuration Failure | T1606, T1550.001 | Invalid JWT/issuer logs; SSO trust metadata audits | Pin asymmetric JWT algs; exact OIDC redirect + PKCE |
| DEF-033 | P0 | SSRF and Cloud Instance Metadata Service Exposure | T1552.005, T1190 | Out-of-instance token use; link-local egress logs | Enforce IMDSv2/headers; block private/link-local IPs |
| DEF-034 | P0 | Injection Flaws (SQLi/NoSQLi) and Remote Code Execution Risk | T1190, T1059 | WAF/app query error spikes; unexpected app shells | Parameterized queries; non-root read-only containers |
| DEF-035 | P0 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | T1195.002 | CI workflow/secret audits; runner egress/process logs | Ephemeral runners with OIDC; SHA-pinned CI actions |
| DEF-036 | P1 | Subdomain Takeover and Dangling DNS Record Exposure | T1584.001 | DNS CNAME audits; certificate transparency alerts | Delete DNS before teardown; IaC-managed DNS drift checks |
| DEF-037 | P1 | Automated API Scraping, Enumeration, and Business Logic Abuse | T1530, T1110 | API rate-limit/pagination logs; bot telemetry | Per-tenant quotas/rate limits; opaque non-sequential IDs |
| DEF-040 | P0 | Non-FIPS Cryptographic Module Configuration and Weak Transport | T1557 | FIPS mode config telemetry; TLS cipher audit logs | FIPS 140-3 validated modules in approved modes; TLS 1.2+ |
| DEF-042 | P1 | Software Provenance, SBOM Verification, and SLSA Governance Gaps | T1195.002 | Admission logs for unsigned releases; SBOM alerts | Generate CI SBOMs + SLSA provenance; verify signatures |
| DEF-044 | P0 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | T1059, T1567 | AI tool-call audit logs; egress DLP policy alerts | Least-privilege tool scoping; tenant isolation + allowlists |

### 4.3 USG and High-Assurance Scope Matrix (34 Entries)

| ID | Prio | Threat Title | ATT&CK | Key Detection Telemetry | Key Preventive Controls |
| --- | --- | --- | --- | --- | --- |
| DEF-003 | P0 | Cloud Audit Posture, IAM, Asset, and Log Visibility Gaps | T1562.008, T1098 | Control-plane IAM/sink audit logs; asset drift | Least-privilege IAM; centralized immutable audit logs |
| DEF-005 | P1 | Unauthorized GPU Job and Compute Process Interference | T1489, T1496 | GPU scheduler audit logs; host GPU telemetry | Per-user cgroup/scheduler isolation; restrict signals |
| DEF-006 | P0 | Environment File and Cloud Secret Leakage | T1552.001 | Secret file access telemetry; repo secret scans | Short-lived workload federation; pre-commit scanning |
| DEF-007 | P0 | Browser Credential and Session Cookie Store Exposure | T1555.003, T1539 | Non-browser profile file reads; IdP session anomalies | Disable browser password store; device-bound tokens |
| DEF-008 | P0 | SSO Credential Phishing and Authentication Abuse | T1566, T1078 | IdP risk/geo alerts; lookalike domain DNS logs | Phishing-resistant FIDO2/PIV; compliant device policy |
| DEF-009 | P0 | Sensitive Shared-Drive and Cloud Storage Exposure | T1530, T1039 | Bucket policy change logs; external share DLP | Org public-access block; CUI labeling and reviews |
| DEF-010 | P0 | API Authentication and Access Control Failure | T1190, T1078 | API gateway 401/403 logs; anomalous token usage | Deny-by-default API gateway auth; scoped rotated keys |
| DEF-011 | P1 | SMB Share Discovery and Bulk Data Access | T1135, T1039 | SMB share access logs; east-west flow volume | Enforce SMB signing/encryption; restrict share ACLs |
| DEF-012 | P0 | Obfuscated Scripting, Native Utility Abuse, and EDR Tampering | T1059.001, T1218, T1562.001 | Script block logs; EDR tamper alerts | Constrained/signed scripts; EDR tamper protection |
| DEF-014 | P0 | Office Document Macro Child Process Execution | T1204.002, T1059.005 | Office child-process telemetry; mail attachment logs | Block internet macros; office child-process ASR rules |
| DEF-015 | P0 | Security Monitoring Termination and Audit Log Clearing | T1562.001, T1070.001, T1070.002 | SIEM missing-host heartbeats; service-stop logs | Real-time WORM SIEM forwarding; tamper protection |
| DEF-017 | P0 | Empty, Truncated, or Overwritten Backup Anomalies | T1490, T1485 | Backup size delta/checksum logs; retention audits | Immutable WORM vaults; automated restore verification |
| DEF-018 | P1 | Disguised Document and Archive Information Theft | T1204.002, T1036, T1041 | DLP file-type mismatch logs; bulk archive alerts | Content-aware DLP; restrict removable media/uploads |
| DEF-019 | P0 | Unauthorized Server and Administrative Service Access | T1021, T1078 | Bastion/SSH auth logs; exposed port alerts | Zero-trust admin access; short-lived SSH certs + MFA |
| DEF-020 | P2 | VPN and Proxy Identity Anonymization Risk | T1090 | IdP device-posture sign-in logs; fraud analytics | Managed device certificates + PIV/FIDO2 enforcement |
| DEF-022 | P0 | Known Vulnerability Exposure and Patch Governance Gaps | T1190, T1203 | Authenticated vuln scans; CISA KEV tracking | Risk-based KEV patch SLAs; automated image rebuilds |
| DEF-023 | P0 | Adversary-in-the-Middle Phishing and MFA Fatigue Abuse | T1557, T1621, T1539 | Repeated MFA push denials; session origin mismatch | Domain-bound FIDO2/PIV; eliminate legacy push MFA |
| DEF-024 | P0 | Kerberos Service Ticket Abuse and NTLM Relay Exposure | T1558.003, T1557.001 | Bulk service ticket/RC4 logs; NTLM fallback events | gMSA with AES-only Kerberos; SMB/LDAP signing + EPA |
| DEF-025 | P0 | Lateral Movement via SMB, RDP, and WMI | T1021.002, T1021.001, T1047 | Peer-to-peer remote logons; remote WMI execution | Host firewalls blocking peer admin; tiered admin/LAPS |
| DEF-026 | P0 | Vulnerable Kernel Driver Abuse and EDR Blinding | T1068, T1562 | Kernel driver load telemetry; EDR health gaps | Vulnerable driver blocklists; Secure Boot/HVCI |
| DEF-027 | P0 | Local Secret Store and DPAPI Credential Extraction | T1555, T1003.001 | Credential vault/LSASS access alerts; key export logs | Hardware credential isolation/PPL; no admin on clients |
| DEF-028 | P1 | Covert DNS and HTTPS Data Exfiltration | T1048, T1041, T1071.004, T1071.001 | Protective DNS entropy logs; egress upload ratios | Forced internal DNS/proxy; strict enclave egress lists |
| DEF-029 | P1 | Insider Misuse and GPU Cluster Scheduling Abuse | T1078, T1496 | Scheduler GPU-hour accounting; unscheduled job diff | Hard GPU quotas and RBAC queues; disable direct SSH |
| DEF-030 | P0 | Ransomware Impact and Immutable Backup Sabotage | T1486, T1490 | Mass file-change EDR alerts; vault lock changes | Offline/WORM backups; isolated backup identity plane |
| DEF-031 | P0 | BOLA/IDOR and Cross-Tenant Isolation Failure | T1190 | Cross-tenant authz denials; DB row-access audits | Service + DB row-level tenant scoping from server claims |
| DEF-032 | P0 | JWT, OIDC, and Federated SSO Configuration Failure | T1606, T1550.001 | Invalid JWT/issuer logs; SSO trust metadata audits | Pin asymmetric JWT algs; exact OIDC redirect + PKCE |
| DEF-035 | P0 | CI/CD Poisoned Build Runners and Dependency Supply Chain Compromise | T1195.002 | CI workflow/secret audits; runner egress/process logs | Ephemeral runners with OIDC; SHA-pinned CI actions |
| DEF-038 | P0 | CUI Boundary Leakage and Data Residency Violations | T1567, T1537 | Org-policy region alerts; CUI boundary DLP logs | Cloud region locks; enclave isolation and CUI DLP |
| DEF-039 | P0 | Phishing-Resistant MFA Gaps (FIDO2 and PIV Enforcement) | T1078, T1111 | IdP auth-assurance logs; weak MFA enrollment alerts | Mandate PIV or FIDO2; disable SMS/voice/email fallback |
| DEF-040 | P0 | Non-FIPS Cryptographic Module Configuration and Weak Transport | T1557 | FIPS mode config telemetry; TLS cipher audit logs | FIPS 140-3 validated modules in approved modes; TLS 1.2+ |
| DEF-041 | P0 | SIEM Audit Integrity and WORM Log Retention Gaps | T1070, T1562.008 | Retention-lock alerts; SIEM sink/role audit logs | Compliance-mode WORM log archives; separated SIEM RBAC |
| DEF-042 | P1 | Software Provenance, SBOM Verification, and SLSA Governance Gaps | T1195.002 | Admission logs for unsigned releases; SBOM alerts | Generate CI SBOMs + SLSA provenance; verify signatures |
| DEF-043 | P1 | Insufficient Network Microsegmentation and Vendor Access Sprawl | T1199, T1021 | East-west policy denials; vendor session audits | Zero-trust mTLS microsegmentation; JIT vendor access |
| DEF-044 | P0 | AI Prompt Injection and Unauthorized Tool Data Exfiltration | T1059, T1567 | AI tool-call audit logs; egress DLP policy alerts | Least-privilege tool scoping; approval gates + allowlists |

## 5. Core Baseline Defensive Coverage Summary (DEF-001 to DEF-022)

Each core baseline entry (`DEF-001` through `DEF-022`) pairs defensive telemetry, preventive controls, and experimental Sigma detection templates where applicable.

| Catalog ID | Generic Defensive Topic | Scopes | Prio | ATT&CK | Linked Sigma Template(s) |
| --- | --- | --- | --- | --- | --- |
| DEF-001 | Document open beacon privacy | customer, network | P2 | T1598 | None (policy/proxy control) |
| DEF-002 | Stealth browser/site tracking | customer, network | P2 | T1592 | None (CSP/browser policy) |
| DEF-003 | Cloud audit posture, IAM, asset, and log visibility | network, customer, usg | P0 | T1562, T1098 | `cloud_gcp_iam_and_audit_log_sink_tampering.yml` |
| DEF-004 | Dependency installation callback execution | network, customer | P0 | T1195, T1059 | `proc_suspicious_package_postinstall_exec.yml` |
| DEF-005 | GPU job and process interference | network, usg | P1 | T1489, T1496 | None (scheduler/cgroup audit) |
| DEF-006 | Environment and cloud secret leakage | network, customer, usg | P0 | T1552 | `file_dotenv_and_cloud_credential_harvesting.yml` |
| DEF-007 | Browser credential and cookie store exposure | network, usg | P0 | T1555, T1539 | `proc_browser_credential_and_cookie_store_access.yml` |
| DEF-008 | SSO credential phishing | network, customer, usg | P0 | T1566, T1078 | None (IdP/FIDO2 control) |
| DEF-009 | Sensitive shared-drive and cloud storage exposure | network, customer, usg | P0 | T1530, T1213 | None (cloud posture/DLP) |
| DEF-010 | API authentication failure | customer, usg | P0 | T1190, T1078 | None (gateway/app authz) |
| DEF-011 | SMB discovery and bulk data access | network, usg | P1 | T1135, T1039 | `net_smb_share_bulk_enumeration_and_access.yml` |
| DEF-012 | Obfuscated scripting, native utility abuse, and EDR tampering | network, usg | P0 | T1059, T1562 | `proc_obfuscated_powershell_edr_tampering.yml`, `proc_lolbin_unusual_network_execution.yml` |
| DEF-013 | Typosquatted package install hooks | network, customer | P1 | T1195, T1036 | `proc_suspicious_package_postinstall_exec.yml` |
| DEF-014 | Office macro child process execution | network, usg | P0 | T1204, T1059 | `proc_office_macro_suspicious_child_process.yml` |
| DEF-015 | Monitoring termination and audit log clearing | network, usg | P0 | T1562, T1070 | `proc_edr_monitoring_termination_and_log_clearing.yml`, `win_event_log_clear_and_monitoring_service_stop.yml` |
| DEF-016 | Kubernetes cryptomining resource abuse | network, customer | P1 | T1496, T1610 | `k8s_cryptomining_daemonset_and_pod_anomaly.yml` |
| DEF-017 | Empty, truncated, or overwritten backups | network, customer, usg | P0 | T1490, T1485 | `file_backup_truncation_and_deletion_anomaly.yml`, `backup_normalized_size_or_retention_anomaly.yml` |
| DEF-018 | Disguised document information theft | network, usg | P1 | T1036, T1560 | None (DLP content inspection) |
| DEF-019 | Unauthorized server access | network, usg | P0 | T1021, T1078 | None (bastion/SSH auth logs) |
| DEF-020 | VPN/proxy identity risk (dual-use privacy aware) | network, customer, usg | P2 | T1090 | None (IdP device posture) |
| DEF-021 | Authorized website vulnerability-management coverage | customer | P1 | T1190 | None (web inventory/headers) |
| DEF-022 | Known vulnerability exposure and patch governance | network, customer, usg | P0 | T1190, T1203 | None (vuln/KEV governance) |

## 6. Prioritized Hardening Checklists

### 6.1 Network Hardening Checklist

- **P0 (Immediate):**
  - Enforce FIDO2/PIV phishing-resistant MFA and compliant device policies across SSO and admin planes (`DEF-008`, `DEF-023`, `DEF-039`).
  - Lock down cloud IAM least privilege, organization public-storage blocks, and real-time WORM SIEM log forwarding (`DEF-003`, `DEF-009`, `DEF-015`, `DEF-041`).
  - Eliminate static local secret files in favor of workload identity federation; disable browser password saving and enable hardware credential isolation (`DEF-006`, `DEF-007`, `DEF-027`).
  - Block internet Office macros, enforce constrained scripting, enable EDR tamper protection, Secure Boot, and vulnerable driver blocklists (`DEF-012`, `DEF-014`, `DEF-026`).
  - Enforce workstation-to-workstation host firewalls (SMB/RDP/WMI), AES-only Kerberos with gMSAs, SMB/LDAP signing, and zero-trust bastion access (`DEF-019`, `DEF-024`, `DEF-025`).
  - Maintain immutable WORM backups in an isolated identity plane and patch CISA KEV exposures within SLA (`DEF-017`, `DEF-022`, `DEF-030`).
  - Disable package install hooks on dev/CI hosts, use ephemeral OIDC build runners, and enforce IMDSv2 and AI tool approval gates (`DEF-004`, `DEF-032`, `DEF-033`, `DEF-035`, `DEF-044`).
- **P1 (Short Term):**
  - Enforce SMB share least privilege, east-west microsegmentation with mTLS, and time-bound JIT vendor access (`DEF-011`, `DEF-043`).
  - Apply GPU scheduler cgroup isolation, hard quotas, and disable direct SSH onto compute nodes (`DEF-005`, `DEF-029`).
  - Enforce Kubernetes signed-image admission, Pod Security Standards, and curated internal package proxies (`DEF-013`, `DEF-016`).
  - Force sensitive subnets through protective DNS, egress proxies, and content-aware DLP (`DEF-018`, `DEF-028`).
- **P2 (Hygiene):**
  - Block automatic remote content in document viewers, apply managed browser tracking protections, and use risk-based device attestation rather than blanket VPN IP blocks (`DEF-001`, `DEF-002`, `DEF-020`).

### 6.2 Customer SaaS Hardening Checklist

- **P0 (Immediate):**
  - Enforce deny-by-default API authentication, server-derived tenant ID scoping, and database row-level security (`DEF-010`, `DEF-031`).
  - Pin asymmetric JWT algorithms, strictly validate `iss`/`aud`/`exp` claims, and enforce exact OIDC redirects with PKCE (`DEF-008`, `DEF-032`).
  - Enforce parameterized queries, non-root read-only containers, IMDSv2, and SSRF egress allowlists blocking link-local and private IP ranges (`DEF-033`, `DEF-034`).
  - Harden cloud IAM/storage public-access blocks, secret scanning, CISA KEV patching, and immutable WORM database/storage backups (`DEF-003`, `DEF-006`, `DEF-009`, `DEF-017`, `DEF-022`, `DEF-030`).
  - Secure CI/CD with ephemeral runners, OIDC deployment tokens, SHA-pinned actions, and disabled install hooks (`DEF-004`, `DEF-035`).
  - Enforce TLS 1.2+ with FIPS 140-3 validated crypto modules where required and strict tenant/egress isolation on AI tools (`DEF-040`, `DEF-044`).
- **P1 (Short Term):**
  - Maintain an authoritative web asset inventory, defensive HTTP headers, and IaC DNS lifecycle cleanup to prevent dangling CNAMEs (`DEF-021`, `DEF-036`).
  - Apply per-tenant API rate limits, opaque resource IDs, curated internal package mirrors, K8s admission policies, and CI SBOM/SLSA provenance checks (`DEF-013`, `DEF-016`, `DEF-037`, `DEF-042`).
- **P2 (Hygiene):**
  - Enforce strict CSP/SRI against unapproved client scripts, sanitize external document links, and evaluate VPN/proxy traffic with behavioral fraud signals (`DEF-001`, `DEF-002`, `DEF-020`).

### 6.3 USG and High-Assurance Hardening Checklist

- **P0 (Immediate):**
  - Enforce CUI enclave boundaries, cloud region residency constraints, mandatory CUI markings, and egress DLP (`DEF-009`, `DEF-038`).
  - Mandate PIV smartcards or FIDO2 hardware keys with zero fallback to SMS/voice/push OTP across all interactive and admin identities (`DEF-008`, `DEF-023`, `DEF-039`).
  - Operate OS, transport, and application cryptography using FIPS 140-3 validated modules in approved modes only (`DEF-040`).
  - Enforce compliance-mode WORM log retention in isolated audit accounts with continuous SIEM heartbeat monitoring and tamper-protected EDR (`DEF-003`, `DEF-012`, `DEF-015`, `DEF-026`, `DEF-041`).
  - Enforce tenant isolation, API/SSO token validation, ephemeral OIDC CI/CD, CISA KEV remediation, immutable backups, tiered AD/lateral-movement blocking, and AI tool authorization gates (`DEF-006`, `DEF-007`, `DEF-010`, `DEF-014`, `DEF-017`, `DEF-019`, `DEF-022`, `DEF-024`, `DEF-025`, `DEF-027`, `DEF-030`, `DEF-031`, `DEF-032`, `DEF-035`, `DEF-044`).
- **P1 (Short Term):**
  - Require SPDX/CycloneDX SBOMs and verified SLSA provenance before production deployment (`DEF-042`).
  - Enforce mTLS microsegmentation, JIT vendor access, protective DNS/egress allowlists, SMB signing, GPU scheduler quotas, and content-aware DLP (`DEF-005`, `DEF-011`, `DEF-018`, `DEF-028`, `DEF-029`, `DEF-043`).
- **P2 (Hygiene):**
  - Gate remote access on managed device certificates and PIV/FIDO2 assurance rather than static IP assumptions (`DEF-020`).

## 7. Validation and Evidence Requirements

Defensive validation must be non-destructive, explicitly authorized, and matched to the exact claim being verified:

- **Identity and Access (`DEF-008`, `DEF-010`, `DEF-023`, `DEF-031`, `DEF-032`, `DEF-039`):** Collect IdP conditional-access policy exports, authentication-method posture reports, and automated staging integration test results proving HTTP 401/403 enforcement and cross-tenant isolation. Do not rely on passive HTTP header files to prove authentication or tenant isolation.
- **Cloud and Host Hygiene (`DEF-003`, `DEF-006`, `DEF-009`, `DEF-015`, `DEF-041`):** Capture read-only cloud IAM/sink exports (`gcp-plan`), local `hygiene-scan` JSON reports, SIEM missing-host test alerts, and WORM retention lock status. Remember that POSIX file mode outputs do not replace Windows NTFS ACL audits.
- **Recovery and Resilience (`DEF-017`, `DEF-030`):** Pair automated snapshot size checks with scheduled clean-room restore drills documenting recovery timestamps, checksum verification, and RTO/RPO adherence. File size checks alone do not prove recoverability.
- **Cryptography and Provenance (`DEF-035`, `DEF-040`, `DEF-042`):** Retain host FIPS-mode kernel/runtime verification outputs, CMVP certificate references, CI workflow commit-SHA audit logs, signed SBOM files, and deployment admission rejection logs for unsigned test artifacts.
- **Detection Engineering (Sigma Templates):** Before enabling any `rules/sigma/*.yml` rule in production, document the target log source, confirm schema field mappings, run replay validation with benign synthetic events, and record false-positive tuning baselines.

## 8. Authoritative Standards and Public References

- MITRE ATT&CK Enterprise Matrix: https://attack.mitre.org/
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
