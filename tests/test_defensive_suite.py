"""Offline stdlib regressions. All fixtures are synthetic; no cloud access needed."""
from __future__ import annotations

import ast
import dataclasses
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid
import yaml

from defensive_suite import chain_catalog as chains_mod
from defensive_suite import chain_correlator as correlator
from defensive_suite import exposure_hygiene_audit as h
from defensive_suite import gcp_posture_audit as g
from defensive_suite import guardrails as guard
from defensive_suite import threat_catalog as catalog
from defensive_suite.cli import self_check

ROOT = Path(__file__).resolve().parents[1]


class CloudTests(unittest.TestCase):
    def test_plan_categories_and_safety(self):
        plan = g.build_audit_plan("example-project")
        self.assertTrue({"context", "inventory", "storage", "iam", "logging", "flow_logs", "guardrails"}.issubset({c.category for c in plan.commands}))
        self.assertEqual(len(plan.commands), len({c.id for c in plan.commands}))
        self.assertTrue(all(c.cmd[0] == "gcloud" for c in plan.commands))
        self.assertTrue(all("--project=example-project" in c.cmd for c in plan.commands))

    def test_dry_run_never_starts_sdk(self):
        with mock.patch.object(g, "_run_bounded") as runner, mock.patch.object(g.shutil, "which") as which:
            report = g.run_audit_plan(g.build_audit_plan("example-project"))
        runner.assert_not_called()
        which.assert_not_called()
        self.assertTrue(report["complete"])
        self.assertTrue(all(not r["executed"] for r in report["results"]))

    def test_authorization_required(self):
        with mock.patch.object(g, "_run_bounded") as runner:
            with self.assertRaises(ValueError):
                g.run_audit_plan(g.build_audit_plan("example-project"), execute=True)
        runner.assert_not_called()

    def test_invalid_project_rejected(self):
        for value in ("abc", "UPPERCASE", "--flags", "project;other", "project\n", "a" * 31):
            with self.subTest(value=value), self.assertRaises(ValueError):
                g.build_audit_plan(value)

    def test_invalid_limits_and_scope_rejected(self):
        for kwargs in ({"log_limit": 0}, {"log_limit": 501}, {"log_limit": True}, {"freshness": "0h"},
                       {"freshness": "1h;bad"}, {"bucket": "gs://bucket"}, {"sink_name": "--flag"},
                       {"subnet": "private"}, {"region": "us-central1"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                g.build_audit_plan("example-project", **kwargs)

    def test_optional_targets(self):
        plan = g.build_audit_plan("example-project", bucket="example-backups", subnet="private", region="us-central1", sink_name="central")
        self.assertTrue({"bucket_detail", "subnet_detail", "sink_detail"}.issubset({c.id for c in plan.commands}))

    def test_access_transparency_uses_real_logging_query(self):
        command = next(c for c in g.build_audit_plan("example-project").commands if c.id == "access_transparency")
        self.assertEqual(command.cmd[:3], ("gcloud", "logging", "read"))
        self.assertIn('log_id("cloudaudit.googleapis.com/access_transparency")', command.cmd)

    def test_mutated_plan_rejected(self):
        plan = g.build_audit_plan("example-project")
        changed = dataclasses.replace(plan.commands[0], cmd=plan.commands[0].cmd + ("--endpoint=invalid",))
        with self.assertRaises(ValueError):
            g.run_audit_plan(dataclasses.replace(plan, commands=(changed, *plan.commands[1:])), execute=True, authorized=True)

    def test_unrecognized_or_mutating_plan_rejected(self):
        plan = g.build_audit_plan("example-project")
        changed = dataclasses.replace(plan.commands[0], cmd=("gcloud", "projects", "delete", "example-project"))
        with mock.patch.object(g, "_run_bounded") as runner, self.assertRaises(ValueError):
            g.run_audit_plan(dataclasses.replace(plan, commands=(changed,)), execute=True, authorized=True)
        runner.assert_not_called()

    def test_missing_sdk_is_incomplete(self):
        with mock.patch.object(g.shutil, "which", return_value=None):
            report = g.run_audit_plan(g.build_audit_plan("example-project"), execute=True, authorized=True)
        self.assertFalse(report["complete"])
        self.assertEqual({r["status"] for r in report["results"]}, {"skipped_no_gcloud"})

    def test_sdk_errors_never_echo_sensitive_output(self):
        marker = "sensitive-fixture-value"
        with mock.patch.object(g.shutil, "which", return_value="/sdk/gcloud"), mock.patch.object(g, "_run_bounded", return_value=("error", 1, marker.encode())):
            result = g.run_audit_plan(g.build_audit_plan("example-project"), True, True)
        self.assertFalse(result["complete"])
        self.assertNotIn(marker, json.dumps(result))

    def test_raw_success_payloads_are_not_reported(self):
        raw = json.dumps({"bindings": [{"role": "roles/owner", "members": ["allUsers", "not-a-real-principal"]}], "credential": "not-for-output"}).encode()
        with mock.patch.object(g.shutil, "which", return_value="/sdk/gcloud"), mock.patch.object(g, "_run_bounded", return_value=("ok", 0, raw)):
            report = g.run_audit_plan(g.build_audit_plan("example-project"), True, True)
        summary = next(r["summary"] for r in report["results"] if r["command_id"] == "iam")
        self.assertEqual(summary["public_bindings"], 1)
        self.assertNotIn("not-for-output", json.dumps(report))
        self.assertNotIn("not-a-real-principal", g.format_report_markdown(report))

    def test_invalid_sdk_json_is_incomplete(self):
        with mock.patch.object(g.shutil, "which", return_value="/sdk/gcloud"), mock.patch.object(g, "_run_bounded", return_value=("ok", 0, b"not json")):
            report = g.run_audit_plan(g.build_audit_plan("example-project"), True, True)
        self.assertFalse(report["complete"])

    def test_bounded_runner_normal(self):
        status, code, data = g._run_bounded((sys.executable, "-c", "print('safe-fixture')"), 3, 1024)
        self.assertEqual((status, code), ("ok", 0))
        self.assertIn(b"safe-fixture", data)

    def test_bounded_runner_output_limit(self):
        status, _, data = g._run_bounded((sys.executable, "-c", "print('x' * 5000)"), 3, 1024)
        self.assertEqual(status, "output_limit")
        self.assertEqual(data, b"")

    def test_bounded_runner_timeout(self):
        status, _, data = g._run_bounded((sys.executable, "-c", "import time; time.sleep(3)"), 1, 1024)
        self.assertEqual(status, "timeout")
        self.assertEqual(data, b"")

    def test_report_format(self):
        report = g.run_audit_plan(g.build_audit_plan("example-project"))
        self.assertEqual(json.loads(g.format_report_json(report))["mode"], "dry-run")
        self.assertIn("Status: planned", g.format_report_markdown(report))


class HygieneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def put(self, name, data):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
        return p

    def ids(self, **kwargs):
        return {f.check_id for f in h.run_hygiene_scan(self.root, **kwargs).findings}

    def test_secret_fixture_detected_and_completely_redacted(self):
        key = "AK" + "IA" + "Z" * 16
        secret = "fixture" + "9" * 30
        self.put(".env", f"AWS_ACCESS_KEY_ID={key}\nclient_secret={secret}\n")
        report = h.run_hygiene_scan(self.root)
        self.assertIn("HYG-SEC-AWS_ACCESS_KEY_ID", {f.check_id for f in report.findings})
        for serialized in (h.format_report_json(report), h.format_report_markdown(report)):
            self.assertNotIn(key, serialized)
            self.assertNotIn(secret, serialized)
            self.assertIn("[REDACTED]", serialized)
        self.assertEqual(h.redact_secret(key), "[REDACTED]")

    def test_json_secret_and_gcp_fixture(self):
        key = "AI" + "za" + "Z" * 35
        self.put("config.json", json.dumps({"api_key": key}))
        self.assertIn("HYG-SEC-GCP_API_KEY", self.ids())
        self.assertNotIn(key, h.format_report_json(h.run_hygiene_scan(self.root)))

    def test_secret_in_filename_redacted(self):
        key = "AK" + "IA" + "Y" * 16
        self.put(key + ".txt", "password=" + "Z" * 20)
        self.assertNotIn(key, h.format_report_json(h.run_hygiene_scan(self.root)))

    def test_npm_lifecycle_and_typo(self):
        self.put("package.json", json.dumps({"scripts": {"postinstall": "echo harmless-fixture"}, "dependencies": {"lodas": "1.0.0"}}))
        self.assertTrue({"HYG-SCM-NPM-HOOK", "HYG-SCM-NPM-TYPOSQUAT"}.issubset(self.ids()))

    def test_setup_hook_is_not_executed(self):
        self.put("setup.py", "# subprocess is a static indicator\nraise RuntimeError('never execute')\n")
        self.assertIn("HYG-SCM-PY-SETUP", self.ids())

    def test_python_typo_indicator(self):
        self.put("requirements.txt", "request==1.0\nrequests==2.0\n")
        report = h.run_hygiene_scan(self.root)
        self.assertEqual(sum(f.check_id == "HYG-SCM-PY-TYPOSQUAT" for f in report.findings), 1)

    def test_zero_backup_and_explicit_shrink(self):
        self.put("empty.bak", b"")
        self.put("small.dump", b"x" * 128)
        self.assertTrue({"HYG-BKP-ZERO", "HYG-BKP-SHRINK"}.issubset(self.ids(backup_baseline_bytes=4096)))

    def test_no_shrink_claim_without_baseline(self):
        self.put("small.bak", b"x" * 100)
        self.put("large.bak", b"x" * 2000)
        self.assertNotIn("HYG-BKP-SHRINK", self.ids())

    def test_explicit_backup_directory_includes_extensionless(self):
        self.put("snapshots/snapshot001", b"")
        self.assertIn("HYG-BKP-ZERO", self.ids(backup_dir=self.root / "snapshots"))

    def test_gzip_header_indicator(self):
        self.put("invalid.sql.gz", b"not a gzip file")
        self.assertIn("HYG-BKP-HEADER", self.ids())

    def test_read_only_no_file_mutation(self):
        p = self.put("snapshot.bak", b"x" * 2048)
        before = (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_mode)
        h.run_hygiene_scan(self.root)
        self.assertEqual(before, (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_mode))

    def test_acl_and_share_checks(self):
        p = self.put("public/payroll.txt", "synthetic")
        p.chmod(0o666)
        self.assertTrue({"HYG-ACL-WORLDREAD", "HYG-ACL-WORLDWRITE", "HYG-SHARE-SENSITIVE"}.issubset(self.ids()))

    def test_normalized_share_acl_broad_access(self):
        p = self.put("acl.json", json.dumps({"shares": [{"sensitive": True, "grants": [{"principal": "Everyone", "type": "allow", "permissions": ["read"]}]}]}))
        self.assertIn("HYG-SHARE-BROAD-ACL", self.ids(acl_snapshot_file=p))

    def test_normalized_share_acl_deny_is_not_allow(self):
        p = self.put("acl.json", json.dumps({"shares": [{"sensitive": True, "grants": [{"principal": "Everyone", "type": "deny", "permissions": ["read"]}]}]}))
        self.assertNotIn("HYG-SHARE-BROAD-ACL", self.ids(acl_snapshot_file=p))

    def test_invalid_share_acl_rejected(self):
        p = self.put("acl.json", json.dumps({"shares": [{"sensitive": True, "grants": [{"principal": "Everyone", "type": "allow", "permissions": ["invented"]}]}]}))
        with self.assertRaises(ValueError):
            h.run_hygiene_scan(self.root, acl_snapshot_file=p)

    def test_log_rotation_not_misreported_as_global_gap(self):
        old = self.put("logs/old.log", "historical")
        self.put("logs/current.log", "current")
        os.utime(old, (0, 0))
        self.assertNotIn("HYG-LOG-GAP", self.ids(log_dir=self.root / "logs"))

    def test_empty_and_stale_logs(self):
        self.put("logs/empty.log", "")
        old = self.put("logs/old.log", "historical")
        os.utime(old, (0, 0))
        self.assertTrue({"HYG-LOG-EMPTY", "HYG-LOG-GAP"}.issubset(self.ids(log_dir=self.root / "logs")))

    def test_service_health_and_missing(self):
        p = self.put("services.json", json.dumps({"services": {"auditd": {"active": False, "heartbeat_epoch": 0}}}))
        self.assertTrue({"HYG-SVC-HEALTH", "HYG-SVC-MISSING"}.issubset(self.ids(service_status_file=p, expected_services=("auditd", "forwarder"))))

    def test_healthy_service(self):
        p = self.put("services.json", json.dumps({"services": {"auditd": {"active": True, "heartbeat_epoch": time.time()}}}))
        self.assertNotIn("HYG-SVC-HEALTH", self.ids(service_status_file=p))

    def test_malformed_service_snapshot_rejected(self):
        p = self.put("services.json", '{"services": {"auditd": {"active": "yes"}}}')
        with self.assertRaises(ValueError):
            h.run_hygiene_scan(self.root, service_status_file=p)

    def test_multiple_cookies_without_value_leak(self):
        marker = "synthetic-cookie-value"
        p = self.put("headers.json", json.dumps({"set-cookie": [f"session={marker}; Secure", "other=fixture; Secure; HttpOnly; SameSite=Strict"]}))
        report = h.run_hygiene_scan(self.root, http_headers_file=p)
        self.assertIn("HYG-HTTP-COOKIE-FLAGS", {f.check_id for f in report.findings})
        self.assertNotIn(marker, h.format_report_json(report))

    def test_cors_is_not_reported_as_auth_bypass(self):
        p = self.put("headers.txt", "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\n")
        report = h.run_hygiene_scan(self.root, http_headers_file=p)
        match = next(f for f in report.findings if f.check_id == "HYG-HTTP-CORS")
        self.assertIn("not proof", match.detail)
        self.assertNotEqual(match.severity, "critical")

    def test_invalid_headers_rejected(self):
        p = self.put("headers.txt", "not a header")
        with self.assertRaises(ValueError):
            h.run_hygiene_scan(self.root, http_headers_file=p)

    def test_symlink_and_fifo_skipped(self):
        self.put("normal.txt", "safe")
        (self.root / "linked").symlink_to(self.root / "normal.txt")
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "fifo")
        report = h.run_hygiene_scan(self.root)
        self.assertGreaterEqual(report.skipped.get("links_or_special_files", 0), 1)
        self.assertEqual(report.files_scanned, 1)

    def test_symlink_root_rejected(self):
        (self.root / "link").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            h.run_hygiene_scan(self.root / "link")

    def test_size_limit_visible(self):
        self.put("large.txt", "x" * 5000)
        report = h.run_hygiene_scan(self.root, max_file_bytes=100)
        self.assertEqual(report.skipped["oversized_files"], 1)

    def test_count_limit_is_incomplete(self):
        self.put("a.txt", "a")
        self.put("b.txt", "b")
        self.assertFalse(h.run_hygiene_scan(self.root, max_files=1).to_dict()["complete"])

    def test_bad_package_json_is_not_clean(self):
        self.put("package.json", "{")
        self.assertTrue(h.run_hygiene_scan(self.root).errors)

    def test_invalid_parameters(self):
        for kwargs in ({"max_files": 0}, {"max_file_bytes": -1}, {"stale_hours": float("nan")}, {"backup_baseline_bytes": -1}, {"expected_services": ("auditd",)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                h.run_hygiene_scan(self.root, **kwargs)


class CatalogAndRuleTests(unittest.TestCase):
    def test_schema_v2_complete_and_links(self):
        ttp = catalog.load_catalog()
        chains = chains_mod.load_chains()
        self.assertEqual(ttp["schema_version"], 2)
        self.assertEqual(ttp["taxonomy_version"], "Enterprise ATT&CK 20.2")
        self.assertEqual(len(ttp["threats"]), 61)
        self.assertEqual(catalog.validate_catalog(ttp), [])

        self.assertEqual(chains["schema_version"], 2)
        self.assertEqual(chains["taxonomy_version"], "Enterprise ATT&CK 20.2")
        self.assertEqual(len(chains["chains"]), 18)
        self.assertEqual(chains_mod.validate_chains(chains, threat_catalog=ttp), [])

    def test_baseline_ids_and_scopes(self):
        threats = catalog.load_catalog()["threats"]
        self.assertEqual([t["id"] for t in threats], [f"DEF-{i:03d}" for i in range(1, 62)])
        for scope in catalog.SCOPES:
            self.assertTrue(catalog.query_threats(scope))

        chains = chains_mod.load_chains()["chains"]
        self.assertEqual([c["id"] for c in chains], [f"CHAIN-{i:03d}" for i in range(1, 19)])
        for scope in catalog.SCOPES:
            self.assertTrue(chains_mod.query_chains(scope))
        self.assertTrue(chains_mod.query_chains("usg", priority="P0"))
        with self.assertRaises(ValueError):
            chains_mod.query_chains("all", priority="P9")

    def test_mitre_filter_parent_child_and_legacy_alias(self):
        entries = catalog.query_threats(mitre="T1552")
        self.assertTrue(entries)
        self.assertTrue(all(any(m == "T1552" or m.startswith("T1552.") for m in t["mitre_attack"]) for t in entries))
        for t in catalog.query_threats(mitre="T1552.001"):
            self.assertIn("T1552.001", t["mitre_attack"])

        # ATT&CK 20.2 T1685 parent/child and backward-compatible legacy alias lookup.
        t1685 = catalog.query_threats(mitre="T1685")
        self.assertTrue(any(t["id"] == "DEF-015" for t in t1685))
        legacy_lookup = catalog.query_threats(mitre="T1562.001")
        self.assertTrue(any(t["id"] == "DEF-015" for t in legacy_lookup))

    def test_invalid_filter_rejected(self):
        for value in ("TA0001", "T155", "T1234.1", "bad"):
            with self.assertRaises(ValueError):
                catalog.query_threats(mitre=value)

    def test_superseded_attack_ids_rejected_in_catalog_chains_and_sigma(self):
        ttp = catalog.load_catalog()
        ttp["threats"][0]["mitre_attack"] = ["T1562.001"]
        self.assertTrue(any("superseded" in e for e in catalog.validate_catalog(ttp)))

        chains = chains_mod.load_chains()
        chains["chains"][0]["mitre_attack"] = ["T1070.002"]
        self.assertTrue(any("superseded" in e for e in chains_mod.validate_chains(chains)))

        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            sigma_dir = tmp_root / "rules/sigma"
            sigma_dir.mkdir(parents=True)
            sample = catalog.read_json(ROOT / "rules/sigma/proc_lolbin_unusual_network_execution.yml")
            sample["tags"] = ["attack.defense_evasion", "attack.t1562.008"]
            (sigma_dir / "bad_tag.yml").write_text(json.dumps(sample, indent=2), encoding="utf-8")
            errs = catalog.validate_rules(root=tmp_root)
            self.assertTrue(any("superseded ATT&CK tag" in e for e in errs))

    def test_chain_broken_links_rejected(self):
        chains = chains_mod.load_chains()
        chains["chains"][0]["related_def_ids"] = ["DEF-999"]
        self.assertTrue(any("unknown related_def_id" in e for e in chains_mod.validate_chains(chains)))

        chains2 = chains_mod.load_chains()
        chains2["chains"][0]["sigma_rules"] = ["rules/sigma/nonexistent_chain_rule.yml"]
        self.assertTrue(any("missing/invalid Sigma link" in e for e in chains_mod.validate_chains(chains2)))

    def test_sigma_yaml_parse_fields_unique_uuids_and_attack_20_2_tags(self):
        self.assertEqual(catalog.validate_rules(), [])
        files = sorted((ROOT / "rules/sigma").glob("*.yml"))
        self.assertEqual(len(files), 35)
        seen_ids: set[str] = set()
        superseded_tags = guard.SUPERSEDED_SIGMA_ATTACK_TAGS
        required_keys = {"title", "id", "status", "description", "logsource", "detection", "falsepositives", "level", "tags"}
        for path in files:
            with self.subTest(path=path.name):
                raw = path.read_text(encoding="utf-8")
                parsed_yaml = yaml.safe_load(raw)
                parsed_json = catalog.read_json(path)
                self.assertEqual(parsed_yaml, parsed_json)
                self.assertTrue(required_keys.issubset(parsed_yaml))
                self.assertEqual(uuid.UUID(parsed_yaml["id"]).version, 4)
                self.assertNotIn(parsed_yaml["id"], seen_ids)
                seen_ids.add(parsed_yaml["id"])
                lowered_tags = {t.lower() for t in parsed_yaml["tags"]}
                self.assertFalse(lowered_tags & superseded_tags, f"Superseded tag in {path.name}: {lowered_tags & superseded_tags}")

    def test_duplicate_mapping_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"condition":"a","condition":"b"}', object_pairs_hook=catalog._no_duplicates)

    def test_broken_link_rejected(self):
        data = catalog.load_catalog()
        data["threats"][0]["sigma_rules"] = ["rules/sigma/missing_rule.yml"]
        self.assertTrue(catalog.validate_catalog(data))

    def test_missing_coverage_rejected(self):
        data = catalog.load_catalog()
        data["threats"] = data["threats"][1:]
        self.assertTrue(catalog.validate_catalog(data))
        data_missing_scope = catalog.load_catalog()
        data_missing_scope["threats"] = [t for t in data_missing_scope["threats"] if "usg" not in t["scopes"]]
        self.assertTrue(catalog.validate_catalog(data_missing_scope))

    def test_offline_rule_selection_examples(self):
        # Field-modifier examples only, not a replacement for SIEM backend validation.
        cases = (
            ("proc_obfuscated_powershell_edr_tampering.yml", "selection_ps", "Image|endswith", "C:\\Windows\\powershell.exe", "C:\\Windows\\notepad.exe"),
            ("proc_suspicious_package_postinstall_exec.yml", "selection_parent", "ParentImage|endswith", "/usr/bin/npm", "/usr/bin/approved-tool"),
            ("proc_office_macro_suspicious_child_process.yml", "selection_doc_parent", "ParentImage|endswith", "C:\\Office\\WINWORD.EXE", "C:\\Tools\\approved.exe"),
        )
        for filename, selection, field, positive, negative in cases:
            rule = catalog.read_json(ROOT / "rules/sigma" / filename)
            values = rule["detection"][selection][field]
            self.assertTrue(any(positive.lower().endswith(v.lower()) for v in values))
            self.assertFalse(any(negative.lower().endswith(v.lower()) for v in values))

    def test_all_rule_conditions_on_synthetic_events(self):
        # Evaluate only the bundled boolean/field modifier subset offline.
        # This does not assert a vendor SIEM's field mapping or translation.
        positive_events = {
            "proc_edr_monitoring_termination_and_log_clearing": {"Image": "/usr/bin/systemctl", "CommandLine": "fixture stop auditd"},
            "proc_obfuscated_powershell_edr_tampering": {"Image": r"C:\powershell.exe", "CommandLine": "fixture -EncodedCommand harmless-placeholder"},
            "proc_suspicious_package_postinstall_exec": {"ParentImage": "/usr/bin/node", "Image": "/bin/sh", "CommandLine": "fixture https://example.invalid"},
            "file_dotenv_and_cloud_credential_harvesting": {"CommandLine": "fixture .env webhook"},
            "proc_browser_credential_and_cookie_store_access": {"Image": r"C:\fixture.exe", "TargetFilename": r"C:\Google\Chrome\User Data\Default\Login Data"},
            "file_backup_truncation_and_deletion_anomaly": {"Image": "/usr/bin/rm", "CommandLine": "fixture snapshot.bak"},
            "k8s_cryptomining_daemonset_and_pod_anomaly": {"verb": "create", "objectRef.resource": "daemonsets", "RequestObjectText": "fixture xmrig indicator only"},
            "net_smb_share_bulk_enumeration_and_access": {"Image": r"C:\powershell.exe", "CommandLine": "fixture Get-SmbShare"},
            "cloud_gcp_iam_and_audit_log_sink_tampering": {"protoPayload.methodName": "google.logging.v2.ConfigServiceV2.DeleteSink"},
            "proc_office_macro_suspicious_child_process": {"ParentImage": r"C:\WINWORD.EXE", "Image": r"C:\cmd.exe"},
            "win_event_log_clear_and_monitoring_service_stop": {"EventID": 1102, "Provider_Name": "Microsoft-Windows-Eventlog"},
            "proc_lolbin_unusual_network_execution": {"Image": r"C:\mshta.exe", "CommandLine": "fixture https://example.invalid"},
            "backup_normalized_size_or_retention_anomaly": {"EventType": "empty_snapshot"},
            "ad_dcsync_directory_replication_and_gpo_drift": {"EventID": 4662, "Properties": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "SubjectUserName": "svc-sync-user"},
            "ai_agent_untrusted_durable_write_and_protected_sink": {"TaintLabel": "untrusted_external", "Action": "memory_write"},
            "async_export_authority_mismatch": {"EventType": "export_delivered", "Outcome": "success", "AuthorityCheckStatus": "grant_expired"},
            "audit_class_reconciliation_failure": {"EventType": "class_reconciliation_gap", "HeartbeatHealthy": "true", "EventClass": "iam_admin"},
            "cloud_cross_account_snapshot_and_kms_share": {"EventName": "ModifySnapshotAttribute", "TargetAccountScope": "external"},
            "cloud_multicloud_iam_escalation_and_cross_plane_pivot": {"EventName": "PassRole", "CrossCloudPivot": "true", "TrustPathApproved": "false"},
            "connector_destination_boundary_change": {"EventType": "destination_changed", "DestinationTrustState": "unapproved_external", "ChangeApproved": "false"},
            "derived_asset_boundary_mismatch": {"SourceMarking": "CUI", "EventType": "derivative_marking_dropped", "DeclassificationApproved": "false"},
            "directory_unapproved_key_or_enrollment_change": {"EventID": 5136, "AttributeLDAPDisplayName": "msDS-KeyCredentialLink"},
            "dns_authoritative_zone_or_registrar_takeover": {"EventType": "nameserver_changed", "ChangeTicketVerified": "false"},
            "edge_response_owner_mismatch": {"EventType": "response_owner_mismatch", "CacheScope": "private", "Outcome": "success"},
            "edge_unattested_admin_session": {"EventType": "vpn_admin_login", "DeviceAttestation": "unmanaged", "MaintenanceWindowApproved": "false"},
            "endpoint_unauthorized_rmm_and_lots_tunnel": {"Image": r"C:\Temp\anydesk.exe", "CommandLine": "anydesk.exe", "ApprovedSoftwarePolicy": "unapproved"},
            "federation_unapproved_trust_delta": {"EventType": "signing_cert_changed", "ChangeApproved": "false"},
            "idp_helpdesk_mfa_reset_to_privileged_persistence": {"EventType": "mfa_reset", "IndependentProofVerified": "false"},
            "k8s_rbac_escape_and_workload_identity_drift": {"verb": "create", "objectRef.resource": "clusterrolebindings", "RequestObjectText": '{"roleRef":{"name":"cluster-admin"}}'},
            "mail_unauthorized_delegation_or_external_forwarding": {"Operation": "New-InboxRule", "Parameters": "ForwardingSmtpAddress=external@example.invalid", "ChangeApproved": "false"},
            "mlops_unverified_model_and_data_lineage_tampering": {"EventType": "unsafe_pickle_deserialization", "ReleaseGateOverrideApproved": "false"},
            "oauth_new_sensitive_grant_or_device_flow": {"EventType": "device_code_grant", "Outcome": "success", "ClientApproved": "false"},
            "release_unapproved_builder_identity": {"EventType": "deployment_admission", "AdmissionDecision": "allow", "ProvenanceCheckStatus": "unapproved_workflow"},
            "saas_scim_connector_privileged_mutation": {"EventType": "scim_group_membership_added", "TargetPrivilegeTier": "tier0", "ConnectorOriginStatus": "unapproved_asn"},
            "virtualization_unapproved_management_change": {"EventType": "unsigned_vib_installed", "MaintenanceWindowApproved": "false"},
        }
        negative_events = {
            "ad_dcsync_directory_replication_and_gpo_drift": {"EventID": 4662, "Properties": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "SubjectUserName": "DC01$"},
            "derived_asset_boundary_mismatch": {"SourceMarking": "CUI", "EventType": "derivative_marking_dropped", "DeclassificationApproved": "true"},
            "dns_authoritative_zone_or_registrar_takeover": {"EventType": "nameserver_changed", "ChangeTicketVerified": "true"},
            "endpoint_unauthorized_rmm_and_lots_tunnel": {"Image": r"C:\Program Files\Approved\anydesk.exe", "ApprovedSoftwarePolicy": "allowed"},
            "federation_unapproved_trust_delta": {"EventType": "signing_cert_changed", "ChangeApproved": "true"},
            "mail_unauthorized_delegation_or_external_forwarding": {"Operation": "New-InboxRule", "Parameters": "ForwardTo=helpdesk@example.invalid", "ChangeApproved": "true"},
            "mlops_unverified_model_and_data_lineage_tampering": {"EventType": "unsigned_model_promotion", "ReleaseGateOverrideApproved": "true"},
            "oauth_new_sensitive_grant_or_device_flow": {"EventType": "device_code_grant", "Outcome": "success", "ClientApproved": "true"},
            "virtualization_unapproved_management_change": {"EventType": "firmware_flash_attempt", "MaintenanceWindowApproved": "true"},
        }
        default_negative = {"Image": "/approved/tool", "CommandLine": "safe maintenance", "EventType": "normal_activity"}

        def match(rule, event):
            selections = {}
            for name, conditions in rule["detection"].items():
                if name == "condition":
                    continue
                fields = []
                for field, expected in conditions.items():
                    key, *mods = field.split("|")
                    actual = str(event.get(key, "")).lower()
                    values = expected if isinstance(expected, list) else [expected]
                    if "endswith" in mods:
                        found = [actual.endswith(str(v).lower()) for v in values]
                    elif "contains" in mods:
                        found = [str(v).lower() in actual for v in values]
                    else:
                        found = [actual == str(v).lower() for v in values]
                    fields.append(all(found) if "all" in mods else any(found))
                selections[name] = all(fields)

            def evaluate(node):
                if isinstance(node, ast.Name):
                    return selections[node.id]
                if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                    return not evaluate(node.operand)
                if isinstance(node, ast.BoolOp):
                    values = [evaluate(v) for v in node.values]
                    return all(values) if isinstance(node.op, ast.And) else any(values)
                raise AssertionError("Unsupported test evaluator node")
            return evaluate(ast.parse(rule["detection"]["condition"], mode="eval").body)

        files = sorted((ROOT / "rules/sigma").glob("*.yml"))
        self.assertEqual(len(files), len(positive_events))
        for path in files:
            with self.subTest(rule=path.name):
                rule = catalog.read_json(path)
                self.assertTrue(match(rule, positive_events[path.stem]))
                self.assertFalse(match(rule, negative_events.get(path.stem, default_negative)))

    def test_backup_rule_keeps_both_action_and_target(self):
        rule = catalog.read_json(ROOT / "rules/sigma/file_backup_truncation_and_deletion_anomaly.yml")
        self.assertIn("selection_delete", rule["detection"])
        self.assertIn("and selection_target", rule["detection"]["condition"])

    def test_release_hygiene_and_zero_non_ascii_dashes(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(guard.DENYLIST_ENV_VAR, None)
            result = guard.scan_owned_files(ROOT)
            self.assertTrue(result["passed"], result["issues"])
            self.assertEqual(result["denylist_terms"], 0)
            for path in guard.owned_paths(ROOT):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2013", text, f"En dash found in {path}")
                self.assertNotIn("\u2014", text, f"Em dash found in {path}")

    def test_custom_denylist_empty_by_default_and_supports_file_and_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(guard.DENYLIST_ENV_VAR, None)
            self.assertEqual(guard.load_denylist(), ())
            self.assertFalse(guard.restricted_identifier_present(b"acme-secret-corp"))

        self.assertTrue(guard.restricted_identifier_present(b"prefixACME-SECRET-CORPsuffix", ("acme-secret-corp",)))
        self.assertFalse(guard.restricted_identifier_present(b"safe-public-text", ("acme-secret-corp",)))

        with tempfile.TemporaryDirectory() as temp:
            denylist_path = Path(temp) / "denylist.txt"
            denylist_path.write_text("# comment line\nacme-secret-corp\n\nexample-internal-codename\n", encoding="utf-8")
            loaded = guard.load_denylist(denylist_file=denylist_path)
            self.assertEqual(loaded, ("acme-secret-corp", "example-internal-codename"))

            with mock.patch.dict(os.environ, {guard.DENYLIST_ENV_VAR: "Example-Internal-Codename, demo-private-token"}):
                combined = guard.load_denylist(denylist_file=denylist_path)
                self.assertEqual(combined, ("acme-secret-corp", "demo-private-token", "example-internal-codename"))

            # Verify scan_owned_files catches a custom denylist match and redacts the path.
            sample_root = Path(temp) / "repo"
            (sample_root / "defensive_suite").mkdir(parents=True)
            (sample_root / "rules/sigma").mkdir(parents=True)
            (sample_root / "docs").mkdir(parents=True)
            (sample_root / "tests").mkdir(parents=True)
            (sample_root / "docs/DEFENSIVE_THREAT_MATRIX.md").write_text("clean\n", encoding="utf-8")
            (sample_root / "docs/DEFENSIVE_SUITE.md").write_text("clean\n", encoding="utf-8")
            (sample_root / "tests/test_defensive_suite.py").write_text("clean\n", encoding="utf-8")
            (sample_root / "tests/__init__.py").write_text("", encoding="utf-8")
            (sample_root / "rules/sigma/README.md").write_text("clean\n", encoding="utf-8")
            (sample_root / "defensive_suite/sample.py").write_text("name = 'Acme-Secret-Corp'\n", encoding="utf-8")
            flagged = guard.scan_owned_files(sample_root, denylist_file=denylist_path)
            self.assertFalse(flagged["passed"])
            self.assertEqual(flagged["issues"], [{"path": "[redacted-path]", "issue": "restricted_identifier"}])

    def test_local_auditor_and_correlator_have_no_process_or_network_import(self):
        for rel in ("defensive_suite/exposure_hygiene_audit.py", "defensive_suite/chain_correlator.py"):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            imports = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
            imports |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
            self.assertFalse(imports & {"subprocess", "socket", "urllib", "http", "requests"}, rel)

    def test_self_check_passes_with_v2_counts(self):
        result = self_check()
        self.assertTrue(result["passed"], result["errors"])
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["taxonomy_version"], "Enterprise ATT&CK 20.2")
        self.assertEqual(result["catalog_entries"], 61)
        self.assertEqual(result["attack_chains"], 18)
        self.assertEqual(result["sigma_rules"], 35)


class CorrelatorTests(unittest.TestCase):
    def _row(self, report, chain_id):
        return next(r for r in report["results"] if r["chain_id"] == chain_id)

    def test_missing_telemetry_always_unknown_never_clean(self):
        report = correlator.correlate_events({"events": []})
        self.assertEqual(report["summary"]["evaluated_chains"], 11)
        self.assertEqual(report["summary"]["unknown"], 11)
        self.assertEqual(report["summary"]["clean"], 0)
        self.assertEqual(report["summary"]["alerts"], 0)

        # Partial telemetry for CHAIN-001 (missing app_access) must still be unknown.
        partial = correlator.correlate_events(
            {
                "present_sources": ["itsm_recovery", "idp_audit"],
                "events": [],
            },
            chain_ids=["CHAIN-001"],
        )
        self.assertEqual(self._row(partial, "CHAIN-001")["status"], "unknown")
        self.assertEqual(self._row(partial, "CHAIN-001")["missing_sources"], ["app_access"])

    def test_chain_001_positive_approved_negative_out_of_order_and_unrelated_tenant(self):
        # Delayed / out-of-order events still trigger alert deterministically.
        payload = {
            "events": [
                {"source": "app_access", "event_type": "sensitive_app_login", "timestamp": "2026-12-25T10:20:00Z", "tenant_id": "t1", "subject_id": "u1", "outcome": "success", "application": "vault"},
                {"source": "idp_audit", "event_type": "factor_enrolled", "timestamp": "2026-12-25T10:10:00Z", "tenant_id": "t1", "subject_id": "u1", "device_id": "dev-9"},
                {"source": "itsm_recovery", "event_type": "mfa_reset", "timestamp": "2026-12-25T10:00:00Z", "tenant_id": "t1", "subject_id": "u1", "ticket_id": "INC-1", "independent_proof_verified": False, "requester_id": "u1", "approver_id": "u1"},
            ]
        }
        res = correlator.correlate_events(payload, chain_ids=["CHAIN-001"])
        self.assertEqual(self._row(res, "CHAIN-001")["status"], "alert")

        # Approved change window with verified independent proof yields clean.
        approved_payload = json.loads(json.dumps(payload))
        approved_payload["events"][2]["independent_proof_verified"] = True
        approved_payload["events"][2]["approver_id"] = "helpdesk-2"
        approved_payload["approved_changes"] = [
            {"chain_id": "CHAIN-001", "change_record_id": "INC-1", "tenant_id": "t1", "subject_id": "u1"}
        ]
        res_clean = correlator.correlate_events(approved_payload, chain_ids=["CHAIN-001"])
        self.assertEqual(self._row(res_clean, "CHAIN-001")["status"], "clean")

        # Unrelated tenant never joins across tenant_id boundary.
        cross_tenant = json.loads(json.dumps(payload))
        cross_tenant["events"][0]["tenant_id"] = "t2"
        res_tenant = correlator.correlate_events(cross_tenant, chain_ids=["CHAIN-001"])
        self.assertEqual(self._row(res_tenant, "CHAIN-001")["status"], "clean")

    def test_chain_002_federation_trust_and_post_suspension_persistence(self):
        base = {
            "present_sources": ["idp_federation", "cloud_iam", "idp_lifecycle"],
            "events": [
                {"source": "idp_federation", "event_type": "trust_modified", "timestamp": "2026-12-25T09:00:00Z", "tenant_id": "t1", "trust_id": "tr-1", "issuer_id": "iss-1", "actor_id": "admin-1", "change_record_id": "CHG-2"},
                {"source": "cloud_iam", "event_type": "federated_role_assumed", "timestamp": "2026-12-25T09:15:00Z", "tenant_id": "t1", "trust_id": "tr-1", "issuer_id": "iss-1", "derived_principal_id": "role-x", "outcome": "success"},
            ],
        }
        self.assertEqual(self._row(correlator.correlate_events(base, ["CHAIN-002"]), "CHAIN-002")["status"], "alert")

        # Approved change without suspension is clean.
        approved = json.loads(json.dumps(base))
        approved["approved_changes"] = [{"chain_id": "CHAIN-002", "change_record_id": "CHG-2", "tenant_id": "t1", "trust_id": "tr-1"}]
        self.assertEqual(self._row(correlator.correlate_events(approved, ["CHAIN-002"]), "CHAIN-002")["status"], "clean")

        # Approved change STILL alerts if derived role is used after actor suspension.
        suspended = json.loads(json.dumps(approved))
        suspended["events"].append({"source": "idp_lifecycle", "event_type": "user_suspended", "timestamp": "2026-12-25T09:10:00Z", "tenant_id": "t1", "subject_id": "admin-1"})
        res = correlator.correlate_events(suspended, ["CHAIN-002"])
        self.assertEqual(self._row(res, "CHAIN-002")["status"], "alert")
        self.assertTrue(self._row(res, "CHAIN-002")["findings"][0]["post_suspension_use"])

    def test_chain_003_oauth_and_unrelated_tenant_negative(self):
        payload = {
            "events": [
                {"source": "idp_oauth", "event_type": "device_code_grant", "timestamp": "2026-12-25T08:00:00Z", "tenant_id": "t1", "subject_id": "u1", "client_id": "cli-9", "grant_id": "g-1", "outcome": "success", "asn": "AS100"},
                {"source": "saas_api_access", "event_type": "mailbox_read", "timestamp": "2026-12-25T08:30:00Z", "tenant_id": "t1", "subject_id": "u1", "client_id": "cli-9", "grant_id": "g-1", "outcome": "success", "interactive": False, "asn": "AS200", "resource": "inbox"},
            ]
        }
        self.assertEqual(self._row(correlator.correlate_events(payload, ["CHAIN-003"]), "CHAIN-003")["status"], "alert")
        # Different tenant must not alert.
        other = json.loads(json.dumps(payload))
        other["events"][1]["tenant_id"] = "t2"
        self.assertEqual(self._row(correlator.correlate_events(other, ["CHAIN-003"]), "CHAIN-003")["status"], "clean")

    def test_chain_004_008_009_010_011_012_014_016_positive_and_negative(self):
        # CHAIN-004: webhook pivot positive vs approved negative.
        p4 = {
            "events": [
                {"source": "delivery_log", "event_type": "webhook_delivery", "timestamp": "2026-12-25T11:10:00Z", "tenant_id": "t1", "integration_id": "int-1", "destination_fingerprint": "fp-ext", "outcome": "success"},
                {"source": "connector_audit", "event_type": "destination_changed", "timestamp": "2026-12-25T11:00:00Z", "tenant_id": "t1", "integration_id": "int-1", "destination_fingerprint": "fp-ext", "change_record_id": "CHG-4"},
            ]
        }
        self.assertEqual(self._row(correlator.correlate_events(p4, ["CHAIN-004"]), "CHAIN-004")["status"], "alert")
        p4["approved_changes"] = [{"chain_id": "CHAIN-004", "change_record_id": "CHG-4", "tenant_id": "t1", "integration_id": "int-1", "destination_fingerprint": "fp-ext"}]
        self.assertEqual(self._row(correlator.correlate_events(p4, ["CHAIN-004"]), "CHAIN-004")["status"], "clean")

        # CHAIN-008: validly signed release from unapproved workflow.
        p8 = {
            "policy": {"approved_release_workflows": ["org/repo/.github/workflows/release.yml"]},
            "events": [
                {"source": "cicd_audit", "event_type": "build_completed", "timestamp": "2026-12-25T12:00:00Z", "artifact_digest": "sha256:abc", "workflow_ref": "org/repo/.github/workflows/pr-test.yml", "git_ref": "refs/pull/42/merge", "environment_approved": False},
                {"source": "admission_audit", "event_type": "deployment_admission", "timestamp": "2026-12-25T12:05:00Z", "artifact_digest": "sha256:abc", "admission_decision": "allow", "signature_valid": True},
            ],
        }
        self.assertEqual(self._row(correlator.correlate_events(p8, ["CHAIN-008"]), "CHAIN-008")["status"], "alert")

        # CHAIN-009: private response served to different tenant.
        p9 = {
            "events": [
                {"source": "edge_proxy_audit", "event_type": "request_routed", "timestamp": "2026-12-25T12:00:00Z", "edge_request_id": "req-1", "request_tenant_id": "t-a", "cache_hit": True},
                {"source": "response_owner_audit", "event_type": "response_served", "timestamp": "2026-12-25T12:00:01Z", "edge_request_id": "req-1", "request_tenant_id": "t-a", "response_owner_tenant_id": "t-b", "cache_scope": "private", "outcome": "success"},
            ]
        }
        self.assertEqual(self._row(correlator.correlate_events(p9, ["CHAIN-009"]), "CHAIN-009")["status"], "alert")

        # CHAIN-010: async export completed after grant expired.
        p10 = {
            "events": [
                {"source": "grant_audit", "event_type": "grant_issued", "timestamp": "2026-12-25T10:00:00Z", "grant_id": "gr-1", "tenant_id": "t-a", "expires_at": "2026-12-25T10:30:00Z"},
                {"source": "worker_execution_audit", "event_type": "export_delivered", "timestamp": "2026-12-25T11:00:00Z", "job_id": "job-1", "grant_id": "gr-1", "object_tenant_id": "t-a", "recipient_tenant_id": "t-a", "outcome": "success"},
            ]
        }
        self.assertEqual(self._row(correlator.correlate_events(p10, ["CHAIN-010"]), "CHAIN-010")["status"], "alert")

        # CHAIN-011: pre-existing KMS grant before snapshot share STILL alerts.
        p11 = {
            "policy": {"approved_org_accounts": ["acct-prod"]},
            "events": [
                {"source": "kms_audit", "event_type": "kms_preexisting_grant", "timestamp": "2026-12-24T00:00:00Z", "kms_key_id": "key-1", "target_account_id": "acct-ext"},
                {"source": "storage_snapshot_audit", "event_type": "snapshot_shared", "timestamp": "2026-12-25T12:00:00Z", "source_account_id": "acct-prod", "target_account_id": "acct-ext", "snapshot_id": "snap-1", "kms_key_id": "key-1"},
                {"source": "storage_snapshot_audit", "event_type": "snapshot_copied", "timestamp": "2026-12-25T12:05:00Z", "target_account_id": "acct-ext", "snapshot_id": "snap-1", "outcome": "success"},
            ],
        }
        res11 = correlator.correlate_events(p11, ["CHAIN-011"])
        self.assertEqual(self._row(res11, "CHAIN-011")["status"], "alert")
        self.assertTrue(self._row(res11, "CHAIN-011")["findings"][0]["confirmed_transfer"])

        # CHAIN-012: Kubernetes workload-identity drift accessing cloud secrets.
        p12 = {
            "events": [
                {"source": "k8s_audit", "event_type": "workload_identity_bound", "timestamp": "2026-12-25T12:00:00Z", "cluster_id": "c1", "namespace": "app", "service_account": "sa1", "workload_uid": "w1", "cloud_role_arn": "arn:example:role/secret-reader"},
                {"source": "cloud_data_audit", "event_type": "secret_accessed", "timestamp": "2026-12-25T12:02:00Z", "workload_uid": "w1", "cloud_role_arn": "arn:example:role/secret-reader", "resource": "prod-db-creds", "outcome": "success"},
            ]
        }
        self.assertEqual(self._row(correlator.correlate_events(p12, ["CHAIN-012"]), "CHAIN-012")["status"], "alert")

        # CHAIN-014: selective telemetry class loss despite healthy heartbeat.
        p14 = {
            "events": [
                {"source": "telemetry_heartbeat", "event_type": "heartbeat", "timestamp": "2026-12-25T12:00:00Z", "tenant_id": "t1", "source_id": "src-1", "interval_id": "iv-1", "healthy": True},
                {"source": "source_counter", "event_type": "class_count", "timestamp": "2026-12-25T12:05:00Z", "tenant_id": "t1", "source_id": "src-1", "event_class": "iam_admin", "interval_id": "iv-1", "count": 20},
                {"source": "archive_receipt", "event_type": "class_receipt", "timestamp": "2026-12-25T12:06:00Z", "tenant_id": "t1", "source_id": "src-1", "event_class": "iam_admin", "interval_id": "iv-1", "count": 0},
            ]
        }
        self.assertEqual(self._row(correlator.correlate_events(p14, ["CHAIN-014"]), "CHAIN-014")["status"], "alert")

        # CHAIN-016: CUI derivative loses marking and replicates outside enclave.
        p16 = {
            "policy": {"authorized_cui_boundaries": ["usg-enclave"]},
            "events": [
                {"source": "lineage_audit", "event_type": "derivative_created", "timestamp": "2026-12-25T12:00:00Z", "source_asset_id": "doc-1", "derivative_asset_id": "idx-1", "source_marking": "CUI", "inherited_marking": "UNLABELED"},
                {"source": "boundary_audit", "event_type": "asset_replicated", "timestamp": "2026-12-25T12:05:00Z", "derivative_asset_id": "idx-1", "destination_boundary": "commercial-tier", "outcome": "success"},
            ],
        }
        self.assertEqual(self._row(correlator.correlate_events(p16, ["CHAIN-016"]), "CHAIN-016")["status"], "alert")

    def test_correlator_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            correlator.correlate_events({"events": []}, chain_ids=["CHAIN-999"])
        with self.assertRaises(ValueError):
            correlator.correlate_events({"events": [{"source": "s", "event_type": "e", "timestamp": "not-a-ts"}]})
        with tempfile.TemporaryDirectory() as temp:
            real = Path(temp) / "events.json"
            real.write_text('{"events": []}', encoding="utf-8")
            link = Path(temp) / "link.json"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                correlator.correlate_events_file(link)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "defensive_suite", *args], cwd=ROOT,
                              capture_output=True, text=True, timeout=30, check=False)

    def test_all_commands_and_formats(self):
        with tempfile.TemporaryDirectory() as temp:
            events_file = Path(temp) / "events.json"
            events_file.write_text(json.dumps({"events": []}), encoding="utf-8")
            for fmt in ("json", "md"):
                for args in (
                    ("gcp-plan", "--project", "example-project"),
                    ("hygiene-scan", temp),
                    ("hygiene-scan", "--target", temp),
                    ("threats", "--scope", "all"),
                    ("chains", "--scope", "all"),
                    ("correlate", "--events", str(events_file)),
                    ("self-check",),
                ):
                    with self.subTest(args=args, format=fmt):
                        proc = self.run_cli(*args, "--format", fmt)
                        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                        if fmt == "json":
                            json.loads(proc.stdout)
                        else:
                            self.assertTrue(proc.stdout.startswith("#"))

    def test_cli_chains_and_correlate_smoke(self):
        proc_chains = self.run_cli("chains", "--scope", "usg", "--priority", "P0", "--format", "json")
        self.assertEqual(proc_chains.returncode, 0, proc_chains.stderr)
        chain_rows = json.loads(proc_chains.stdout)
        self.assertEqual(len(chain_rows), 18)
        self.assertTrue(all("usg" in c["scopes"] and c["priority"] == "P0" for c in chain_rows))

        with tempfile.TemporaryDirectory() as temp:
            events_file = Path(temp) / "correlate_sample.json"
            events_file.write_text(
                json.dumps(
                    {
                        "events": [
                            {"source": "telemetry_heartbeat", "event_type": "heartbeat", "timestamp": "2026-12-25T12:00:00Z", "tenant_id": "t1", "source_id": "src-1", "interval_id": "iv-1", "healthy": True},
                            {"source": "source_counter", "event_type": "class_count", "timestamp": "2026-12-25T12:05:00Z", "tenant_id": "t1", "source_id": "src-1", "event_class": "iam_admin", "interval_id": "iv-1", "count": 10},
                            {"source": "archive_receipt", "event_type": "class_receipt", "timestamp": "2026-12-25T12:06:00Z", "tenant_id": "t1", "source_id": "src-1", "event_class": "iam_admin", "interval_id": "iv-1", "count": 0},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            proc_corr = self.run_cli("correlate", "--events", str(events_file), "--chain", "CHAIN-014", "--format", "json")
            self.assertEqual(proc_corr.returncode, 0, proc_corr.stderr)
            report = json.loads(proc_corr.stdout)
            self.assertEqual(report["summary"]["alerts"], 1)
            self.assertEqual(report["results"][0]["status"], "alert")

            bad_chain = self.run_cli("correlate", "--events", str(events_file), "--chain", "CHAIN-999")
            self.assertEqual(bad_chain.returncode, 2)
            self.assertNotIn("Traceback", bad_chain.stderr)

    def test_hygiene_scan_positional_and_target_flag_equivalence(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "empty.bak").write_bytes(b"")
            pos = self.run_cli("hygiene-scan", temp, "--format", "json")
            flag = self.run_cli("hygiene-scan", "--target", temp, "--format", "json")
            self.assertEqual(pos.returncode, 0, pos.stderr)
            self.assertEqual(flag.returncode, 0, flag.stderr)
            pos_data = json.loads(pos.stdout)
            flag_data = json.loads(flag.stdout)
            self.assertEqual(pos_data["finding_count"], flag_data["finding_count"])
            self.assertEqual(pos_data["files_scanned"], flag_data["files_scanned"])
            self.assertGreater(pos_data["finding_count"], 0)

            both = self.run_cli("hygiene-scan", temp, "--target", temp, "--format", "json")
            self.assertEqual(both.returncode, 2)
            self.assertNotIn("Traceback", both.stderr)

            neither = self.run_cli("hygiene-scan", "--format", "json")
            self.assertEqual(neither.returncode, 2)
            self.assertNotIn("Traceback", neither.stderr)

    def test_cli_self_check_with_denylist_file_and_env(self):
        absent_file_token = "absent-" + "synthetic-" + "file-token"
        absent_env_token = "absent-" + "synthetic-" + "env-token"
        with tempfile.TemporaryDirectory() as temp:
            denylist_path = Path(temp) / "custom_denylist.txt"
            denylist_path.write_text(absent_file_token + "\n", encoding="utf-8")
            proc = self.run_cli("self-check", "--denylist-file", str(denylist_path), "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["release_hygiene"]["denylist_terms"], 1)

            env = dict(os.environ)
            env[guard.DENYLIST_ENV_VAR] = absent_env_token
            proc_env = subprocess.run(
                [sys.executable, "-m", "defensive_suite", "self-check", "--format", "json"],
                cwd=ROOT, capture_output=True, text=True, timeout=30, check=False, env=env,
            )
            self.assertEqual(proc_env.returncode, 0, proc_env.stderr + proc_env.stdout)
            payload_env = json.loads(proc_env.stdout)
            self.assertTrue(payload_env["passed"])
            self.assertEqual(payload_env["release_hygiene"]["denylist_terms"], 1)

            # Confirm a matching term via env var fails self-check and redacts the path.
            env_hit = dict(os.environ)
            env_hit[guard.DENYLIST_ENV_VAR] = "acme-secret-corp"
            proc_hit = subprocess.run(
                [sys.executable, "-m", "defensive_suite", "self-check", "--format", "json"],
                cwd=ROOT, capture_output=True, text=True, timeout=30, check=False, env=env_hit,
            )
            self.assertEqual(proc_hit.returncode, 2)
            payload_hit = json.loads(proc_hit.stdout)
            self.assertFalse(payload_hit["passed"])
            self.assertTrue(any(i["issue"] == "restricted_identifier" and i["path"] == "[redacted-path]"
                                for i in payload_hit["release_hygiene"]["issues"]))

    def test_cli_invalid_input_exit(self):
        for args in (("gcp-plan", "--project", "bad"), ("gcp-plan", "--project", "example-project", "--execute"),
                     ("threats", "--mitre", "invalid"), ("hygiene-scan", "./directory-does-not-exist"),
                     ("hygiene-scan", "--target", "./directory-does-not-exist"),
                     ("self-check", "--denylist-file", "./missing-denylist.txt")):
            with self.subTest(args=args):
                proc = self.run_cli(*args)
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)

    def test_cli_findings_do_not_mean_failed_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "empty.bak").write_bytes(b"")
            result = self.run_cli("hygiene-scan", temp)
        self.assertEqual(result.returncode, 0)
        self.assertGreater(json.loads(result.stdout)["finding_count"], 0)

    def test_cli_scope_and_mitre(self):
        proc = self.run_cli("threats", "--scope", "network", "--mitre", "T1552")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(all("network" in t["scopes"] for t in json.loads(proc.stdout)))


if __name__ == "__main__":
    unittest.main()
