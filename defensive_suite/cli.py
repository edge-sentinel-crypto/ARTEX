"""Standalone opt-in CLI; no connection to ARTEX autonomous offensive tooling."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from . import chain_catalog as chains_mod
from . import chain_correlator as correlator
from . import exposure_hygiene_audit as hygiene
from . import gcp_posture_audit as gcp
from . import threat_catalog as catalog
from .guardrails import validate_suite


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Authorized read-only defensive review. No network calls by default.")
    commands = result.add_subparsers(dest="command", required=True)
    cloud = commands.add_parser("gcp-plan", help="Plan bounded read-only SDK queries; explicit opt-in execution")
    cloud.add_argument("--project", required=True)
    cloud.add_argument("--freshness", default="24h")
    cloud.add_argument("--log-limit", type=int, default=25)
    cloud.add_argument("--bucket")
    cloud.add_argument("--subnet")
    cloud.add_argument("--region")
    cloud.add_argument("--sink-name")
    cloud.add_argument("--execute", action="store_true")
    cloud.add_argument("--authorized", action="store_true", help="Confirm written authorization for this project")
    cloud.add_argument("--timeout", type=int, default=30)

    scan = commands.add_parser("hygiene-scan", help="Passive scan of explicitly authorized local directories")
    scan.add_argument("target_dir", nargs="?", help="Authorized local directory to scan")
    scan.add_argument("--target", dest="target_flag", help="Authorized local directory to scan (alias for positional target_dir)")
    scan.add_argument("--backup-dir")
    scan.add_argument("--backup-baseline-bytes", type=int)
    scan.add_argument("--log-dir")
    scan.add_argument("--http-headers-file")
    scan.add_argument("--service-status-file")
    scan.add_argument("--acl-snapshot-file")
    scan.add_argument("--expected-service", action="append", default=[])
    scan.add_argument("--stale-hours", type=float, default=24)
    scan.add_argument("--max-file-bytes", type=int, default=2_097_152)
    scan.add_argument("--max-files", type=int, default=10000)

    threats = commands.add_parser("threats", help="Query defensive concepts and controls")
    threats.add_argument("--scope", choices=("network", "customer", "usg", "all"), default="all")
    threats.add_argument("--mitre")

    chains = commands.add_parser("chains", help="Query multi-step defensive attack chains")
    chains.add_argument("--scope", choices=("network", "customer", "usg", "all"), default="all")
    chains.add_argument("--priority", choices=("P0", "P1", "P2"))

    correlate = commands.add_parser("correlate", help="Run offline multi-step chain correlation on normalized JSON events")
    correlate.add_argument("--events", required=True, help="Path to normalized JSON event stream")
    correlate.add_argument("--chain", action="append", dest="chain_ids", help="Optional repeatable chain ID filter (e.g. CHAIN-001)")

    check = commands.add_parser("self-check", help="Validate bundled catalogs, rule structures, ATT&CK 20.2 tags, links and hygiene")
    check.add_argument("--denylist-file", help="Optional local newline-delimited denylist file (never committed)")

    for command in (cloud, scan, threats, chains, correlate, check):
        command.add_argument("--format", choices=("json", "md"), default="json")
    return result


def self_check(denylist_file: str | Path | None = None) -> dict:
    return validate_suite(catalog.ROOT, denylist_file=denylist_file)


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "gcp-plan":
            plan = gcp.build_audit_plan(
                args.project,
                args.freshness,
                args.log_limit,
                args.bucket,
                args.subnet,
                args.region,
                args.sink_name,
            )
            report = gcp.run_audit_plan(plan, args.execute, args.authorized, args.timeout)
            text = gcp.format_report_markdown(report) if args.format == "md" else gcp.format_report_json(report)
            code = 0 if report["complete"] else 2
        elif args.command == "hygiene-scan":
            if args.target_dir and args.target_flag:
                raise ValueError("Specify either positional target_dir or --target, not both.")
            target_dir = args.target_flag if args.target_flag is not None else args.target_dir
            if not target_dir:
                raise ValueError("A target directory is required via positional target_dir or --target.")
            report = hygiene.run_hygiene_scan(
                target_dir,
                backup_dir=args.backup_dir,
                backup_baseline_bytes=args.backup_baseline_bytes,
                log_dir=args.log_dir,
                http_headers_file=args.http_headers_file,
                max_file_bytes=args.max_file_bytes,
                service_status_file=args.service_status_file,
                expected_services=tuple(args.expected_service),
                stale_hours=args.stale_hours,
                max_files=args.max_files,
                acl_snapshot_file=args.acl_snapshot_file,
            )
            text = hygiene.format_report_markdown(report) if args.format == "md" else hygiene.format_report_json(report)
            code = 2 if report.errors else 0
        elif args.command == "threats":
            threats = catalog.query_threats(args.scope, args.mitre)
            text = catalog.format_threats_markdown(threats) if args.format == "md" else json.dumps(threats, indent=2) + "\n"
            code = 0
        elif args.command == "chains":
            chain_items = chains_mod.query_chains(args.scope, args.priority)
            text = (
                chains_mod.format_chains_markdown(chain_items)
                if args.format == "md"
                else json.dumps(chain_items, indent=2) + "\n"
            )
            code = 0
        elif args.command == "correlate":
            report = correlator.correlate_events_file(args.events, chain_ids=args.chain_ids)
            text = (
                correlator.format_correlation_markdown(report)
                if args.format == "md"
                else correlator.format_correlation_json(report)
            )
            code = 0
        else:
            result = self_check(denylist_file=args.denylist_file)
            text = json.dumps(result, indent=2) + "\n"
            if args.format == "md":
                text = "# Defensive suite self-check\n\n```json\n" + text + "```\n"
            code = 0 if result["passed"] else 2
        sys.stdout.write(text)
        return code
    except (ValueError, OSError, TypeError, KeyError) as error:
        # Avoid reflecting filesystem paths, credentials, or untrusted exception data.
        print(
            json.dumps(
                {
                    "error": "Invalid input or unreadable audit data; review documented schema and access.",
                    "kind": type(error).__name__,
                }
            ),
            file=sys.stderr,
        )
        return 2
