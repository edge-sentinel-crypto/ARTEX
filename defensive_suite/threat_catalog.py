"""Queryable defensive catalog and deterministic schema/link validation."""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "defensive_suite/catalog/defensive_ttp_matrix.json"
MITRE_RE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z")
SCOPES = {"network", "customer", "usg"}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON/YAML mapping key.")
        result[key] = value
    return result


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def load_catalog(path: Path = CATALOG) -> dict:
    return read_json(path)


def validate_catalog(catalog: dict, root: Path = ROOT) -> list[str]:
    errors = []
    if not isinstance(catalog, dict) or catalog.get("schema_version") != 1 or not isinstance(catalog.get("threats"), list):
        return ["Invalid catalog envelope."]
    ids, scopes = set(), set()
    for index, threat in enumerate(catalog["threats"]):
        label = f"entry {index}"
        if not isinstance(threat, dict):
            errors.append(label + ": expected object")
            continue
        tid = threat.get("id")
        if not isinstance(tid, str) or not re.fullmatch(r"DEF-[0-9]{3}", tid) or tid in ids:
            errors.append(label + ": invalid/duplicate ID")
        else:
            ids.add(tid)
        for field in ("title", "mechanics", "validation"):
            if not isinstance(threat.get(field), str) or not threat[field].strip():
                errors.append(label + ": missing " + field)
        for field in ("detection_telemetry", "preventive_controls", "references", "mitre_attack", "scopes"):
            values = threat.get(field)
            if not isinstance(values, list) or not values or not all(isinstance(v, str) and v for v in values):
                errors.append(label + ": invalid " + field)
        entry_scopes = threat.get("scopes", [])
        if isinstance(entry_scopes, list) and all(isinstance(s, str) for s in entry_scopes):
            scopes.update(entry_scopes)
            if not set(entry_scopes) <= SCOPES:
                errors.append(label + ": unknown scope")
        for tech in threat.get("mitre_attack", []) if isinstance(threat.get("mitre_attack"), list) else []:
            if not isinstance(tech, str) or not MITRE_RE.fullmatch(tech):
                errors.append(label + ": invalid ATT&CK identifier")
        if threat.get("priority") not in ("P0", "P1", "P2"):
            errors.append(label + ": invalid priority")
        rules = threat.get("sigma_rules")
        if not isinstance(rules, list):
            errors.append(label + ": invalid sigma_rules")
        else:
            for rule in rules:
                if not isinstance(rule, str) or not re.fullmatch(r"rules/sigma/[a-z0-9_]+\.yml", rule) or not (root / rule).is_file():
                    errors.append(label + ": missing/invalid Sigma link")
        controls = threat.get("control_mappings")
        if not isinstance(controls, dict) or not all(isinstance(controls.get(k), list) and all(isinstance(v, str) for v in controls[k]) for k in ("nist_800_53", "cmmc_2", "fedramp_high", "cisa_zero_trust")):
            errors.append(label + ": invalid control mappings")
    if not catalog["threats"]:
        errors.append("Catalog must contain at least one threat entry.")
    elif ids != {f"DEF-{i:03d}" for i in range(1, len(catalog["threats"]) + 1)}:
        errors.append("Catalog IDs must be contiguous starting at DEF-001.")
    if scopes != SCOPES:
        errors.append("Catalog must cover network, customer and usg.")
    return errors


def validate_rules(root: Path = ROOT) -> list[str]:
    errors, ids = [], set()
    rules = sorted((root / "rules/sigma").glob("*.yml"))
    if not rules:
        return ["No Sigma rules found."]
    for path in rules:
        try:
            # Bundled rules deliberately use the JSON subset of YAML 1.2.
            rule = read_json(path)
            for field in ("title", "id", "status", "logsource", "detection", "level"):
                if not rule.get(field):
                    raise ValueError("Required field missing")
            uid = uuid.UUID(rule["id"])
            if uid.version != 4 or rule["id"] in ids:
                raise ValueError("Invalid or duplicate rule UUID")
            ids.add(rule["id"])
            if not isinstance(rule["logsource"], dict) or not isinstance(rule["detection"], dict) or not isinstance(rule["detection"].get("condition"), str):
                raise ValueError("Invalid logsource/detection")
            if rule["status"] not in ("experimental", "test", "stable") or rule["level"] not in ("informational", "low", "medium", "high", "critical"):
                raise ValueError("Invalid status/severity")
        except (ValueError, TypeError, KeyError, AttributeError, OSError):
            errors.append(path.name + ": invalid Sigma structure")
    return errors


def query_threats(scope: str = "all", mitre: str | None = None) -> list[dict]:
    if scope not in SCOPES | {"all"}:
        raise ValueError("Unknown scope.")
    if mitre is not None and not MITRE_RE.fullmatch(mitre):
        raise ValueError("ATT&CK filter must be a technique ID, e.g. T1552 or T1552.001.")
    catalog = load_catalog()
    errors = validate_catalog(catalog)
    if errors:
        raise ValueError("Catalog validation failed: " + "; ".join(errors))
    return [t for t in catalog["threats"] if (scope == "all" or scope in t["scopes"]) and
            (mitre is None or any(m == mitre or m.startswith(mitre + ".") for m in t["mitre_attack"]))]


def format_threats_markdown(threats: list[dict]) -> str:
    lines = ["# Defensive threat catalog", "", "Mappings are illustrative; these are not exploit procedures or compliance certification."]
    for t in threats:
        lines += ["", f"## {t['id']}: {t['title']} ({t['priority']})",
                  "Scopes: " + ", ".join(t["scopes"]), "ATT&CK: " + ", ".join(t["mitre_attack"]), t["mechanics"],
                  "Signals:", *["- " + d for d in t["detection_telemetry"]],
                  "Controls:", *["- " + p for p in t["preventive_controls"]],
                  "Safe validation: " + t["validation"],
                  "Sigma: " + (", ".join(t["sigma_rules"]) or "No bundled rule; design telemetry-specific detection.")]
    return "\n".join(lines) + "\n"
