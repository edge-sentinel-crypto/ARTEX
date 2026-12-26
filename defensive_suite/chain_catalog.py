"""Queryable multi-step attack chain registry and deterministic schema validator."""
from __future__ import annotations

import re
from pathlib import Path

from .threat_catalog import (
    MITRE_RE,
    ROOT,
    SCOPES,
    SUPERSEDED_MITRE_IDS,
    TAXONOMY_VERSION,
    load_catalog,
    read_json,
)

CHAINS_CATALOG = ROOT / "defensive_suite/catalog/multistep_attack_chains.json"
PRIORITIES = {"P0", "P1", "P2"}


def load_chains(path: Path = CHAINS_CATALOG) -> dict:
    return read_json(path)


def validate_chains(
    chains_doc: dict,
    threat_catalog: dict | None = None,
    root: Path = ROOT,
) -> list[str]:
    errors: list[str] = []
    if (
        not isinstance(chains_doc, dict)
        or chains_doc.get("schema_version") != 2
        or chains_doc.get("taxonomy_version") != TAXONOMY_VERSION
        or not isinstance(chains_doc.get("chains"), list)
    ):
        return ["Invalid chain catalog envelope (expected schema_version 2 and Enterprise ATT&CK 20.2)."]

    if threat_catalog is None:
        threat_catalog = load_catalog(root / "defensive_suite/catalog/defensive_ttp_matrix.json")
    valid_def_ids = {
        t["id"]
        for t in threat_catalog.get("threats", [])
        if isinstance(t, dict) and isinstance(t.get("id"), str)
    }

    ids: set[str] = set()
    scopes_seen: set[str] = set()
    for index, chain in enumerate(chains_doc["chains"]):
        label = f"chain {index}"
        if not isinstance(chain, dict):
            errors.append(label + ": expected object")
            continue
        cid = chain.get("id")
        if not isinstance(cid, str) or not re.fullmatch(r"CHAIN-[0-9]{3}", cid) or cid in ids:
            errors.append(label + ": invalid/duplicate ID")
        else:
            ids.add(cid)

        for field in ("title", "why_single_layer_misses"):
            if not isinstance(chain.get(field), str) or not chain[field].strip():
                errors.append(label + ": missing " + field)

        if chain.get("priority") not in PRIORITIES:
            errors.append(label + ": invalid priority")

        for field in ("scopes", "related_def_ids", "mitre_attack", "join_keys", "sigma_rules", "hardening_controls", "usg_controls"):
            values = chain.get(field)
            if not isinstance(values, list) or not values or not all(isinstance(v, str) and v.strip() for v in values):
                errors.append(label + ": invalid " + field)

        entry_scopes = chain.get("scopes", [])
        if isinstance(entry_scopes, list) and all(isinstance(s, str) for s in entry_scopes):
            scopes_seen.update(entry_scopes)
            if not set(entry_scopes) <= SCOPES:
                errors.append(label + ": unknown scope")

        for def_id in chain.get("related_def_ids", []) if isinstance(chain.get("related_def_ids"), list) else []:
            if def_id not in valid_def_ids:
                errors.append(label + ": unknown related_def_id " + str(def_id))

        for tech in chain.get("mitre_attack", []) if isinstance(chain.get("mitre_attack"), list) else []:
            if not isinstance(tech, str) or not MITRE_RE.fullmatch(tech):
                errors.append(label + ": invalid ATT&CK identifier")
            elif tech in SUPERSEDED_MITRE_IDS:
                errors.append(label + ": superseded ATT&CK identifier " + tech)

        for rule in chain.get("sigma_rules", []) if isinstance(chain.get("sigma_rules"), list) else []:
            if not isinstance(rule, str) or not re.fullmatch(r"rules/sigma/[a-z0-9_]+\.yml", rule) or not (root / rule).is_file():
                errors.append(label + ": missing/invalid Sigma link")

        stages = chain.get("stages")
        if not isinstance(stages, list) or len(stages) < 2:
            errors.append(label + ": stages must contain at least 2 ordered stages")
        else:
            for s_idx, stage in enumerate(stages, start=1):
                if not isinstance(stage, dict):
                    errors.append(f"{label} stage {s_idx}: expected object")
                    continue
                if stage.get("stage") != s_idx:
                    errors.append(f"{label} stage {s_idx}: stage numbering must be sequential starting at 1")
                for s_field in ("plane", "signal", "evidence_source"):
                    if not isinstance(stage.get(s_field), str) or not stage[s_field].strip():
                        errors.append(f"{label} stage {s_idx}: missing {s_field}")

    if not chains_doc["chains"]:
        errors.append("Chain catalog must contain at least one chain entry.")
    elif ids != {f"CHAIN-{i:03d}" for i in range(1, len(chains_doc["chains"]) + 1)}:
        errors.append("Chain IDs must be contiguous starting at CHAIN-001.")
    if scopes_seen != SCOPES:
        errors.append("Chain catalog must cover network, customer and usg.")
    return errors


def query_chains(scope: str = "all", priority: str | None = None) -> list[dict]:
    if scope not in SCOPES | {"all"}:
        raise ValueError("Unknown scope.")
    if priority is not None and priority not in PRIORITIES:
        raise ValueError("Priority must be P0, P1, or P2.")
    chains_doc = load_chains()
    errors = validate_chains(chains_doc)
    if errors:
        raise ValueError("Chain catalog validation failed: " + "; ".join(errors))
    return [
        c
        for c in chains_doc["chains"]
        if (scope == "all" or scope in c["scopes"]) and (priority is None or c["priority"] == priority)
    ]


def format_chains_markdown(chains: list[dict]) -> str:
    lines = [
        "# Multi-step defensive attack chains (Enterprise ATT&CK 20.2)",
        "",
        "Defensive event sequences for correlation and hardening; not observed incidents or exploit procedures.",
    ]
    for c in chains:
        lines += [
            "",
            f"## {c['id']}: {c['title']} ({c['priority']})",
            "Scopes: " + ", ".join(c["scopes"]),
            "Related DEF IDs: " + ", ".join(c["related_def_ids"]),
            "ATT&CK: " + ", ".join(c["mitre_attack"]),
            "Join keys: " + ", ".join(c["join_keys"]),
            "Why single-layer defenses miss it: " + c["why_single_layer_misses"],
            "Stages:",
            *[
                f"- Stage {s['stage']} [{s['plane']} / {s['evidence_source']}]: {s['signal']}"
                for s in c["stages"]
            ],
            "Sigma templates: " + ", ".join(c["sigma_rules"]),
            "Hardening controls:",
            *["- " + h for h in c["hardening_controls"]],
            "USG control alignment:",
            *["- " + u for u in c["usg_controls"]],
        ]
    return "\n".join(lines) + "\n"
