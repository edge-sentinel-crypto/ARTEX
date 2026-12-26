"""Release hygiene checks for the defensive additions, not an offensive scanner."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

DENYLIST_ENV_VAR = "DEFENSIVE_SUITE_DENYLIST"
README_SECTION_HEADER = "## Defensive Blue-Team Suite"


def load_denylist(
    denylist_file: str | Path | None = None,
    env_var: str = DENYLIST_ENV_VAR,
) -> tuple[str, ...]:
    """Load optional caller-supplied denylist terms from a local file or env var.

    Returns an empty tuple by default so no private or org-specific terms are
    embedded in the public repository.
    """
    terms: set[str] = set()
    if denylist_file is not None:
        path = Path(denylist_file)
        if not path.exists() or path.is_symlink() or not path.is_file():
            raise ValueError("Denylist file must be an existing regular non-symlink file.")
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                terms.add(stripped.lower())
    raw_env = os.environ.get(env_var, "")
    if raw_env:
        for chunk in raw_env.replace("\n", ",").split(","):
            stripped = chunk.strip()
            if stripped:
                terms.add(stripped.lower())
    return tuple(sorted(terms))


def restricted_identifier_present(data: bytes, denylist: Sequence[str] = ()) -> bool:
    """Return True if any caller-supplied denylist term appears in data (case-insensitive)."""
    if not denylist:
        return False
    lower = data.lower()
    for term in denylist:
        needle = term.strip().lower().encode("utf-8")
        if needle and needle in lower:
            return True
    return False


def owned_paths(root: Path) -> list[Path]:
    paths = [root / name for name in ("docs/DEFENSIVE_THREAT_MATRIX.md",
                                     "docs/DEFENSIVE_SUITE.md", "tests/test_defensive_suite.py",
                                     "tests/__init__.py", "rules/sigma/README.md")]
    for name in ("defensive_suite", "rules/sigma"):
        paths.extend(p for p in (root / name).rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")
    return sorted(set(paths))


def _extract_readme_section(data: bytes) -> bytes | None:
    text = data.decode("utf-8", errors="replace")
    marker = README_SECTION_HEADER
    start = text.find("\n" + marker + "\n")
    if start != -1:
        start += 1
    elif text.startswith(marker + "\n"):
        start = 0
    else:
        return None
    end = text.find("\n## ", start + len(marker))
    section = text[start:] if end == -1 else text[start:end]
    return section.encode("utf-8")


def scan_owned_files(
    root: Path,
    denylist_file: str | Path | None = None,
    denylist: Sequence[str] | None = None,
) -> dict:
    terms = tuple(t.strip().lower() for t in denylist if t.strip()) if denylist is not None else load_denylist(denylist_file)
    errors = []
    paths = owned_paths(root)
    checked = 0
    for path in paths:
        checked += 1
        name = path.relative_to(root).as_posix()
        if not path.is_file() or path.is_symlink():
            errors.append({"path": name, "issue": "missing_or_symlink"})
            continue
        data = path.read_bytes()
        if restricted_identifier_present(name.encode() + b"\n" + data, terms):
            errors.append({"path": "[redacted-path]", "issue": "restricted_identifier"})
        if any(chr(cp).encode() in data for cp in (0x2013, 0x2014)):
            errors.append({"path": name, "issue": "non_ascii_dash"})

    readme_path = root / "README.md"
    if readme_path.exists():
        checked += 1
        if not readme_path.is_file() or readme_path.is_symlink():
            errors.append({"path": "README.md", "issue": "missing_or_symlink"})
        else:
            section = _extract_readme_section(readme_path.read_bytes())
            if section is None:
                errors.append({"path": "README.md", "issue": "missing_readme_section"})
            else:
                if restricted_identifier_present(section, terms):
                    errors.append({"path": "[redacted-path]", "issue": "restricted_identifier"})
                if any(chr(cp).encode() in section for cp in (0x2013, 0x2014)):
                    errors.append({"path": "README.md", "issue": "non_ascii_dash"})

    return {
        "files_checked": checked,
        "denylist_terms": len(terms),
        "passed": not errors,
        "issues": errors,
    }
