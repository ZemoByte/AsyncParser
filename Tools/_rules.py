#!/usr/bin/env python3
"""Resolved local YARA rule paths shared by the pipeline and voters."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULE_DIRS = {
    "elastic": ROOT / "Reference" / "Elastic" / "rules",
    "malpedia": ROOT / "Reference" / "Malpedia" / "rules",
}
OWN_RULES = ROOT / "Tools" / "Voters" / "OwnYara" / "asyncrat_own.yar"


def rule_files(kind: str) -> list[Path]:
    if kind == "own_yara":
        return [OWN_RULES] if OWN_RULES.is_file() else []
    directory = RULE_DIRS.get(kind)
    if directory is None or not directory.is_dir():
        return []
    pattern = "*.yar" if kind == "elastic" else "*/*.yar"
    return sorted(directory.glob(pattern))


def require_rule_files(kind: str) -> list[Path]:
    paths = rule_files(kind)
    if not paths:
        location = OWN_RULES if kind == "own_yara" else RULE_DIRS.get(kind)
        raise RuntimeError(f"required {kind} YARA rules not found: {location}")
    return paths
