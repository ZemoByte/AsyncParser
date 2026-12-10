#!/usr/bin/env python3
"""Shared helpers for the one-carver-per-folder tools."""

from __future__ import annotations
from Tools._common import sha256_file, write_json

from pathlib import Path

import dnfile
import pefile

from Tools._pe import is_dotnet

__all__ = ["sha256_file", "write_json", "is_dotnet",
           "carve_result", "parse_dnfile", "parse_pefile", "table_too_large"]

MAX_VALUE_LENGTH = 4096
MAX_TABLE_ROWS = 200_000


def carve_result(values=(), error: str | None = None) -> dict:
    """Return the shared carver status/value/error shape."""
    cleaned = set()
    for value in values:
        text = str(value)
        if len(text) > MAX_VALUE_LENGTH:
            return {"ok": False, "values": [],
                    "error": f"value_too_long: {len(text)}"}
        cleaned.add(text)
    return {"ok": error is None, "values": sorted(cleaned),
            "error": error}


def table_too_large(table) -> bool:
    if table is None:
        return False
    try:
        return len(table) > MAX_TABLE_ROWS
    except TypeError:
        return True


def parse_dnfile(path: Path, data: bytes | None = None):
    """Parse a .NET PE from bytes when supplied, otherwise from disk."""
    try:
        parsed = dnfile.dnPE(data=data) if data is not None else dnfile.dnPE(str(path))
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
    return parsed, None


def parse_pefile(path: Path, data: bytes | None = None):
    """Parse a PE and its data directories from bytes when supplied."""
    try:
        parsed = pefile.PE(data=data, fast_load=True) if data is not None \
            else pefile.PE(str(path), fast_load=True)
        parsed.parse_data_directories()
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
    return parsed, None


def iter_samples(samples_root: Path):
    for class_dir in (samples_root / "AsyncRAT",
                      samples_root / "DcRat",
                      samples_root / "XWorm",
                      samples_root / "QuasarRAT",
                      samples_root / "VenomRAT",
                      samples_root / "OtherMalwares",
                      samples_root / "Benign",
                      samples_root / "_incoming"):
        if not class_dir.is_dir():
            continue
        # AsyncRAT and Benign keep their class-output directories; all other
        # families share OtherMalwares so the importer's class DBs remain
        # unchanged.
        output_class = class_dir.name if class_dir.name in {"AsyncRAT", "Benign"} else "OtherMalwares"
        for path in sorted(class_dir.iterdir()):
            if path.is_file():
                yield output_class, path




def write_marker(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ".done").write_text("done\n", encoding="utf-8")
