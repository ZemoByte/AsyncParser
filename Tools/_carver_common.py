#!/usr/bin/env python3
"""Shared helpers for the one-carver-per-folder tools."""

from __future__ import annotations
from Tools._common import sha256_file, write_json

from pathlib import Path

import dnfile
import pefile

from Tools._pe import is_dotnet

__all__ = ["sha256_file", "write_json", "is_dotnet",
           "carve_result", "parse_dnfile", "parse_pefile"]


def carve_result(values=(), error: str | None = None) -> dict:
    """Return the shared carver status/value/error shape."""
    return {"ok": error is None, "values": sorted(set(values)),
            "error": error}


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
                      samples_root / "OtherMalwares",
                      samples_root / "Benign"):
        if not class_dir.is_dir():
            continue
        for path in sorted(class_dir.iterdir()):
            if path.is_file():
                yield class_dir.name, path




def write_marker(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ".done").write_text("done\n", encoding="utf-8")
