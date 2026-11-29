#!/usr/bin/env python3
"""Shared helpers for the one-carver-per-folder tools."""

from __future__ import annotations
from Tools._common import sha256_file, write_json

from pathlib import Path

from Tools._pe import is_dotnet

__all__ = ["sha256_file", "write_json", "is_dotnet"]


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
