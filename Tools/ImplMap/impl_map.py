#!/usr/bin/env python3
"""Carve ImplMap (P/Invoke) references from .NET samples."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

import json

from Tools._versions import CARVER_SCHEMA_VERSION
from Tools.Pipeline.reuse import can_reuse, output_version
from Tools._carver_common import (carve_result, is_dotnet, iter_samples,
                                   parse_dnfile, sha256_file, table_too_large,
                                   write_json, write_marker)

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DEFAULT_SAMPLES = ROOT / "Samples"
DEFAULT_OUT = ROOT / "Data"
KIND = "ImplMap"


def carve_pe(pe) -> dict:
    if pe.net is None or pe.net.mdtables is None:
        return carve_result()
    if table_too_large(getattr(pe.net.mdtables, "ImplMap", None)):
        return carve_result(error="table_too_large: ImplMap")
    values = set()
    for item in pe.net.mdtables.ImplMap or []:
        name = str(getattr(item, "ImportName", "") or "")
        scope = getattr(item, "ImportScope", None)
        row = getattr(scope, "row", None)
        dll = str(getattr(row, "Name", "") or "")
        if dll and name:
            values.add(f"{dll}!{name}")
    return carve_result(values)


def carve(path: Path, data: bytes | None = None) -> dict:
    pe, error = parse_dnfile(path, data)
    if error is not None:
        if data is None:
            digest = sha256_file(path)
            sys.stderr.write(f"WARNING: {KIND} parse failed for {path} "
                             f"({digest}): {error}\n")
        return carve_result(error=error)
    return carve_pe(pe)


def main() -> int:
    parser = argparse.ArgumentParser(description="Carve ImplMap references")
    parser.add_argument("--samples-root", type=Path, default=DEFAULT_SAMPLES)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()

    samples_root = args.samples_root.resolve()
    out_root = args.out.resolve()
    processed = 0
    reused = 0
    old_versions = set()
    classes = set()
    for class_name, path in iter_samples(samples_root):
        sha256 = sha256_file(path)
        out_path = out_root / class_name / KIND / f"{sha256}.json"
        if args.reuse and not args.refresh and out_path.is_file():
            try:
                existing = json.loads(out_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = None
            ok, _reason = can_reuse(existing, sha256, CARVER_SCHEMA_VERSION)
            if ok:
                reused += 1
                classes.add(class_name)
                continue
            if existing is not None:
                old_versions.add(str(output_version(existing)))
        result = carve(path)
        if not result["ok"] or result["values"] or is_dotnet(path):
            payload = {
                "schema_version": 1,
                "sha256": sha256,
                "kind": KIND,
                "producer": "impl_map",
                "status": "ok" if result["ok"] else "error",
                "error": result["error"],
                "fields": {"values": result["values"],
                           "producer_version": CARVER_SCHEMA_VERSION},
            }
            write_json(out_path, payload)
            processed += 1
        classes.add(class_name)
    if old_versions:
        print(f"schema changed {sorted(old_versions)[0]}->{CARVER_SCHEMA_VERSION}: "
              f"reran {processed + reused} samples (not only new)")
    print(f"carved {processed} samples (reused {reused}) into {out_root}")
    for class_name in sorted(classes):
        write_marker(out_root / class_name / KIND)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
