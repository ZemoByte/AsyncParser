#!/usr/bin/env python3
"""Static structural counts for .NET samples.

Writes Data/Structure/<sha256>.json. No sample is executed or loaded as code.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
from Tools._versions import STRUCTURE_SCHEMA_VERSION
from Tools.Pipeline.reuse import can_reuse, output_version
from Tools._carver_common import (iter_samples, parse_dnfile, parse_pefile,
                                   sha256_file, write_json, write_marker)
from Tools._pe import is_dotnet

KIND = "Structure"


def _table_len(metadata, name: str) -> int:
    table = getattr(metadata, name, None)
    if table is None:
        return 0
    try:
        return len(table)
    except TypeError:
        return sum(1 for _ in table)


def _count_resources(node) -> int:
    entries = getattr(node, "entries", None)
    if not entries:
        return 0
    total = 0
    for entry in entries:
        directory = getattr(entry, "directory", None)
        if directory is not None:
            total += _count_resources(directory)
        if getattr(entry, "data", None) is not None:
            total += 1
    return total


def carve(path: Path, data: bytes | None = None) -> dict:
    fields = {
        "type_count": 0,
        "method_count": 0,
        "typeref_count": 0,
        "memberref_count": 0,
        "implmap_count": 0,
        "importtable_count": 0,
        "resource_count": 0,
        "section_count": 0,
        "file_size": path.stat().st_size,
        "entropy_max": 0.0,
        "entropy_mean": 0.0,
    }
    pe, error = parse_dnfile(path, data)
    if error is not None:
        fields["parse_error"] = error[:500]
    else:
        metadata = getattr(getattr(pe, "net", None), "mdtables", None)
        if metadata is not None:
            fields["type_count"] = _table_len(metadata, "TypeDef")
            fields["method_count"] = _table_len(metadata, "MethodDef")
            fields["typeref_count"] = _table_len(metadata, "TypeRef")
            fields["memberref_count"] = _table_len(metadata, "MemberRef")
            fields["implmap_count"] = _table_len(metadata, "ImplMap")

    native, error = parse_pefile(path, data)
    if error is not None:
        fields["pe_parse_error"] = error[:500]
    else:
        try:
            fields["section_count"] = len(native.sections)
            entropies = [section.get_entropy() for section in native.sections]
            if entropies:
                fields["entropy_max"] = round(max(entropies), 6)
                fields["entropy_mean"] = round(sum(entropies) / len(entropies), 6)
            fields["importtable_count"] = sum(
                len(entry.imports)
                for entry in getattr(native, "DIRECTORY_ENTRY_IMPORT", [])
            )
            resource = getattr(native, "DIRECTORY_ENTRY_RESOURCE", None)
            fields["resource_count"] = _count_resources(resource) if resource else 0
        finally:
            native.close()
    return fields


def main() -> int:
    parser = argparse.ArgumentParser(description="Carve structural counts")
    parser.add_argument("--samples-root", type=Path, default=ROOT / "Samples")
    parser.add_argument("--out", type=Path, default=ROOT / "Data")
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    out_root = args.out.resolve()
    samples_root = args.samples_root.resolve()
    processed = 0
    reused = 0
    old_versions = set()
    for _class_name, path in iter_samples(samples_root):
        sha256 = sha256_file(path)
        out_path = out_root / KIND / f"{sha256}.json"
        if args.reuse and not args.refresh and out_path.is_file():
            try:
                existing = json.loads(out_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = None
            ok, _reason = can_reuse(existing, sha256, STRUCTURE_SCHEMA_VERSION)
            if ok:
                reused += 1
                continue
            if existing is not None:
                old_versions.add(str(output_version(existing)))
        fields = carve(path)
        error = fields.get("parse_error") or fields.get("pe_parse_error")
        if not error and not is_dotnet(path):
            continue
        payload = {
            "schema_version": 1,
            "sha256": sha256,
            "kind": KIND,
            "producer": "structure",
            "status": "error" if error else "ok",
            "error": error,
            "fields": {**fields,
                       "producer_version": STRUCTURE_SCHEMA_VERSION},
        }
        write_json(out_path, payload)
        processed += 1
    if old_versions:
        print(f"schema changed {sorted(old_versions)[0]}->{STRUCTURE_SCHEMA_VERSION}: "
              f"reran {processed + reused} samples (not only new)")
    write_marker(out_root / KIND)
    print(f"structured {processed} .NET samples (reused {reused}) into {out_root / KIND}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
