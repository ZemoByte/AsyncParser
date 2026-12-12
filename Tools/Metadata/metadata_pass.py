#!/usr/bin/env python3
"""One-pass .NET metadata extraction for TypeRef/MemberRef/AssemblyRef/ImplMap.

The four legacy carvers remain the reference implementation. This module parses
each PE once and calls their ``carve_pe`` functions, so output values are
produced by the same logic rather than a second implementation.
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from Tools._carver_common import (
    carve_result,
    is_dotnet,
    iter_samples,
    parse_dnfile,
    sha256_file,
    write_json,
    write_marker,
)
from Tools._versions import CARVER_SCHEMA_VERSION
from Tools.ImplMap import impl_map
from Tools.MemberRef import member_ref
from Tools.AssemblyRef import assembly_ref
from Tools.Pipeline.reuse import can_reuse, output_version
from Tools.TypeRef import type_ref

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DEFAULT_SAMPLES = ROOT / "Samples"
DEFAULT_OUT = ROOT / "Data"
KINDS = (
    ("TypeRef", type_ref, "type_ref"),
    ("MemberRef", member_ref, "member_ref"),
    ("AssemblyRef", assembly_ref, "assembly_ref"),
    ("ImplMap", impl_map, "impl_map"),
)


def process_sample(path: Path) -> dict:
    """Return the four carver result shapes from one dnfile parse."""
    pe, error = parse_dnfile(path)
    if error is not None:
        return {kind: carve_result(error=error) for kind, _module, _producer in KINDS}
    return {kind: module.carve_pe(pe) for kind, module, _producer in KINDS}


def _payload(sha256: str, kind: str, producer: str, result: dict) -> dict:
    return {
        "schema_version": 1,
        "sha256": sha256,
        "kind": kind,
        "producer": producer,
        "status": "ok" if result["ok"] else "error",
        "error": result["error"],
        "fields": {"values": result["values"],
                   "producer_version": CARVER_SCHEMA_VERSION},
    }


def _process_one(class_name: str, path: Path) -> tuple[str, str, dict, bool]:
    sha256 = sha256_file(path)
    return class_name, sha256, process_sample(path), is_dotnet(path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Single-pass metadata extraction")
    parser.add_argument("--samples-root", type=Path, default=DEFAULT_SAMPLES)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()

    samples_root = args.samples_root.resolve()
    out_root = args.out.resolve()
    tasks = list(iter_samples(samples_root))
    pending = []
    reused = 0
    old_versions = set()
    for class_name, path in tasks:
        sha256 = sha256_file(path)
        paths = {kind: out_root / class_name / kind / f"{sha256}.json"
                 for kind, _module, _producer in KINDS}
        if args.reuse and not args.refresh and all(p.is_file() for p in paths.values()):
            reusable = True
            for kind, _module, _producer in KINDS:
                existing = None
                try:
                    existing = json.loads(paths[kind].read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    pass
                ok, _reason = can_reuse(existing, sha256, CARVER_SCHEMA_VERSION)
                if not ok:
                    reusable = False
                    if existing is not None:
                        old_versions.add(str(output_version(existing)))
                    break
            if reusable:
                reused += 1
                continue
        pending.append((class_name, path))

    results = []
    if args.workers > 1 and len(pending) > 1:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {pool.submit(_process_one, class_name, path):
                       (class_name, path) for class_name, path in pending}
            for future in as_completed(futures):
                results.append(future.result())
    else:
        results = [_process_one(class_name, path) for class_name, path in pending]

    processed = 0
    classes = {class_name for class_name, _path in tasks}
    for class_name, sha256, per_kind, dotnet in results:
        for kind, _module, producer in KINDS:
            result = per_kind[kind]
            if not result["ok"] or result["values"] or dotnet:
                write_json(out_root / class_name / kind / f"{sha256}.json",
                           _payload(sha256, kind, producer, result))
                processed += 1
    for class_name in sorted(classes):
        for kind, _module, _producer in KINDS:
            write_marker(out_root / class_name / kind)
    if old_versions:
        print(f"schema changed {sorted(old_versions)[0]}->{CARVER_SCHEMA_VERSION}: "
              f"reran {processed} outputs")
    print(f"metadata pass: {len(results)} samples / {processed} outputs "
          f"(reused {reused}, workers {args.workers})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
