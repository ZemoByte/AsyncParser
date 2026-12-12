#!/usr/bin/env python3
"""Compare the single metadata pass with the four reference carvers."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from Tools._carver_common import iter_samples, sha256_file
from Tools.Metadata.metadata_pass import KINDS, process_sample
from Tools.AssemblyRef import assembly_ref
from Tools.ImplMap import impl_map
from Tools.MemberRef import member_ref
from Tools.TypeRef import type_ref

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DEFAULT_SAMPLES = ROOT / "Samples"
DEFAULT_DATA = ROOT / "Data"
DEFAULT_OUT = ROOT / "Data" / "Audit" / "phase42c_parity.json"
MODULES = {"TypeRef": type_ref, "MemberRef": member_ref,
           "AssemblyRef": assembly_ref, "ImplMap": impl_map}


def compare_results(old: dict, new: dict) -> list[dict]:
    """Compare the three fields consumed by the feature matrix per carver."""
    mismatches = []
    for kind in MODULES:
        for field in ("ok", "error", "values"):
            if old[kind].get(field) != new[kind].get(field):
                mismatches.append({"kind": kind, "field": field,
                                   "old": old[kind].get(field),
                                   "new": new[kind].get(field)})
    return mismatches


def main() -> int:
    parser = argparse.ArgumentParser(description="Metadata-pass parity harness")
    parser.add_argument("--samples-root", type=Path, default=DEFAULT_SAMPLES)
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--all", action="store_true",
                        help="include samples without existing carved files")
    args = parser.parse_args()

    samples = []
    for class_name, path in iter_samples(args.samples_root.resolve()):
        sha256 = sha256_file(path)
        if not args.all and not any(
                (args.data_root / class_name / kind / f"{sha256}.json").is_file()
                for kind in MODULES):
            continue
        samples.append((class_name, path, sha256))
    if args.limit:
        samples = samples[:args.limit]

    old_times = {kind: 0.0 for kind in MODULES}
    new_time = 0.0
    compared = 0
    field_mismatches = 0
    sample_mismatches = 0
    details = []
    for class_name, path, sha256 in samples:
        old = {}
        for kind, module in MODULES.items():
            started = time.perf_counter()
            old[kind] = module.carve(path)
            old_times[kind] += time.perf_counter() - started
        started = time.perf_counter()
        new = process_sample(path)
        new_time += time.perf_counter() - started
        compared += 1
        bad = compare_results(old, new)
        field_mismatches += len(bad)
        if bad:
            sample_mismatches += 1
            details.append({"sha256": sha256, "class": class_name,
                            "path": str(path), "mismatches": bad})

    payload = {
        "phase": "42C",
        "samples": len(samples),
        "compared": compared,
        "fields_per_sample": len(MODULES) * 3,
        "field_mismatches": field_mismatches,
        "sample_mismatches": sample_mismatches,
        "mismatches": details,
        "timings_seconds": {
            "old_per_kind": old_times,
            "old_total": sum(old_times.values()),
            "new_single_pass": new_time,
            "old_ms_per_sample": (1000 * sum(old_times.values()) / compared) if compared else None,
            "new_ms_per_sample": (1000 * new_time / compared) if compared else None,
            "saved_ms_per_sample": (1000 * (sum(old_times.values()) - new_time) / compared) if compared else None,
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(json.dumps({key: payload[key] for key in
                      ("samples", "compared", "field_mismatches",
                       "sample_mismatches", "timings_seconds")}, indent=1))
    return 0 if field_mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
