#!/usr/bin/env python3
"""Validate shipped model assets, allowlist, provenance and references."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ASSETS = SCRIPT_DIR / "assets"
MANIFESTS = ("capability.json", "family_asyncrat_xworm.json")
TEXT_MODELS = ("capability.txt", "family_asyncrat_xworm.txt")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_gate(manifest: dict, name: str, problems: list[str]) -> None:
    status = manifest.get("gate_status")
    evidence = manifest.get("gate_evidence")
    if status not in ("PASS", "FAIL"):
        problems.append(f"{name}: invalid gate_status")
        return
    if not isinstance(evidence, dict):
        problems.append(f"{name}: missing gate_evidence")
        return
    stage1 = evidence.get("stage1") if isinstance(evidence.get("stage1"), dict) else {}
    stage2 = evidence.get("stage2") if isinstance(evidence.get("stage2"), dict) else {}
    stage1_ok = stage1.get("ok") is True
    stage2_ok = stage2.get("ok") is True
    if status == "PASS" and not (stage1_ok and stage2_ok):
        problems.append(f"{name}: PASS without passing gate evidence")
    if status == "FAIL" and stage1_ok and stage2_ok:
        problems.append(f"{name}: FAIL despite passing gate evidence")


def main() -> int:
    problems: list[str] = []
    allowlist_path = ASSETS / "model_allowlist.json"
    try:
        allowlist = json.loads(allowlist_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"FAIL: cannot read allowlist: {exc}")
        return 1
    models = allowlist.get("models") if isinstance(allowlist, dict) else None
    if not isinstance(models, dict):
        problems.append("allowlist has no models mapping")
        models = {}
    for name in TEXT_MODELS:
        path = ASSETS / name
        if not path.is_file():
            problems.append(f"missing model text: {name}")
        elif models.get(name) != sha256(path):
            problems.append(f"allowlist mismatch: {name}")
    manifests: dict[str, dict] = {}
    for name in MANIFESTS:
        path = ASSETS / name
        if not path.is_file():
            problems.append(f"missing manifest: {name}")
            continue
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            problems.append(f"invalid manifest {name}: {exc}")
            continue
        manifests[name] = manifest
        for key in ("model_file", "vocab_size", "feature_names"):
            if key not in manifest:
                problems.append(f"{name}: missing {key}")
        if manifest.get("vocab_size") != len(manifest.get("feature_names") or []):
            problems.append(f"{name}: feature_names length mismatch")
        model_file = manifest.get("model_file")
        if model_file not in TEXT_MODELS:
            problems.append(f"{name}: unexpected model_file {model_file!r}")
        elif models.get(model_file) != sha256(ASSETS / model_file):
            problems.append(f"{name}: model file hash mismatch")
        if manifest.get("feature_set") != "capability_vocab_only":
            problems.append(f"{name}: feature_set is not explicit")
        if manifest.get("structural_policy") is not None:
            problems.append(f"{name}: structural_policy must be null")
        check_gate(manifest, name, problems)
        if name == "capability.json":
            if manifest.get("training_reproducible") is not True:
                problems.append(f"{name}: training_reproducible must be true")
            if manifest.get("provenance_status") != "stage1_reproducible_local":
                problems.append(f"{name}: unexpected provenance_status")
            for key in ("training_script_sha256", "training_data_sha256"):
                if not manifest.get(key):
                    problems.append(f"{name}: missing {key}")
        if name == "family_asyncrat_xworm.json":
            if manifest.get("training_reproducible") is not False:
                problems.append(f"{name}: training_reproducible must be false")
            if manifest.get("provenance_status") != "legacy_frozen_unverified":
                problems.append(f"{name}: unexpected provenance_status")
    provenance_path = ASSETS / "provenance.json"
    try:
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        problems.append(f"invalid provenance: {exc}")
        provenance = {}
    stage1 = provenance.get("stage1") if isinstance(provenance.get("stage1"), dict) else {}
    stage2 = provenance.get("stage2") if isinstance(provenance.get("stage2"), dict) else {}
    if stage1.get("training_reproducible") is not True:
        problems.append("provenance: stage1 training_reproducible must be true")
    if stage2.get("training_reproducible") is not False:
        problems.append("provenance: stage2 training_reproducible must be false")
    expected = sha256(SCRIPT_DIR / "export_model.py")
    if provenance.get("current_export_script_sha256") != expected:
        problems.append("provenance: export script hash is stale")
    asset_hashes = provenance.get("asset_hashes")
    if not isinstance(asset_hashes, dict):
        problems.append("provenance: missing asset_hashes")
    else:
        for name, expected_hash in asset_hashes.items():
            path = ASSETS / name
            if not path.is_file():
                problems.append(f"provenance: missing asset {name}")
            elif sha256(path) != expected_hash:
                problems.append(f"provenance: stale asset hash {name}")
    statuses = {manifest.get("gate_status") for manifest in manifests.values()}
    if provenance.get("gate_status") not in ("PASS", "FAIL"):
        problems.append("provenance: invalid gate_status")
    elif statuses and statuses != {provenance.get("gate_status")}:
        problems.append("provenance: gate_status mismatch")
    references_path = ASSETS / "family_references.json"
    if references_path.is_file():
        try:
            references = json.loads(references_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            problems.append(f"invalid family references: {exc}")
        else:
            rows = references.get("references") if isinstance(references, dict) else None
            if not isinstance(rows, list) or not rows:
                problems.append("family references: empty or invalid")
            else:
                for row in rows:
                    if not isinstance(row, dict) or not all(
                            key in row for key in ("sha256", "family", "tlsh")):
                        problems.append("family references: row schema")
                        break
                    if row["family"] not in ("AsyncRAT", "XWorm"):
                        problems.append("family references: unexpected family")
                        break
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}")
        return 1
    print(f"assets: ok ({len(TEXT_MODELS)} models, allowlist and provenance)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
