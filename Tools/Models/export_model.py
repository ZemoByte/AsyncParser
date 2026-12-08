#!/usr/bin/env python3
"""Convert the current joblib models to packaged native LightGBM assets.

Stage 1 is retrained locally by baseline.py and can be reproduced from the
local feature matrices. Stage 2 remains the legacy frozen diagnostic artifact.
The dataset gate is recomputed from Data/DataSet.db and recorded in every
manifest; no manifest can claim PASS without that evidence.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

import joblib

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DATA = ROOT / "Data"
MODELS = DATA / "Models"
ASSETS = SCRIPT_DIR / "assets"
THRESHOLD = 0.559
SEED = 42

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from Tools._gate import evaluate_gate


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def combined_sha256(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def git_commit() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
            text=True, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() or None


def package_versions() -> dict[str, str | None]:
    versions = {}
    for name in ("lightgbm", "numpy", "scipy", "scikit-learn", "joblib"):
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def save_native(base: Path, model, metadata: dict) -> dict:
    base.parent.mkdir(parents=True, exist_ok=True)
    booster = model.booster_ if hasattr(model, "booster_") else model
    text_path = base.with_suffix(".txt")
    booster.save_model(str(text_path))
    manifest = {"model_file": text_path.name, "format": "lightgbm-text",
                **metadata}
    base.with_suffix(".json").write_text(json.dumps(manifest, indent=2),
                                         encoding="utf-8")
    return manifest


def main() -> int:
    cap_path = MODELS / "capability.joblib"
    fam_path = MODELS / "family_asyncrat_xworm.joblib"
    if not cap_path.is_file() or not fam_path.is_file():
        raise RuntimeError("model joblib artifacts missing; refusing to export")
    script_hash = file_sha256(Path(__file__))
    input_hashes = {"capability_joblib": file_sha256(cap_path),
                    "family_joblib": file_sha256(fam_path)}
    frozen = joblib.load(cap_path)
    family_frozen = joblib.load(fam_path)

    gate = evaluate_gate(DATA)
    gate_status = "PASS" if gate["overall"] else "FAIL"
    gate_evidence = {
        **gate,
        "source": "Data/DataSet.db",
        "computed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    training_data = [DATA / "Features" / name
                     for name in ("train.npz", "val.npz", "test.npz",
                                  "metadata.json", "feature_names.json")]
    missing = [str(path) for path in training_data if not path.is_file()]
    if missing:
        raise RuntimeError(f"missing training artifacts: {', '.join(missing)}")
    training_data_sha256 = combined_sha256(training_data)

    stage1_common = {
        "feature_set": "capability_vocab_only",
        "structural_policy": None,
        "provenance_status": "stage1_reproducible_local",
        "original_script_tracked": True,
        "original_script_sha256": frozen["script_sha256"],
        "current_export_script_sha256": script_hash,
        "training_script": "Tools/Models/baseline.py",
        "training_script_sha256": file_sha256(
            ROOT / "Tools" / "Models" / "baseline.py"),
        "training_command": ("python3 Tools/Models/baseline.py "
                             "--save-capability Data/Models/capability.joblib"),
        "training_data_sha256": training_data_sha256,
        "input_hashes": input_hashes,
        "training_reproducible": True,
        "seed": SEED,
        "git_commit": git_commit(),
        "export_command": " ".join(sys.argv),
        "gate_status": gate_status,
        "gate_evidence": gate_evidence,
    }
    stage2_common = {
        "feature_set": "capability_vocab_only",
        "structural_policy": None,
        "provenance_status": "legacy_frozen_unverified",
        "original_script_tracked": False,
        "original_script_sha256": family_frozen["script_sha256"],
        "current_export_script_sha256": script_hash,
        "input_hashes": input_hashes,
        "training_reproducible": False,
        "seed": SEED,
        "git_commit": git_commit(),
        "export_command": " ".join(sys.argv),
        "gate_status": gate_status,
        "gate_evidence": gate_evidence,
    }
    capability = save_native(ASSETS / "capability", frozen["model"], {
        **stage1_common,
        "schema": "capability_model_v2",
        "model_type": "lightgbm-text",
        "vocab_size": frozen["vocab_size"],
        "feature_names": frozen["feature_names"],
        "threshold": frozen["threshold"],
        "threshold_exact": frozen.get("threshold_exact"),
        "threshold_source": frozen.get("threshold_source"),
        "abstain_threshold": frozen["abstain_threshold"],
        "abstain_source": frozen.get("abstain_source"),
        "run_id": frozen["run_id"],
        "script_sha256": frozen["script_sha256"],
        "trained_at": frozen.get("trained_at"),
        "training_rows": frozen.get("training_rows"),
        "positive_rows": frozen.get("positive_rows"),
    })
    family = save_native(ASSETS / "family_asyncrat_xworm",
                         family_frozen["model"], {
        **stage2_common,
        "schema": "family_model_v2",
        "model_type": "lightgbm-text",
        "vocab_size": family_frozen["vocab_size"],
        "feature_names": family_frozen["feature_names"],
        "classes": family_frozen["classes"],
        "diagnostic": True,
        "n_test": 29,
        "note": "diagnostic AsyncRAT vs XWorm only; not a family model",
        "run_id": family_frozen["run_id"],
        "script_sha256": family_frozen["script_sha256"],
        "trained_at": family_frozen.get("trained_at"),
    })
    allowlist = {
        "algorithm": "sha256",
        "models": {
            "capability.txt": file_sha256(ASSETS / "capability.txt"),
            "family_asyncrat_xworm.txt":
                file_sha256(ASSETS / "family_asyncrat_xworm.txt"),
        },
    }
    (ASSETS / "model_allowlist.json").write_text(
        json.dumps(allowlist, indent=2), encoding="utf-8")
    asset_hashes = {
        name: file_sha256(ASSETS / name)
        for name in ("capability.json", "capability.txt",
                     "family_asyncrat_xworm.json",
                     "family_asyncrat_xworm.txt",
                     "model_allowlist.json")
    }
    provenance = {
        "provenance_status": ("stage1_reproducible_local; "
                              "stage2_legacy_frozen_unverified"),
        "training_reproducible": True,
        "stage1": {
            "provenance_status": "stage1_reproducible_local",
            "training_reproducible": True,
            "training_command": stage1_common["training_command"],
            "training_script": stage1_common["training_script"],
            "training_script_sha256": stage1_common["training_script_sha256"],
            "original_script_sha256": stage1_common["original_script_sha256"],
            "training_data_sha256": training_data_sha256,
            "input_hashes": input_hashes,
            "threshold": frozen["threshold"],
            "threshold_exact": frozen.get("threshold_exact"),
            "threshold_source": frozen.get("threshold_source"),
            "abstain_threshold": frozen["abstain_threshold"],
            "seed": SEED,
        },
        "stage2": {
            "provenance_status": "legacy_frozen_unverified",
            "training_reproducible": False,
            "original_script_sha256": family_frozen["script_sha256"],
            "input_hashes": input_hashes,
            "seed": SEED,
        },
        "current_export_script_sha256": script_hash,
        "git_commit": git_commit(),
        "versions": {"python": sys.version.split()[0],
                     "implementation": platform.python_implementation(),
                     "joblib": joblib.__version__,
                     "packages": package_versions()},
        "command_line": sys.argv,
        "training_corpus_distributed": False,
        "unavailable_fields": ["full_environment_lock"],
        "asset_hashes": asset_hashes,
        "model_files_changed": True,
        "gate_status": gate_status,
        "gate_evidence": gate_evidence,
    }
    (ASSETS / "provenance.json").write_text(
        json.dumps(provenance, indent=2), encoding="utf-8")
    print(json.dumps({"capability": capability["model_file"],
                      "family": family["model_file"],
                      "threshold": capability["threshold"],
                      "abstain_threshold": capability["abstain_threshold"],
                      "run_id": capability["run_id"],
                      "gate_status": gate_status,
                      "gate_stage1": gate["stage1"]["ok"],
                      "gate_stage2": gate["stage2"]["ok"],
                      "provenance": provenance["provenance_status"]},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
