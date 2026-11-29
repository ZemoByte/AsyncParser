#!/usr/bin/env python3
"""Convert the frozen joblib models to packaged native LightGBM assets.

The training corpus is not distributed. Provenance is recorded honestly as
legacy/partial; this script never retrains a model.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import joblib

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DATA = ROOT / "Data"
MODELS = DATA / "Models"
ASSETS = SCRIPT_DIR / "assets"
THRESHOLD = 0.559
SEED = 42


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
        raise RuntimeError("frozen joblib artifacts missing; refusing to retrain")
    script_hash = file_sha256(Path(__file__))
    input_hashes = {"capability_joblib": file_sha256(cap_path),
                    "family_joblib": file_sha256(fam_path)}
    frozen = joblib.load(cap_path)
    family_frozen = joblib.load(fam_path)
    common = {
        "feature_set": "capability_vocab_only",
        "structural_policy": None,
        "provenance_status": "legacy_frozen_unverified",
        "original_script_tracked": False,
        "current_export_script_sha256": script_hash,
        "input_hashes": input_hashes,
        "seed": SEED,
        "export_command": " ".join(sys.argv),
    }
    capability = save_native(ASSETS / "capability", frozen["model"], {
        **common,
        "schema": "capability_model_v2",
        "model_type": "lightgbm-text",
        "vocab_size": frozen["vocab_size"],
        "feature_names": frozen["feature_names"],
        "threshold": frozen["threshold"],
        "threshold_exact": frozen.get("threshold_exact"),
        "threshold_source": frozen.get("threshold_source"),
        "abstain_threshold": frozen["abstain_threshold"],
        "run_id": frozen["run_id"],
        "script_sha256": frozen["script_sha256"],
        "trained_at": frozen.get("trained_at"),
    })
    family = save_native(ASSETS / "family_asyncrat_xworm",
                         family_frozen["model"], {
        **common,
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
    provenance = {
        "provenance_status": "legacy_frozen_unverified",
        "original_script_sha256": frozen["script_sha256"],
        "original_script_tracked": False,
        "original_script_validation": "not_tracked",
        "current_export_script_sha256": script_hash,
        "input_hashes": input_hashes,
        "seed": SEED,
        "versions": {"python": sys.version.split()[0],
                     "joblib": joblib.__version__},
        "command_line": sys.argv,
        "training_corpus_distributed": False,
        "unavailable_fields": ["training_command", "training_data_hash",
                               "full_environment_lock"],
    }
    (ASSETS / "provenance.json").write_text(
        json.dumps(provenance, indent=2), encoding="utf-8")
    print(json.dumps({"capability": capability["model_file"],
                      "family": family["model_file"],
                      "threshold": capability["threshold"],
                      "abstain_threshold": capability["abstain_threshold"],
                      "run_id": capability["run_id"],
                      "provenance": "legacy_frozen_unverified"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
