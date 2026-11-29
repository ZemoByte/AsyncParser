#!/usr/bin/env python3
"""Convert the frozen joblib models to native LightGBM text + JSON manifests."""

from __future__ import annotations

import json
from pathlib import Path

import joblib

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DATA = ROOT / "Data"
MODELS = DATA / "Models"
THRESHOLD = 0.559


def save_native(base: Path, model, metadata: dict) -> dict:
    base.parent.mkdir(parents=True, exist_ok=True)
    booster = model.booster_ if hasattr(model, "booster_") else model
    text_path = base.with_suffix(".txt")
    booster.save_model(str(text_path))
    manifest = {"model_file": text_path.name, "format": "lightgbm-text",
                **metadata}
    base.with_suffix(".json").write_text(json.dumps(manifest, indent=2))
    return manifest


def main() -> int:
    cap_path = MODELS / "capability.joblib"
    fam_path = MODELS / "family_asyncrat_xworm.joblib"
    if not cap_path.is_file() or not fam_path.is_file():
        raise RuntimeError("frozen joblib artifacts missing; refusing to retrain")
    frozen = joblib.load(cap_path)
    family_frozen = joblib.load(fam_path)
    capability = save_native(MODELS / "capability", frozen["model"], {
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
        "feature_policy": "capability",
    })
    family = save_native(MODELS / "family_asyncrat_xworm",
                         family_frozen["model"], {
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
        "feature_policy": "capability",
    })
    print(json.dumps({"capability": capability["model_file"],
                      "family": family["model_file"],
                      "threshold": capability["threshold"],
                      "abstain_threshold": capability["abstain_threshold"],
                      "run_id": capability["run_id"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
