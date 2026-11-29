#!/usr/bin/env python3
"""E1 ablation: capability vs static CIL opcode profile on the frozen split.

Extension/ablation track only.  The CIL histogram is never added to the
frozen capability model, the gate or any label.  Reads frozen features and
the E1 cache; writes Data/Features/e1/e1_results.json.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix, hstack

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
from Tools.Models import baseline, pathb

DATA = ROOT / "Data"
FEATURES = DATA / "Features"
E1_DIR = FEATURES / "e1"
CACHE = E1_DIR / "il_features.json"
OUT = E1_DIR / "e1_results.json"
SEED = 42
HEADER = ("DIAGNOSTIC ONLY — E1 capability vs CIL ablation; extension track; "
          "gate FAIL; not a frozen detector feature")


def load_cache() -> dict:
    return json.loads(CACHE.read_text(encoding="utf-8"))


def opcode_vocabulary(shas: list[str], cache: dict) -> list[str]:
    """Vocabulary from the training rows only (project split rule)."""
    names: set[str] = set()
    for sha in shas:
        profile = cache["profiles"].get(str(sha)) or {}
        if profile.get("ok"):
            names.update(profile["histogram"])
    return sorted(names)


def il_matrix(shas: list[str], vocabulary: list[str],
              cache: dict) -> csr_matrix:
    index = {name: position for position, name in enumerate(vocabulary)}
    rows, columns, values = [], [], []
    for row, sha in enumerate(shas):
        profile = cache["profiles"].get(str(sha)) or {}
        for name, count in (profile.get("histogram") or {}).items():
            position = index.get(name)
            if position is None:
                continue
            rows.append(row)
            columns.append(position)
            values.append(np.log1p(float(count)))
    return csr_matrix(
        (np.asarray(values, dtype=np.float32),
         (np.asarray(rows, dtype=int), np.asarray(columns, dtype=int))),
        shape=(len(shas), len(vocabulary)))


def run(cache: dict) -> dict:
    splits = {name: baseline.load_split(FEATURES / f"{name}.npz")
              for name in ("train", "test")}
    train, test = splits["train"], splits["test"]
    vocabulary = opcode_vocabulary([str(value) for value in train["sha256"]],
                                   cache)
    x_train_cap = train["X"][:, :train["vocab_size"]].astype(np.float32)
    x_test_cap = test["X"][:, :test["vocab_size"]].astype(np.float32)
    x_train_il = il_matrix([str(value) for value in train["sha256"]],
                           vocabulary, cache)
    x_test_il = il_matrix([str(value) for value in test["sha256"]],
                          vocabulary, cache)
    y_train = np.asarray(train["y"], dtype=int)
    y_test = np.asarray(test["y"], dtype=int)
    groups = np.asarray([str(value) for value in test["groups"]])

    variants = {
        "capability_reference": (x_train_cap, x_test_cap),
        "il_only": (x_train_il, x_test_il),
        "capability_plus_il": (hstack([x_train_cap, x_train_il],
                                      format="csr"),
                               hstack([x_test_cap, x_test_il],
                                      format="csr")),
    }
    results = {}
    for name, (x_train, x_test) in variants.items():
        model = pathb.make_model("lightgbm")
        model.fit(x_train, y_train)
        score = np.asarray(model.predict_proba(x_test)[:, 1], dtype=float)
        pred = (score >= pathb.REFERENCE_THRESHOLD).astype(int)
        results[name] = pathb.score_block(y_test, pred, score, groups)

    profiles = [profile for profile in cache["profiles"].values()
                if profile.get("ok")]
    total_instructions = sum(profile["decoded_instructions"]
                             for profile in profiles)
    total_unknown = sum(profile["unknown_opcodes"] for profile in profiles)
    return {
        "header": HEADER,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds"),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "seed": SEED,
        "gate": "FAIL",
        "track": "extension/ablation — not the frozen detector feature",
        "parse": {
            "rows": cache["rows"],
            "parsed": cache["ok"],
            "failures": cache["failures"],
            "method_bodies": sum(profile["bodies"] for profile in profiles),
            "decoded_instructions": total_instructions,
            "unknown_opcodes": total_unknown,
            "unknown_rate": (total_unknown / total_instructions
                             if total_instructions else 0.0),
            "opcode_vocabulary": len(vocabulary),
            "vocabulary_fitted_on": "training split only",
        },
        "split": {"train_rows": int(len(train["y"])),
                  "test_rows": int(len(test["y"])),
                  "test_clusters": len(set(groups))},
        "models": results,
        "note": "same LightGBM settings and frozen cluster split as D1/D2; "
                "cluster-bootstrap 95% CIs on the held-out test; the frozen "
                "capability model and the gate are unchanged",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="E1 ablation (diagnostic)")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    cache = load_cache()
    payload = run(cache)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(args.out),
                      "parse": payload["parse"],
                      "f1": {name: round(block["f1"], 3)
                             for name, block in payload["models"].items()}},
                     indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
