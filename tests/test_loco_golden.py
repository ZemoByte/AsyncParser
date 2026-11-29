#!/usr/bin/env python3
"""Golden characterization of the three LOCO diagnostic implementations.

The three functions answer different questions and return different
structures.  This test pins each one on the same synthetic six-row matrix so
that a future consolidation cannot change them silently.  The bootstrap and
LightGBM models are stubbed for speed; folds, predictions, thresholds and
metrics are real.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np
import tlsh
from scipy.sparse import csr_matrix

from Tools.Models import baseline, diagnostics, evaluate

FIXTURE = Path(__file__).with_name("loco_golden.json")


def fast_model():
    import lightgbm as lgb
    return lgb.LGBMClassifier(n_estimators=10, learning_rate=0.2,
                              num_leaves=4, random_state=42, n_jobs=1,
                              verbosity=-1)


def fake_bootstrap(y_true, y_pred, y_score, groups, iterations=200, seed=42):
    return {"precision": [0.25, 0.5, 0.75], "recall": [0.2, 0.4, 0.6],
            "f1": [0.1, 0.3, 0.5], "pr_auc": [0.4, 0.6, 0.8],
            "roc_auc": [0.5, 0.7, 0.9]}


def fake_fpr(pred, groups, iterations=200, seed=42):
    return [0.1, 0.2, 0.3]


def synthetic_split(start: int, stop: int) -> dict:
    return {
        "X": X[start:stop],
        "X_struct": STRUCT[start:stop],
        "y": Y[start:stop],
        "groups": GROUPS[start:stop],
        "sha256": SHAS[start:stop],
        "vocab_size": 3,
    }


def build_data(root: Path) -> None:
    data = root / "Data"
    (data / "Clusters").mkdir(parents=True)
    for index in range(len(Y)):
        digest = tlsh.hash((f"payload-{index}-" * 50).encode())
        (data / "Clusters" / f"{index}.json").write_text(json.dumps(
            {"sha256": str(SHAS[index]), "fields": {"tlsh": digest}}))
    conn = sqlite3.connect(data / "DataSet.db")
    try:
        conn.execute("CREATE TABLE dataset (sha256 TEXT, lbl_sts TEXT, "
                     "sug_fam TEXT, obf_lvl TEXT)")
        for index in range(len(Y)):
            conn.execute("INSERT INTO dataset VALUES (?,?,?,?)",
                         (str(SHAS[index]), "verified", "AsyncRAT",
                          "obfuscated" if index % 2 else "plain"))
        conn.commit()
    finally:
        conn.close()


def run_baseline() -> dict:
    return baseline.run_loco({
        "X": X, "X_struct": STRUCT, "y": Y, "groups": GROUPS,
        "sha256": SHAS, "vocab_size": 3,
    })


def run_evaluate(data: Path) -> dict:
    with mock.patch.object(evaluate, "DATA", data), \
            mock.patch.object(evaluate, "make_model", fast_model), \
            mock.patch.object(evaluate, "bootstrap_ci", fake_bootstrap):
        return evaluate.run_loco({
            "X": X, "X_struct": STRUCT, "y": Y, "groups": GROUPS,
            "sha256": SHAS, "vocab_size": 3,
        })


def run_diagnostics(data: Path, root: Path) -> dict:
    policy = STRUCT[:, [0, 1, 2, 3, 4, 5, 6, 9, 10]]
    all_data = {
        "full": {"train": synthetic_split(0, 2),
                 "val": synthetic_split(2, 4),
                 "test": synthetic_split(4, 6)},
        "policy": {"train": {"X_struct": policy[0:2]},
                   "val": {"X_struct": policy[2:4]},
                   "test": {"X_struct": policy[4:6]}},
    }
    with mock.patch.object(diagnostics, "DATA", data), \
            mock.patch.object(diagnostics, "make_model", fast_model), \
            mock.patch.object(diagnostics, "bootstrap_fpr", fake_fpr), \
            mock.patch.object(baseline, "bootstrap_ci", fake_bootstrap), \
            mock.patch.object(baseline, "ROOT", root):
        return diagnostics.run_loco(all_data, True, "gold", "golden-run")


def build_outputs(root: Path) -> dict:
    data = root / "Data"
    build_data(root)
    return {
        "baseline": run_baseline(),
        "evaluate": run_evaluate(data),
        "diagnostics": run_diagnostics(data, root),
    }


def serialise(payload: dict) -> dict:
    return json.loads(json.dumps(payload, sort_keys=True))


ROWS = 6
X = csr_matrix(np.array([
    [1, 0, 1], [0, 1, 0],
    [1, 1, 0], [0, 0, 1],
    [1, 0, 0], [0, 1, 1],
], dtype=np.float32))
Y = np.array([0, 1, 0, 1, 0, 1])
GROUPS = np.array(["c1", "c1", "c2", "c2", "c3", "c3"])
SHAS = np.array([f"{index:064d}" for index in range(ROWS)])
STRUCT = np.zeros((ROWS, 11), dtype=np.float32)
STRUCT[:, 4] = [1, 2, 3, 4, 5, 6]
STRUCT[:, 8] = [100, 200, 300, 400, 500, 600]


class LocoGoldenTests(unittest.TestCase):
    def test_all_three_outputs_match_the_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            actual = build_outputs(Path(directory))
        self.assertEqual(serialise(actual),
                         json.loads(FIXTURE.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
