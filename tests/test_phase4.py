#!/usr/bin/env python3
"""Synthetic tests for Phase 4 LOCO/abstention/explainability/Stage 2."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np
from scipy.sparse import csr_matrix

REPO = Path(__file__).resolve().parents[1]
from Tools.Models import evaluate


def write_split(path: Path, rows: list[int], offset: int) -> None:
    matrix = csr_matrix(np.arange(len(rows) * 2).reshape(len(rows), 2))
    np.savez(
        path,
        X_data=matrix.data,
        X_indices=matrix.indices,
        X_indptr=matrix.indptr,
        X_shape=np.array(matrix.shape),
        X_struct=np.array([[row] for row in rows], dtype=float),
        y=np.array([row % 2 for row in rows]),
        groups=np.array([f"c{offset + row}" for row in rows]),
        sha256=np.array([f"{offset + row:064d}" for row in rows]),
        vocab_size=np.array([2]),
    )


class LoadAllTests(unittest.TestCase):
    def test_combines_train_val_test_in_order(self):
        with tempfile.TemporaryDirectory() as directory:
            features = Path(directory)
            write_split(features / "train.npz", [0, 1], offset=0)
            write_split(features / "val.npz", [2], offset=10)
            write_split(features / "test.npz", [3, 4], offset=20)
            with mock.patch.object(evaluate, "FEATURES", features):
                data = evaluate.load_all()
        self.assertEqual(data["X"].shape, (5, 2))
        self.assertEqual(data["X_struct"].shape, (5, 1))
        self.assertEqual(data["y"].tolist(), [0, 1, 0, 1, 0])
        self.assertEqual(data["groups"].tolist(),
                         ["c0", "c1", "c12", "c23", "c24"])
        self.assertEqual(data["sha256"].tolist(),
                         [f"{0:064d}", f"{1:064d}", f"{12:064d}",
                          f"{23:064d}", f"{24:064d}"])
        self.assertEqual(data["vocab_size"], 2)
        self.assertEqual(data["train_sha"].tolist(),
                         [f"{0:064d}", f"{1:064d}"])


class LocoFoldTests(unittest.TestCase):
    def test_every_cluster_is_held_out_once(self):
        data = {"groups": np.array(["c1", "c1", "c2", "c3", "c3", "c3"]),
                "y": np.array([1, 1, 0, 1, 1, 0])}
        folds = evaluate.loco_folds(data)
        self.assertEqual([fold[0] for fold in folds], ["c1", "c2", "c3"])
        for _cluster, train_idx, test_idx in folds:
            self.assertFalse(set(train_idx) & set(test_idx))
            self.assertEqual(len(train_idx) + len(test_idx), len(data["y"]))

    def test_positive_only_filter(self):
        data = {"groups": np.array(["c1", "c2", "c3"]),
                "y": np.array([1, 0, 1])}
        self.assertEqual([fold[0] for fold in evaluate.loco_folds(data, True)],
                         ["c1", "c3"])


class AbstentionTests(unittest.TestCase):
    def test_threshold_uses_fifth_percentile(self):
        values = list(range(1, 101))
        self.assertEqual(evaluate.choose_threshold(values), 5)
        self.assertEqual(evaluate.choose_threshold([]), 1)

    def test_threshold_is_at_least_one(self):
        self.assertEqual(evaluate.choose_threshold([0, 0, 0]), 1)


class TemplateTests(unittest.TestCase):
    def test_template_contains_features_and_neighbour(self):
        text = evaluate.template_sentence(
            ["System.Net.Sockets.Socket::Connect", "System.IO.File::ReadAllBytes"],
            "a" * 64, 42)
        self.assertIn("System.Net.Sockets.Socket::Connect", text)
        self.assertIn("distance 42", text)
        self.assertIn("a" * 12, text)

    def test_missing_neighbour(self):
        text = evaluate.template_sentence(["X"], "", None)
        self.assertIn("no nonzero features" if not any(["X"]) else "references X",
                      text)
        self.assertIn("none", text)
        self.assertIn("n/a", text)


class Stage2Tests(unittest.TestCase):
    def test_confident_xworm(self):
        self.assertEqual(
            evaluate.stage2_decision(["XWorm", "XWorm"], "XWorm", 40),
            "XWorm")

    def test_quasar_abstains(self):
        self.assertEqual(
            evaluate.stage2_decision(["QuasarRAT", "QuasarRAT"],
                                     "QuasarRAT", 10),
            "abstain")

    def test_disagreement_abstains(self):
        self.assertEqual(
            evaluate.stage2_decision(["DcRat", "DcRat"], "AsyncRAT", 10),
            "abstain")

    def test_venom_confident(self):
        self.assertEqual(
            evaluate.stage2_decision(["VenomRAT", "VenomRAT"],
                                     "VenomRAT", 30),
            "VenomRAT")


if __name__ == "__main__":
    unittest.main()
