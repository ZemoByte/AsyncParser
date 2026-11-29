#!/usr/bin/env python3
"""Synthetic tests for the Path B D/F helpers (frozen-data diagnostics)."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
from Tools.Models import pathb
from Tools.Report import pathb_tables


class GroupedFoldsTests(unittest.TestCase):
    def test_every_row_is_tested_once_and_groups_stay_whole(self):
        groups = np.array(["a", "a", "b", "b", "c", "c", "d", "d"])
        folds = pathb.grouped_folds(groups, 4, seed=7)
        seen = []
        for train_index, test_index in folds:
            train_groups = set(groups[train_index])
            test_groups = set(groups[test_index])
            self.assertFalse(train_groups & test_groups)
            self.assertTrue(test_groups)
            seen.extend(groups[test_index].tolist())
        self.assertEqual(sorted(seen), sorted(groups.tolist()))


class ThresholdTests(unittest.TestCase):
    def test_best_f1_threshold_prefers_the_cut_with_the_best_f1(self):
        y = np.array([0, 0, 0, 1, 1, 1])
        s = np.array([0.1, 0.2, 0.6, 0.7, 0.8, 0.9])
        self.assertGreater(pathb.best_f1_threshold(y, s),
                           pathb.best_f1_threshold(y, s, np.array([0.0])))

    def test_threshold_at_fpr_reports_validation_granularity(self):
        y = np.array([0] * 19 + [1] * 10)
        scores = np.linspace(0.0, 1.0, 29)
        chosen = pathb.threshold_at_fpr(y, scores, max_fpr=0.01)
        self.assertEqual(chosen["fpr"], 0.0)
        self.assertEqual(chosen["validation_negatives"], 19)
        self.assertAlmostEqual(chosen["smallest_nonzero_fpr"], 1 / 19)

    def test_threshold_at_fpr_never_uses_the_positive_class_only(self):
        chosen = pathb.threshold_at_fpr(np.array([1, 1, 1]), np.array(
            [0.1, 0.2, 0.3]))
        self.assertIsNone(chosen["threshold"])


class CalibrationTests(unittest.TestCase):
    def test_reliability_bins_count_every_row(self):
        y = np.array([0, 1, 1, 0, 1])
        s = np.array([0.1, 0.9, 0.8, 0.4, 0.55])
        bins = pathb.reliability_bins(y, s, n_bins=5)
        self.assertEqual(sum(row["n"] for row in bins), len(y))
        self.assertEqual(bins[0]["lower"], 0.0)
        self.assertEqual(bins[-1]["upper"], 1.0)


class CoverageTests(unittest.TestCase):
    def test_coverage_falls_as_the_floor_rises(self):
        combined = np.array([0, 100, 400, 900])
        y = np.array([0, 1, 1, 0])
        pred = np.array([0, 1, 1, 0])
        rows = pathb.coverage_accuracy(combined, y, pred, (0, 357, 1000))
        self.assertEqual([row["covered"] for row in rows], [4, 2, 0])
        self.assertEqual(rows[0]["accuracy"], 1.0)
        self.assertIsNone(rows[-1]["accuracy"])
        self.assertEqual(pathb.coverage_accuracy(combined, y, pred,
                                                 (5000,))[0]["coverage"], 0.0)


class ContributionTests(unittest.TestCase):
    def test_top_contributions_are_sorted_by_absolute_value(self):
        values = np.array([0.1, -2.0, 0.5, 3.0])
        top = pathb.top_contributions(values, ["a", "b", "c", "d"], k=3)
        self.assertEqual([row["feature"] for row in top], ["d", "b", "c"])
        self.assertEqual(top[0]["contribution"], 3.0)


class WeakRecallTests(unittest.TestCase):
    def test_weak_recall_counts_abstentions_separately(self):
        scores = np.array([0.9, 0.1, 0.8, 0.2])
        pred = np.array([1, 0, 1, 0])
        abstained = np.array([False, False, True, False])
        rows = pathb.weak_recall(scores, pred, abstained,
                                 {"pool": [0, 1, 2, 3]})
        self.assertEqual(rows["pool"]["rows"], 4)
        self.assertEqual(rows["pool"]["scored"], 3)
        self.assertEqual(rows["pool"]["abstained"], 1)
        self.assertEqual(rows["pool"]["rat_calls"], 1)


class ScoreBlockTests(unittest.TestCase):
    def test_score_block_reports_auc_and_cluster_ci(self):
        y = np.array([0, 1, 0, 1, 1, 0])
        pred = np.array([0, 1, 0, 1, 0, 0])
        score = np.array([0.1, 0.9, 0.2, 0.8, 0.6, 0.3])
        groups = np.array(["g1", "g1", "g2", "g2", "g3", "g3"])
        block = pathb.score_block(y, pred, score, groups)
        self.assertIn("pr_auc", block)
        self.assertIn("roc_auc", block)
        self.assertIn("f1", block["ci"])


class CapabilityFromDbTests(unittest.TestCase):
    def test_rebuilds_presence_from_value_columns(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "DataSet.db"
            conn = sqlite3.connect(db)
            conn.execute(
                "CREATE TABLE dataset (sha256 TEXT, TypeRef_values TEXT, "
                "MemberRef_values TEXT, AssemblyRef_values TEXT, "
                "ImplMap_values TEXT, ImportTable_values TEXT)")
            conn.execute("INSERT INTO dataset VALUES (?,?,?,?,?,?)",
                         ("s1", '["Alpha","Beta"]', '["Beta::M"]', "", "",
                          ""))
            conn.execute("INSERT INTO dataset VALUES (?,?,?,?,?,?)",
                         ("s2", "", "", '["Gamma"]', "", ""))
            conn.commit()
            try:
                matrix = pathb.capability_from_db(
                    conn, ["s1", "s2"],
                    {"Alpha": 0, "Beta": 1, "Beta::M": 2, "Gamma": 3}, 4)
            finally:
                conn.close()
        self.assertEqual(matrix.shape, (2, 4))
        self.assertEqual(matrix[0].nonzero()[1].tolist(), [0, 1, 2])
        self.assertEqual(matrix[1].nonzero()[1].tolist(), [3])


class TableWriterTests(unittest.TestCase):
    def test_csv_and_latex_writers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            csv_path = pathb_tables.write_csv(root / "a.csv",
                                              ["x", "y"], [[1, 2]])
            tex_path = pathb_tables.write_latex(
                root / "b.tex", [("caption", ["a", "b"], [["1", "2"]])])
            csv_text = csv_path.read_text()
            tex_text = tex_path.read_text()
        self.assertIn("x,y", csv_text)
        self.assertIn("\\caption{caption}", tex_text)
        self.assertIn("1 & 2 \\\\", tex_text)

    def test_matplotlib_is_not_assumed(self):
        self.assertIn(pathb_tables.matplotlib_available(), (True, False))


class ModelFactoryTests(unittest.TestCase):
    def test_unknown_family_is_rejected(self):
        with self.assertRaises(ValueError):
            pathb.make_model("nope")


if __name__ == "__main__":
    unittest.main()
