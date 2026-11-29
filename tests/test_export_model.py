#!/usr/bin/env python3
"""Synthetic tests for the model exporter metadata path."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import json

REPO = Path(__file__).resolve().parents[1]
from Tools.Models import export_model


class FakeBooster:
    def save_model(self, path):
        Path(path).write_text("tree\n")


class FakeModel:
    def __init__(self):
        self.booster_ = FakeBooster()

    def predict_proba(self, X):
        return [[0.2, 0.8]]


class ExportModelTests(unittest.TestCase):
    def test_save_native_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "capability"
            manifest = export_model.save_native(base, FakeModel(), {
                "vocab_size": 3,
                "feature_names": ["a", "b", "c"],
                "threshold": 0.559,
                "abstain_threshold": 357,
                "run_id": "c7a21a6c",
                "script_sha256": "6598bfce",
                "feature_policy": "capability",
            })
            loaded = json.loads(base.with_suffix(".json").read_text())
        self.assertEqual(manifest["vocab_size"], 3)
        self.assertEqual(loaded["threshold"], 0.559)
        self.assertEqual(loaded["feature_policy"], "capability")
        self.assertEqual(loaded["model_file"], "capability.txt")


if __name__ == "__main__":
    unittest.main()
