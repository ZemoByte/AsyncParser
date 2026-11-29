#!/usr/bin/env python3
"""Synthetic smoke test for the CLI parity audit."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
from Tools.Audit import cli_parity


class CliParitySmokeTests(unittest.TestCase):
    def test_main_runs_on_empty_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            (data / "Audit").mkdir()
            (data / "Features").mkdir()
            (data / "Features" / "feature_names.json").write_text(
                json.dumps({"feature_names": ["TypeRef::A"],
                            "vocab_size": 1}))
            artifact = {"abstain_threshold": 357, "vocab_size": 1,
                        "feature_names": ["TypeRef::A"],
                        "model": mock.Mock()}
            with mock.patch.object(cli_parity, "DATA", data), \
                    mock.patch.object(cli_parity.predict, "load_artifact",
                                      return_value=artifact), \
                    mock.patch.object(cli_parity, "db_rows", return_value=[]), \
                    mock.patch.object(cli_parity, "select_30",
                                      return_value=[]):
                self.assertEqual(cli_parity.main(), 0)
            payload = json.loads(
                (data / "Audit" / "cli_parity.json").read_text())
        self.assertEqual(payload["summary"]["samples"], 0)
        self.assertEqual(payload["rows"], [])
        self.assertEqual(payload["header"], cli_parity.HEADER)


if __name__ == "__main__":
    unittest.main()
