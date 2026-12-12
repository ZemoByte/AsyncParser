#!/usr/bin/env python3
"""Sample-free public smoke test for the static CLI and native model assets."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
from Tools.Models import predict


class PublicSmokeTests(unittest.TestCase):
    def test_truncated_input_abstains_with_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "truncated.exe"
            path.write_bytes(b"MZ" + b"\x00" * 32)
            proc = subprocess.run(
                [sys.executable, "-m", "Tools.Models.predict", "--file",
                 str(path), "--json"], cwd=ROOT, capture_output=True,
                text=True, check=False)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        payload = json.loads(proc.stdout)
        artifact = predict.load_artifact(predict.DEFAULT_MODEL)
        gate = predict.gate_status(artifact)
        self.assertEqual(payload["gate"], gate)
        self.assertEqual(payload["dataset_gate"], gate)
        self.assertFalse(payload["model_validated"])
        self.assertNotIn("validated", payload)
        self.assertEqual(payload["banner"], predict.banner_for(gate))
        self.assertFalse(payload["banner"].startswith("VALIDATED"))
        self.assertEqual(payload["stage1"]["status"], "abstain")
        self.assertTrue(payload["abstain"])
        self.assertIn(predict.BANNER,
                      predict.render_error(ValueError("forced"), gate="FAIL"))
        self.assertIn(predict.DATASET_GATE_BANNER,
                      predict.render_error(ValueError("forced"), gate="PASS"))
        self.assertFalse(predict.DATASET_GATE_BANNER.startswith("VALIDATED"))

    def test_native_manifests_match_boosters(self):
        capability = predict.load_artifact(predict.DEFAULT_MODEL)
        family = predict.load_artifact(predict.DEFAULT_FAMILY)
        for artifact in (capability, family):
            model_path = predict.DEFAULT_MODEL.parent / artifact["model_file"]
            self.assertTrue(model_path.is_file())
            self.assertEqual(len(artifact["feature_names"]),
                             artifact["vocab_size"])
            self.assertEqual(artifact["model"].booster.num_feature(),
                             artifact["vocab_size"])
        self.assertAlmostEqual(capability["threshold_exact"],
                               0.559490936548379)
        self.assertEqual(family["classes"], ["AsyncRAT", "XWorm"])


if __name__ == "__main__":
    unittest.main()
