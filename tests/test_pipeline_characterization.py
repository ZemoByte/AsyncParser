#!/usr/bin/env python3
"""Characterization snapshots for the pipeline entry point."""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from Tools.Pipeline import run

FIXTURE = Path(__file__).with_name("pipeline_golden.json")


def stage(name: str, wave: int = 2, cmd=None) -> dict:
    return {"name": name, "wave": wave, "cmd": cmd or ["true"],
            "outputs": [], "versions": [], "code": [], "inputs": [],
            "upstream": []}


def main_output(argv: list[str]) -> tuple[int, str]:
    fake = [stage("labeler", 1), stage("yaraify", 2), stage("baseline", 3)]
    patches = [
        mock.patch.object(run, "stages", return_value=fake),
        mock.patch.object(run.state, "samples_digest", return_value="s"),
        mock.patch.object(run.state, "file_digest", return_value="f"),
        mock.patch.object(run, "build_fingerprints",
                          return_value={entry["name"]: "fp" for entry in fake}),
        mock.patch.object(run.state, "load_state",
                          return_value={"stages": {}}),
        mock.patch.object(run.state, "stage_fresh",
                          return_value=(False, "changed")),
        mock.patch.object(run.state, "save_state"),
        mock.patch.object(run, "_run_stage", return_value=0.0),
        mock.patch.object(sys, "argv", ["run.py", *argv]),
    ]
    for patch in patches:
        patch.start()
    try:
        output = io.StringIO()
        with redirect_stdout(output):
            code = run.main()
    finally:
        for patch in reversed(patches):
            patch.stop()
    return code, output.getvalue()


class PipelineCharacterizationTests(unittest.TestCase):
    def test_snapshots(self):
        expected = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cases = {
            "plan": main_output([]),
            "apply_blocked": main_output(["--apply"]),
            "range": main_output(["--from", "labeler", "--to", "labeler"]),
        }
        self.assertEqual(
            {name: {"code": code, "output": output}
             for name, (code, output) in cases.items()},
            expected)


if __name__ == "__main__":
    unittest.main()
