#!/usr/bin/env python3
"""Characterization snapshots for the Hassan 70/30 cluster partition."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from Tools import _partition

FIXTURE = Path(__file__).with_name("partition_golden.json")


def row(sha: str, cluster: str, hassan: bool = True,
        fixture: bool = False) -> dict:
    return {"sha256": sha, "cluster_id": cluster, "hassan": hassan,
            "fixture": fixture}


def simple_rows() -> list[dict]:
    return [row(f"s{index}", f"c{index}") for index in range(10)]


def mixed_rows() -> list[dict]:
    return [
        row("h1", "mixed"), row("h2", "mixed"),
        row("n1", "mixed", hassan=False),
        row("h3", "clean"), row("h4", "clean"),
        row("f1", "fixtures", hassan=False, fixture=True),
        row("h5", "single"),
    ]


def empty_rows() -> list[dict]:
    return []


class PartitionCharacterizationTests(unittest.TestCase):
    def setUp(self):
        self.expected = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_simple_case(self):
        self.assertEqual(_partition.build_partition(simple_rows()),
                         self.expected["simple"])

    def test_mixed_case(self):
        self.assertEqual(_partition.build_partition(mixed_rows()),
                         self.expected["mixed"])

    def test_empty_case(self):
        self.assertEqual(_partition.build_partition(empty_rows()),
                         self.expected["empty"])


if __name__ == "__main__":
    unittest.main()
