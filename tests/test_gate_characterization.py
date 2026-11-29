#!/usr/bin/env python3
"""Characterization snapshots for the dataset gate.

The expected dictionaries were recorded from the pre-refactor implementation.
Any change to the gate result shape or values fails this test.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from Tools._gate import evaluate_gate


def make_root() -> Path:
    root = Path(tempfile.mkdtemp())
    conn = sqlite3.connect(root / "DataSet.db")
    conn.execute(
        "CREATE TABLE dataset (sha256 TEXT PRIMARY KEY, lbl_sts TEXT, "
        "sug_fam TEXT, target_class_db TEXT, cluster_id TEXT, is_gold INTEGER)")
    conn.commit()
    conn.close()
    return root


def add_rows(root: Path, rows: list[tuple]) -> None:
    conn = sqlite3.connect(root / "DataSet.db")
    conn.executemany(
        "INSERT INTO dataset (sha256, lbl_sts, sug_fam, target_class_db, "
        "cluster_id, is_gold) VALUES (?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    conn.close()


def add_label(root: Path, sha: str, source: str = "dike") -> None:
    path = root / "Labels" / f"{sha}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "schema_version": 1, "sha256": sha, "kind": "label",
        "fields": {"sha256": sha, "lbl_sts": "benign", "source": source,
                   "origin": "github", "kind": "exe"},
    }), encoding="utf-8")


def positive_rows(clusters: list[int], status: str = "verified",
                  family: str = "", target: str = "AsyncRAT.db",
                  prefix: str = "p") -> list[tuple]:
    rows = []
    index = 0
    for cluster_index, size in enumerate(clusters):
        for _ in range(size):
            sha = f"{prefix}{index:04d}"
            rows.append((sha, status, family, target, f"c{cluster_index}", 0))
            index += 1
    return rows


def benign_rows(clusters: list[int], prefix: str = "b") -> list[tuple]:
    rows = []
    index = 0
    for cluster_index, size in enumerate(clusters):
        for _ in range(size):
            sha = f"{prefix}{index:04d}"
            rows.append((sha, "benign", "Benign", "Benign.db",
                         f"bc{cluster_index}", 0))
            index += 1
    return rows


def passing_root() -> Path:
    root = make_root()
    add_rows(root, positive_rows([10, 3, 3, 3, 1, 1, 1, 1, 1, 1],
                                 prefix="a"))
    add_rows(root, positive_rows([5, 5], status="verified_other",
                                 family="XWorm", target="OtherMalwares.db",
                                 prefix="x"))
    rows = benign_rows([19] + [7] * 6 + [6] * 13)
    add_rows(root, rows)
    for entry in rows:
        add_label(root, entry[0])
    return root


def failing_root() -> Path:
    root = make_root()
    add_rows(root, positive_rows([11, 5, 3], prefix="a"))
    return root


def empty_root() -> Path:
    return make_root()


EXPECTED = {
    "pass": {
        "thresholds": {
            "stage1_min_clusters": 10, "stage2_min_clusters": 2,
            "max_share": 50.0, "min_families": 2},
        "stage1": {
            "asyncrat": {"rows": 25, "clusters": 10, "largest": 10,
                         "share": 40.0, "ok": True},
            "benign": {"rows": 139, "clusters": 20, "largest": 19,
                       "share": 13.66906474820144, "ok": True},
            "ok": True},
        "stage2": {
            "families": {
                "AsyncRAT": {"rows": 25, "clusters": 10, "largest": 10,
                             "share": 40.0, "ok": True},
                "XWorm": {"rows": 10, "clusters": 2, "largest": 5,
                          "share": 50.0, "ok": True},
            },
            "ok": True},
        "overall": True,
        "reasons": [],
    },
    "fail": {
        "thresholds": {
            "stage1_min_clusters": 10, "stage2_min_clusters": 2,
            "max_share": 50.0, "min_families": 2},
        "stage1": {
            "asyncrat": {"rows": 19, "clusters": 3, "largest": 11,
                         "share": 57.89473684210526, "ok": False},
            "benign": {"rows": 0, "clusters": 0, "largest": 0,
                       "share": 100.0, "ok": False},
            "ok": False},
        "stage2": {"families": {
            "AsyncRAT": {"rows": 19, "clusters": 3, "largest": 11,
                         "share": 57.89473684210526, "ok": False}},
            "ok": False},
        "overall": False,
        "reasons": ["AsyncRAT: 3 clusters, largest 57.9%",
                    "active benign: 0 clusters, largest 100.0%",
                    "stage 2: AsyncRAT 3/57.9%"],
    },
    "empty": {
        "thresholds": {
            "stage1_min_clusters": 10, "stage2_min_clusters": 2,
            "max_share": 50.0, "min_families": 2},
        "stage1": {
            "asyncrat": {"rows": 0, "clusters": 0, "largest": 0,
                         "share": 100.0, "ok": False},
            "benign": {"rows": 0, "clusters": 0, "largest": 0,
                       "share": 100.0, "ok": False},
            "ok": False},
        "stage2": {"families": {}, "ok": False},
        "overall": False,
        "reasons": ["AsyncRAT: 0 clusters, largest 100.0%",
                    "active benign: 0 clusters, largest 100.0%",
                    "stage 2: "],
    },
}


class GateCharacterizationTests(unittest.TestCase):
    def test_pass_case(self):
        self.assertEqual(evaluate_gate(passing_root()), EXPECTED["pass"])

    def test_fail_case(self):
        self.assertEqual(evaluate_gate(failing_root()), EXPECTED["fail"])

    def test_empty_case(self):
        self.assertEqual(evaluate_gate(empty_root()), EXPECTED["empty"])


if __name__ == "__main__":
    unittest.main()
