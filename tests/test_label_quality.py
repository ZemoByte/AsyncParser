#!/usr/bin/env python3
"""Synthetic tests for the automated label-quality classifier."""

from __future__ import annotations

import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
from Tools.Audit.label_quality import (
    classify_conflict, classify_evidence, config_present, summarize,
)


class LabelQualityTests(unittest.TestCase):
    def test_mb_only(self):
        self.assertEqual(classify_evidence({"malwarebazaar": "AsyncRAT"}),
                         "mb_only")

    def test_mb_plus_family_voter_is_multi_source(self):
        self.assertEqual(classify_evidence({
            "malwarebazaar": "AsyncRAT",
            "own_yara": "AsyncRAT",
        }), "multi_source")

    def test_no_family_vote(self):
        self.assertEqual(classify_evidence({"elastic": "no_match"}),
                         "no_family")

    def test_non_mb_only_is_other_sources(self):
        self.assertEqual(classify_evidence({"own_yara": "AsyncRAT"}),
                         "other_sources")

    def test_conflict_majority_support(self):
        self.assertEqual(classify_conflict(
            {"malwarebazaar": "AsyncRAT", "own_yara": "AsyncRAT"},
            "AsyncRAT"), "majority_support")

    def test_conflict_majority_different(self):
        self.assertEqual(classify_conflict(
            {"malwarebazaar": "XWorm", "own_yara": "XWorm"},
            "AsyncRAT"), "majority_different")

    def test_conflict_tie(self):
        self.assertEqual(classify_conflict(
            {"malwarebazaar": "AsyncRAT", "own_yara": "XWorm"},
            "AsyncRAT"), "tie")

    def test_conflict_no_family(self):
        self.assertEqual(classify_conflict({}, "AsyncRAT"), "no_family")

    def test_config_present_rejects_parse_error(self):
        self.assertTrue(config_present('{"hosts": ["127.0.0.1"]}'))
        self.assertFalse(config_present('{"parse_error": "x"}'))
        self.assertFalse(config_present(''))


class SummarizeTests(unittest.TestCase):
    def test_no_family_counts_are_additive(self):
        rows = [
            ("s1", "verified", "AsyncRAT", "c1", "", "plain"),
            ("s2", "verified", "XWorm", "c2", "", "plain"),
            ("s3", "verified", "AsyncRAT", "c3", "", "plain"),
        ]
        evidence = [
            ("s1", "elastic", "no_match", "g1", "family"),
            ("s1", "own_yara", "AsyncRAT", "g2", "family"),
        ]
        summary = summarize(rows, evidence)["verified"]
        self.assertEqual(summary["no_family_evidence"], 2)
        self.assertEqual(summary["no_family"], 2)
        self.assertIn("no_family_evidence", summary)


if __name__ == "__main__":
    unittest.main()
