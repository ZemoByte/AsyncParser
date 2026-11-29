#!/usr/bin/env python3
"""Synthetic tests for the reverse-engineering track (E1-E4 helpers)."""

from __future__ import annotations

import unittest
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
from Tools.Features import il_features
from Tools.Report import re_similarity


class OpcodeDecodeTests(unittest.TestCase):
    def test_decodes_a_known_body(self):
        body = bytes([0x02, 0x17, 0x58, 0x2A])
        names, unknown = il_features.decode_opcodes(body)
        self.assertEqual(names, ["ldarg.0", "ldc.i4.1", "add", "ret"])
        self.assertEqual(unknown, 0)

    def test_decodes_operands_and_prefixed_opcodes(self):
        body = bytes([0x28, 0x01, 0x02, 0x03, 0x04,  # call token
                      0xFE, 0x01,                    # ceq
                      0x2A])                          # ret
        names, unknown = il_features.decode_opcodes(body)
        self.assertEqual(names, ["call", "ceq", "ret"])
        self.assertEqual(unknown, 0)

    def test_unknown_opcode_stops_instead_of_guessing(self):
        names, unknown = il_features.decode_opcodes(bytes([0x02, 0xE0]))
        self.assertEqual(names, ["ldarg.0"])
        self.assertEqual(unknown, 1)

    def test_truncated_operand_counts_as_unknown(self):
        names, unknown = il_features.decode_opcodes(bytes([0x28, 0x01]))
        self.assertEqual(names, [])
        self.assertEqual(unknown, 1)

    def test_switch_operand_length_is_counted(self):
        # switch with 2 targets: 4-byte count + 2 * 4 bytes of offsets
        body = bytes([0x45, 0x02, 0x00, 0x00, 0x00,
                      0x00, 0x00, 0x00, 0x00,
                      0x04, 0x00, 0x00, 0x00,
                      0x2A])
        names, unknown = il_features.decode_opcodes(body)
        self.assertEqual(names, ["switch", "ret"])
        self.assertEqual(unknown, 0)


class MethodBodyTests(unittest.TestCase):
    def test_tiny_header(self):
        body = bytes([0x02, 0x17, 0x58, 0x2A])
        header = bytes([((len(body) << 2) | 0x2)])
        self.assertEqual(il_features.method_body(header + body), body)

    def test_fat_header(self):
        header = bytearray(12)
        header[0] = 0x03
        header[1] = 0x30  # flags 0x3003 -> 12-byte header
        header[4:8] = (5).to_bytes(4, "little")
        payload = bytes([0x00, 0x02, 0x17, 0x58, 0x2A])
        self.assertEqual(il_features.method_body(bytes(header) + payload),
                         payload)

    def test_invalid_flags_return_none(self):
        self.assertIsNone(il_features.method_body(bytes([0x00]) * 20))


class SimilarityTests(unittest.TestCase):
    def test_perfect_similarity_scores_perfect_retrieval(self):
        clusters = ["a", "a", "b", "b", "c", "c"]
        sim = np.ones((6, 6))
        np.fill_diagonal(sim, 0.0)
        sim[0, 1] = sim[1, 0] = 10.0
        sim[2, 3] = sim[3, 2] = 10.0
        sim[4, 5] = sim[5, 4] = 10.0
        result = re_similarity.precision_recall_at_k(sim, clusters, ks=(1,))
        self.assertEqual(result["precision@1"], 1.0)
        self.assertEqual(result["recall@1"], 1.0)
        self.assertEqual(result["queries"], 6)

    def test_single_member_clusters_are_excluded(self):
        clusters = ["a", "a", "single"]
        sim = np.zeros((3, 3))
        sim[0, 1] = sim[1, 0] = 5.0
        result = re_similarity.precision_recall_at_k(sim, clusters, ks=(1,))
        self.assertEqual(result["queries"], 2)

    def test_il_matrix_is_normalised(self):
        cache = {"profiles": {
            "s1": {"ok": True, "histogram": {"call": 3, "ret": 1}},
            "s2": {"ok": True, "histogram": {"call": 1}},
            "s3": {"ok": False},
        }}
        matrix = re_similarity.il_matrix(cache, ["s1", "s2", "s3"])
        self.assertEqual(matrix.shape[0], 3)
        self.assertAlmostEqual(float(np.linalg.norm(matrix[0])), 1.0, places=6)
        self.assertEqual(float(np.linalg.norm(matrix[2])), 0.0)


class CategorizeTests(unittest.TestCase):
    def test_known_patterns_map_to_behaviours(self):
        self.assertEqual(
            re_similarity.categorize("System.Net.Sockets.Socket::Connect"),
            "network/C2 transport")
        self.assertEqual(
            re_similarity.categorize(
                "System.Security.Cryptography.AesCryptoServiceProvider"),
            "crypto")
        self.assertEqual(
            re_similarity.categorize("System.Version"), "runtime/core types")

    def test_unknown_reference_is_other(self):
        self.assertEqual(re_similarity.categorize("SomeVendor.Thing"),
                         "other")

    def test_unsupported_behaviours_are_listed_not_asserted(self):
        self.assertTrue(re_similarity.UNSUPPORTED_BEHAVIOURS)
        for entry in re_similarity.UNSUPPORTED_BEHAVIOURS:
            self.assertNotIn("observed", entry)


if __name__ == "__main__":
    unittest.main()
