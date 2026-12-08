#!/usr/bin/env python3
"""Synthetic model-scoring benchmark; no samples are read."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix

from Tools.Models import predict

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
OUT = ROOT / "Data" / "Audit" / "benchmark.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Synthetic scoring benchmark")
    parser.add_argument("--iterations", type=int, default=50)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    artifact = predict.load_artifact(predict.DEFAULT_MODEL)
    vocab = int(artifact["vocab_size"])
    rng = np.random.default_rng(42)
    columns = np.sort(rng.choice(vocab, size=100, replace=False))
    X = csr_matrix((np.ones(len(columns), dtype=np.float32),
                    (np.zeros(len(columns), dtype=np.int64), columns)),
                   shape=(1, vocab))
    artifact["model"].predict_proba(X)
    started = time.perf_counter()
    for _ in range(max(1, args.iterations)):
        artifact["model"].predict_proba(X)
    elapsed = (time.perf_counter() - started) * 1000
    payload = {"iterations": max(1, args.iterations),
               "total_ms": elapsed,
               "ms_per_file": elapsed / max(1, args.iterations),
               "target_ms": 500,
               "passes_target": elapsed / max(1, args.iterations) < 500,
               "note": "model scoring only; parsing is measured separately"}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
