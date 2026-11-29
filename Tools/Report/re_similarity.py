#!/usr/bin/env python3
"""E2-E4 similarity, cluster projection and feature-to-behaviour mapping.

Static and frozen-data only: TLSH, the E1 CIL profile and a learned MLP
embedding are compared on the frozen clusters; cluster structure is written
as CSV; the D7 top-10 references are mapped to behaviours only where the
frozen evidence supports them.  No label, cluster, split or gate changes.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path

import numpy as np
from scipy.sparse import vstack

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
from Tools.Models import baseline, pathb
from Tools.Report import pathb_tables

DATA = ROOT / "Data"
FEATURES = DATA / "Features"
FIGURES = ROOT / "Docs" / "figures"
E1_CACHE = FEATURES / "e1" / "il_features.json"
OUT = FEATURES / "re_similarity.json"
D7_JSON = FEATURES / "diagnostics_v2.json"
SEED = 42
KS = (1, 5, 10)
HEADER = ("DIAGNOSTIC ONLY — E2/E3/E4 similarity and feature-to-behaviour "
          "mapping; frozen DB clusters only; no new labels")

# Static behaviour categories keyed by reference-name patterns.  Every entry
# is a name pattern from the frozen capability vocabulary; nothing here
# claims runtime behaviour.
BEHAVIOUR_PATTERNS: list[tuple[str, str]] = [
    ("System.Net.Sockets", "network/C2 transport"),
    ("System.Net.Security", "network/C2 transport"),
    ("System.Net.Http", "network/C2 transport"),
    ("System.Net.", "network/C2 transport"),
    ("System.Web", "network/C2 transport"),
    ("System.Security.Cryptography", "crypto"),
    ("Microsoft.Win32", "persistence/anti-analysis"),
    ("System.Management", "anti-analysis (WMI)"),
    ("System.ServiceProcess", "persistence"),
    ("System.Diagnostics.Process", "process activity"),
    ("System.Reflection", "reflection/loader"),
    ("System.Activator", "reflection/loader"),
    ("System.Runtime.Remoting", "reflection/loader"),
    ("System.Runtime.InteropServices", "interop"),
    ("System.IO.", "file activity"),
    ("System.Drawing", "UI/stub"),
    ("System.Windows.Forms", "UI/stub"),
    ("System.Windows.", "host/UI"),
    ("Microsoft.VisualBasic", "UI/stub"),
    ("System.Media", "UI/stub"),
    ("System.Text", "encoding"),
    ("System.Collections", "runtime support"),
    ("System.Threading", "runtime support"),
    ("System.Timers", "runtime support"),
    ("System.Environment", "host discovery"),
    ("System.Runtime.CompilerServices", "compiler/runtime support"),
    ("System.Resources", "resource access"),
    ("System.CodeDom", "reflection/loader"),
    ("System.Configuration", "config handling"),
    ("System.Data", "data handling"),
    ("System.Xml", "data handling"),
    ("System.Collections.Generic", "runtime support"),
    ("System.Linq", "runtime support"),
    ("System.BitConverter", "binary/byte handling"),
    ("ControlCollection", "UI/stub"),
    ("System.String", "runtime/core types"),
    ("System.Object", "runtime/core types"),
    ("System.Version", "runtime/core types"),
    ("System.EventArgs", "runtime/core types"),
    ("System.Attribute", "runtime/core types"),
    ("System.Type", "runtime/core types"),
    ("System.Exception", "runtime/core types"),
    ("System.Argument", "runtime/core types"),
    ("System.InvalidOperation", "runtime/core types"),
]

UNSUPPORTED_BEHAVIOURS = [
    "C2 endpoint values (host, port, path)",
    "plugin payload content recovered at runtime",
    "anti-analysis effectiveness against a live sandbox",
    "persistence outcome after reboot",
    "data exfiltrated to a specific service",
]


def categorize(feature: str) -> str:
    """Map one frozen vocabulary reference to a static behaviour category."""
    for pattern, behaviour in BEHAVIOUR_PATTERNS:
        if feature.startswith(pattern):
            return behaviour
    return "other"


# ------------------------------------------------------------------- data

def load_primary() -> dict:
    """Frozen train+val+test rows in one consistent order."""
    parts = [baseline.load_split(FEATURES / f"{name}.npz")
             for name in ("train", "val", "test")]
    return {
        "shas": [str(value) for part in parts for value in part["sha256"]],
        "y": np.concatenate([part["y"] for part in parts]),
        "groups": np.array([str(value) for part in parts
                            for value in part["groups"]]),
        "X": vstack([part["X"] for part in parts], format="csr"),
        "vocab_size": parts[0]["vocab_size"],
        "splits": {name: part for name, part in
                   zip(("train", "val", "test"), parts)},
    }


# --------------------------------------------------------------------- E2

def precision_recall_at_k(similarity: np.ndarray, clusters: list[str],
                          ks: tuple[int, ...] = KS) -> dict:
    """Leave-one-out retrieval quality against the frozen cluster ids."""
    clusters = [str(value) for value in clusters]
    n = len(clusters)
    sim = np.array(similarity, dtype=float, copy=True)
    np.fill_diagonal(sim, -np.inf)
    partners = [sum(1 for other in range(n)
                    if other != query and clusters[other] == clusters[query])
                for query in range(n)]
    result = {}
    for k in ks:
        precision_total = recall_total = 0.0
        used = 0
        for query in range(n):
            if not partners[query]:
                continue
            order = np.argsort(-sim[query])[:k]
            relevant = sum(1 for index in order
                           if clusters[int(index)] == clusters[query])
            precision_total += relevant / k
            recall_total += relevant / partners[query]
            used += 1
        result[f"precision@{k}"] = precision_total / used if used else None
        result[f"recall@{k}"] = recall_total / used if used else None
    result["queries"] = sum(1 for count in partners if count)
    return result


def il_matrix(cache: dict, shas: list[str]) -> np.ndarray:
    """L2-normalised log1p opcode histograms over the widest vocabulary."""
    histograms = [((cache["profiles"].get(sha) or {}).get("histogram") or {})
                  for sha in shas]
    names = sorted({name for histogram in histograms
                    for name in histogram})
    index = {name: position for position, name in enumerate(names)}
    matrix = np.zeros((len(shas), len(names)), dtype=float)
    for row, histogram in enumerate(histograms):
        for name, count in histogram.items():
            matrix[row, index[name]] = np.log1p(float(count))
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    return matrix / np.where(norms == 0, 1.0, norms)


def tlsh_matrix(shas: list[str]) -> np.ndarray:
    """Pairwise TLSH similarity (-distance) for the frozen rows."""
    import tlsh
    hashes = baseline.tlsh_map(pathb.DATA)
    n = len(shas)
    similarity = np.full((n, n), -1000.0, dtype=float)
    np.fill_diagonal(similarity, 0.0)
    for left in range(n):
        target = hashes.get(shas[left])
        if not target:
            continue
        for right in range(left + 1, n):
            other = hashes.get(shas[right])
            if not other:
                continue
            try:
                distance = tlsh.diff(target, other)
            except Exception:
                continue
            similarity[left, right] = similarity[right, left] = -float(distance)
    return similarity


def embedding_matrix(primary: dict) -> np.ndarray:
    """MLP hidden layer fitted on the training split only (frozen features)."""
    from sklearn.neural_network import MLPClassifier
    train = primary["splits"]["train"]
    vocabulary = primary["vocab_size"]
    x_train = train["X"][:, :vocabulary].astype(np.float32)
    model = MLPClassifier(hidden_layer_sizes=(32,), max_iter=300,
                          random_state=SEED)
    model.fit(x_train, np.asarray(train["y"], dtype=int))
    x_all = primary["X"][:, :vocabulary].astype(np.float32)
    hidden = np.maximum(x_all @ model.coefs_[0] + model.intercepts_[0], 0.0)
    norms = np.linalg.norm(hidden, axis=1, keepdims=True)
    hidden = hidden / np.where(norms == 0, 1.0, norms)
    return hidden @ hidden.T


def e2_similarity(primary: dict, cache: dict) -> dict:
    clusters = primary["groups"].tolist()
    return {
        "rows": len(primary["shas"]),
        "clusters": len(set(clusters)),
        "tlsh": precision_recall_at_k(tlsh_matrix(primary["shas"]), clusters),
        "il_histogram": precision_recall_at_k(il_matrix(cache,
                                                        primary["shas"]),
                                              clusters),
        "mlp_embedding": precision_recall_at_k(embedding_matrix(primary),
                                               clusters),
        "note": "leave-one-out over the frozen primary rows; relevance is "
                "the frozen cluster_id; no label or cluster change",
    }


# --------------------------------------------------------------------- E3

def e3_projection(primary: dict) -> tuple[dict, list[list], list[list]]:
    """Cluster projection (PCA 2-D) and dendrogram order, as CSV rows."""
    from scipy.cluster.hierarchy import linkage, leaves_list
    from sklearn.decomposition import PCA
    vocabulary = primary["vocab_size"]
    matrix = primary["X"][:, :vocabulary].astype(np.float32)
    y = np.asarray(primary["y"], dtype=int)
    clusters = primary["groups"]
    labels = sorted(set(clusters))
    means = []
    counts = []
    positives = []
    for cluster in labels:
        mask = clusters == cluster
        means.append(np.asarray(matrix[mask].mean(axis=0)).ravel())
        counts.append(int(mask.sum()))
        positives.append(int(y[mask].sum()))
    means_array = np.asarray(means, dtype=float)
    projection = PCA(n_components=2, random_state=SEED).fit_transform(
        means_array)
    tree = linkage(means_array, method="average", metric="cosine")
    order = leaves_list(tree)
    projection_rows = [[cluster, counts[index], positives[index],
                        float(projection[index][0]),
                        float(projection[index][1])]
                       for index, cluster in enumerate(labels)]
    dendrogram_rows = [[int(step) + 1, int(tree[step][0]), int(tree[step][1]),
                        float(tree[step][2]), int(tree[step][3])]
                       for step in range(len(tree))]
    return ({"clusters": len(labels),
             "projection": "PCA on cluster-mean capability vectors",
             "linkage": "average linkage on cosine distance",
             "leaf_order_sha8": [labels[int(index)][:8]
                                 for index in order]},
            projection_rows, dendrogram_rows)


# --------------------------------------------------------------------- E4

def row_evidence(conn, sha: str) -> dict:
    """Frozen evidence for one row: config keys and voter verdicts."""
    row = conn.execute("SELECT config FROM dataset WHERE sha256=?",
                       (sha,)).fetchone()
    config = {}
    if row and row[0]:
        try:
            config = json.loads(row[0])
        except json.JSONDecodeError:
            config = {}
    verdicts = {source: verdict for source, verdict in conn.execute(
        "SELECT source, verdict FROM label_evidence WHERE sha256=?", (sha,))}
    return {"config_keys": sorted(config) if isinstance(config, dict) else [],
            "verdicts": verdicts,
            "obfuscated": bool(conn.execute(
                "SELECT obf_lvl FROM dataset WHERE sha256=? AND obf_lvl "
                "LIKE 'obfuscated%'", (sha,)).fetchone())}


def e4_mapping(d7: dict, conn, shas: list[str]) -> dict:
    """Map D7 top-10 references to observed static behaviours."""
    by_prefix = {sha[:8]: sha for sha in shas}
    rows = []
    behaviour_counts: dict[str, int] = {}
    for entry in d7["d7_explainability"]["rows"]:
        full = by_prefix.get(entry["sha8"], "")
        features = [item["feature"] for item in entry["top10"]]
        behaviours = [categorize(feature) for feature in features]
        for behaviour in behaviours:
            behaviour_counts[behaviour] = behaviour_counts.get(behaviour, 0) + 1
        rows.append({
            "sha8": entry["sha8"],
            "references": [{"feature": feature, "behaviour": behaviour,
                            "support": "name pattern in the frozen "
                                       "capability vocabulary (static)"}
                           for feature, behaviour in zip(features, behaviours)],
            "evidence": row_evidence(conn, full) if full else {},
        })
    return {
        "rows": len(rows),
        "behaviour_counts": dict(sorted(behaviour_counts.items(),
                                        key=lambda item: -item[1])),
        "mapping_basis": "name-pattern over the frozen vocabulary; each "
                         "reference is observed in that row's own carved "
                         "values",
        "unsupported": UNSUPPORTED_BEHAVIOURS,
        "unsupported_note": ("static evidence does not establish these for "
                             "any row; they are listed, never asserted"),
        "cases": rows,
        "b4": "human reverse-engineering case studies are not performed "
              "here and are not fabricated",
    }


# ------------------------------------------------------------------- main

def main() -> int:
    global FIGURES
    parser = argparse.ArgumentParser(description="E2-E4 (diagnostic)")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--figures-dir", type=Path, default=FIGURES)
    args = parser.parse_args()
    FIGURES = args.figures_dir

    cache = json.loads(E1_CACHE.read_text(encoding="utf-8"))
    d7 = json.loads(D7_JSON.read_text(encoding="utf-8"))
    primary = load_primary()
    conn = pathb.db_connection()
    try:
        payload = {
            "header": HEADER,
            "generated_at": datetime.datetime.now(
                datetime.timezone.utc).isoformat(timespec="seconds"),
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()
                                            ).hexdigest(),
            "seed": SEED,
            "gate": "FAIL",
            "e2_similarity": e2_similarity(primary, cache),
        }
        projection, projection_rows, dendrogram_rows = e3_projection(primary)
        payload["e3_projection"] = projection
        payload["e4_mapping"] = e4_mapping(d7, conn, primary["shas"])
    finally:
        conn.close()

    e2_rows = []
    for name in ("tlsh", "il_histogram", "mlp_embedding"):
        block = payload["e2_similarity"][name]
        cells = [name]
        for kind in ("precision", "recall"):
            for k in KS:
                value = block[f"{kind}@{k}"]
                cells.append("" if value is None else f"{value:.4f}")
        cells.append(block["queries"])
        e2_rows.append(cells)
    pathb_tables.write_csv(
        FIGURES / "re_e2_nn.csv",
        ["representation", "precision@1", "precision@5", "precision@10",
         "recall@1", "recall@5", "recall@10", "queries"], e2_rows)
    pathb_tables.write_csv(
        FIGURES / "re_e3_projection.csv",
        ["cluster", "rows", "positives", "x", "y"], projection_rows)
    pathb_tables.write_csv(
        FIGURES / "re_e3_dendrogram.csv",
        ["step", "left", "right", "height", "size"], dendrogram_rows)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(args.out),
                      "e2": {name: {key: value for key, value in
                                    payload["e2_similarity"][name].items()
                                    if key.startswith(("precision", "recall"))}
                             for name in ("tlsh", "il_histogram",
                                          "mlp_embedding")},
                      "e3_clusters": projection["clusters"],
                      "e4_rows": payload["e4_mapping"]["rows"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
