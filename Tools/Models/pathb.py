#!/usr/bin/env python3
"""Path B frozen-data diagnostics D1-D8.

DIAGNOSTIC ONLY: the dataset gate fails and nothing here is a detector
result.  Reads the frozen feature matrix, the frozen splits and the four
DBs; writes Data/Features/diagnostics_v2.json.  No labels, clusters, splits
or gate thresholds are changed.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sqlite3
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.svm import LinearSVC

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
from Tools._versions import FEATURE_SCHEMA_VERSION
from Tools.Features.build_matrix import STRUCTURAL_FEATURES
from Tools.Models import baseline

DATA = ROOT / "Data"
FEATURES = DATA / "Features"
MODEL_DIR = DATA / "Models"
OUT_PATH = FEATURES / "diagnostics_v2.json"
SEED = 42
HEADER = ("DIAGNOSTIC ONLY — Path B frozen-data diagnostics; gate FAIL; "
          "not a detector result")
REFERENCE_THRESHOLD = 0.5
FROZEN_THRESHOLD = 0.559
MODEL_FAMILY = ("logistic_regression", "lightgbm", "random_forest",
                "linear_svm", "mlp", "tlsh_knn")
LEARNING_CLUSTER_COUNTS = (1, 2, 4, 8, 16, 32)


# ------------------------------------------------------------------ helpers

def grouped_folds(groups: np.ndarray, n_splits: int,
                  seed: int = SEED) -> list[tuple[np.ndarray, np.ndarray]]:
    """Deterministic round-robin folds; no cluster appears in two folds."""
    groups = np.asarray([str(value) for value in groups])
    unique = sorted(set(groups))
    rng = np.random.default_rng(seed)
    rng.shuffle(unique)
    folds = []
    for index in range(min(n_splits, len(unique))):
        test_groups = {group for position, group in enumerate(unique)
                       if position % n_splits == index}
        test_index = np.where(np.isin(groups, list(test_groups)))[0]
        train_index = np.where(~np.isin(groups, list(test_groups)))[0]
        if len(test_index) and len(train_index):
            folds.append((train_index, test_index))
    return folds


def score_block(y_true: np.ndarray, y_pred: np.ndarray,
                y_score: np.ndarray, groups: np.ndarray) -> dict:
    """F1 / PR-AUC / ROC-AUC with cluster-bootstrap intervals."""
    block = baseline.metrics(y_true, y_pred, y_score)
    block["roc_auc"] = (float(roc_auc_score(y_true, y_score))
                        if len(set(y_true)) == 2 else None)
    block["ci"] = baseline.bootstrap_ci(y_true, y_pred, y_score, groups)
    return block


def best_f1_threshold(y_true: np.ndarray, y_score: np.ndarray,
                      candidates: np.ndarray | None = None) -> float:
    """Highest-F1 threshold on the given scores; ties prefer the higher cut."""
    from sklearn.metrics import f1_score
    if candidates is None:
        candidates = np.round(np.arange(0.0, 1.0001, 0.01), 2)
    best = float(candidates[0])
    best_f1 = -1.0
    for threshold in sorted(set(float(value) for value in candidates)):
        value = f1_score(y_true, (y_score >= threshold).astype(int),
                         zero_division=0)
        if value > best_f1:
            best, best_f1 = threshold, value
    return best


def reliability_bins(y_true: np.ndarray, y_score: np.ndarray,
                     n_bins: int = 10) -> list[dict]:
    """Calibration bins over [0, 1]; empty bins are kept with zeros."""
    y_true = np.asarray(y_true, dtype=float)
    y_score = np.clip(np.asarray(y_score, dtype=float), 0.0, 1.0)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    rows = []
    for index in range(n_bins):
        low, high = edges[index], edges[index + 1]
        mask = ((y_score >= low) & (y_score < high)) if index < n_bins - 1 \
            else ((y_score >= low) & (y_score <= high))
        rows.append({"bin": index, "lower": float(low), "upper": float(high),
                     "n": int(mask.sum()),
                     "mean_score": float(y_score[mask].mean()) if mask.any() else None,
                     "rate": float(y_true[mask].mean()) if mask.any() else None})
    return rows


def threshold_at_fpr(y_true: np.ndarray, y_score: np.ndarray,
                     max_fpr: float = 0.01) -> dict:
    """Best-recall threshold whose validation FPR stays <= max_fpr.

    Returns the smallest achievable FPR and its recall as well, because the
    validation benign rows are few and FPR moves in 1/n increments.
    """
    y_true = np.asarray(y_true, dtype=int)
    negatives = y_true == 0
    positives = y_true == 1
    n_neg = int(negatives.sum())
    n_pos = int(positives.sum())
    if not n_neg or not n_pos:
        return {"threshold": None, "fpr": None, "recall": None,
                "note": "validation split needs both classes"}
    candidates = sorted(set(float(value) for value in y_score))
    candidates = [max(candidates) + 1.0] + candidates
    feasible = []
    for threshold in candidates:
        predicted = y_score >= threshold
        fpr = float(predicted[negatives].mean())
        recall = float(predicted[positives].mean())
        if fpr <= max_fpr:
            feasible.append((recall, fpr, threshold))
    recall, fpr, threshold = min(feasible,
                                 key=lambda row: (-row[0], row[1], -row[2]))
    smallest_step = 1.0 / n_neg
    return {
        "threshold": threshold,
        "fpr": fpr,
        "recall": recall,
        "max_fpr_target": max_fpr,
        "validation_negatives": n_neg,
        "validation_positives": n_pos,
        "smallest_nonzero_fpr": smallest_step,
        "note": (f"FPR moves in 1/{n_neg} = {smallest_step:.3f} steps; only "
                 f"FPR=0 fits a 1% target on this validation split"),
    }


def coverage_accuracy(combined: np.ndarray, y_true: np.ndarray,
                      y_pred: np.ndarray,
                      thresholds: tuple[int, ...]) -> list[dict]:
    """Coverage and accuracy of the covered rows at each reference floor."""
    rows = []
    for threshold in thresholds:
        covered = combined >= threshold
        n = int(covered.sum())
        accuracy = (float((y_pred[covered] == y_true[covered]).mean())
                    if n else None)
        rows.append({"threshold": int(threshold), "covered": n,
                     "coverage": n / len(combined) if len(combined) else 0.0,
                     "accuracy": accuracy,
                     "positives_covered": int(y_true[covered].sum())})
    return rows


def top_contributions(contribution: np.ndarray, names: list[str],
                      k: int = 10) -> list[dict]:
    """Top-k feature contributions of one row, largest |value| first."""
    order = np.argsort(-np.abs(contribution))[:k]
    return [{"feature": str(names[index]),
             "contribution": float(contribution[index])}
            for index in order]


def weak_recall(y_score: np.ndarray, y_pred: np.ndarray,
                abstained: np.ndarray, sets: dict[str, list[int]]) -> dict:
    """Model RAT rate on weak-label sets; never a ground-truth recall."""
    rows = {}
    for name, positions in sets.items():
        index = np.asarray(positions, dtype=int)
        scored = index[~abstained[index]]
        rows[name] = {
            "rows": int(len(index)),
            "scored": int(len(scored)),
            "abstained": int(len(index) - len(scored)),
            "rat_calls": int(y_pred[scored].sum()) if len(scored) else 0,
            "mean_score": (float(y_score[scored].mean())
                           if len(scored) else None),
            "rat_rate": (float(y_pred[scored].mean())
                         if len(scored) else None),
        }
    return rows


# ------------------------------------------------------------- model family

def make_model(name: str):
    if name == "logistic_regression":
        return LogisticRegression(max_iter=2000, random_state=SEED)
    if name == "lightgbm":
        import lightgbm as lgb
        return lgb.LGBMClassifier(n_estimators=200, learning_rate=0.05,
                                  num_leaves=31, random_state=SEED, n_jobs=4,
                                  verbosity=-1)
    if name == "random_forest":
        return RandomForestClassifier(n_estimators=200, random_state=SEED,
                                     n_jobs=4)
    if name == "mlp":
        return MLPClassifier(hidden_layer_sizes=(32,), max_iter=300,
                             random_state=SEED)
    raise ValueError(name)


def score_model(name: str, train: dict, test: dict) -> tuple[np.ndarray, np.ndarray]:
    """Fit one family on train capability features; return test score/pred."""
    x_train = train["X"][:, :train["vocab_size"]].astype(np.float32)
    x_test = test["X"][:, :test["vocab_size"]].astype(np.float32)
    y_train = np.asarray(train["y"], dtype=int)
    if name == "linear_svm":
        model = LinearSVC(random_state=SEED, dual="auto", max_iter=5000)
        model.fit(x_train, y_train)
        score = np.asarray(model.decision_function(x_test), dtype=float)
        return score, (score >= 0.0).astype(int)
    if name == "tlsh_knn":
        score, _ = baseline.tlsh_predict(train, test)
        train_score, _ = baseline.tlsh_predict(train, train)
        threshold = best_f1_threshold(np.asarray(train["y"], dtype=int),
                                      train_score)
        score = np.asarray(score, dtype=float)
        return score, (score >= threshold).astype(int)
    model = make_model(name)
    model.fit(x_train, y_train)
    if hasattr(model, "predict_proba"):
        score = np.asarray(model.predict_proba(x_test)[:, 1], dtype=float)
    else:
        score = np.asarray(model.decision_function(x_test), dtype=float)
    return score, (score >= REFERENCE_THRESHOLD).astype(int)


# --------------------------------------------------------------- frozen model

def load_frozen() -> tuple[object, dict]:
    import lightgbm as lgb
    manifest = json.loads((MODEL_DIR / "capability.json").read_text())
    booster = lgb.Booster(model_file=str(MODEL_DIR / manifest["model_file"]))
    return booster, manifest


def db_connection() -> sqlite3.Connection:
    return sqlite3.connect(f"file:{DATA / 'DataSet.db'}?mode=ro", uri=True)


def db_rows(conn: sqlite3.Connection, query: str,
            params: tuple = ()) -> list[tuple]:
    return list(conn.execute(query, params))


def capability_from_db(conn: sqlite3.Connection, shas: list[str],
                       index: dict[str, int], vocab: int) -> csr_matrix:
    """Rebuild capability presence from the frozen value columns."""
    columns, values = [], []
    for row_index, sha in enumerate(shas):
        row = conn.execute(
            "SELECT TypeRef_values, MemberRef_values, AssemblyRef_values, "
            "ImplMap_values, ImportTable_values FROM dataset WHERE sha256=?",
            (sha,)).fetchone()
        if not row:
            continue
        seen = set()
        for payload in row:
            for name in (json.loads(payload) if payload else []):
                position = index.get(str(name))
                if position is not None:
                    seen.add(position)
        for position in sorted(seen):
            columns.append(position)
            values.append(row_index)
    return csr_matrix(
        (np.ones(len(values), dtype=np.float32),
         (np.array(values, dtype=int), np.array(columns, dtype=int))),
        shape=(len(shas), vocab))


# ------------------------------------------------------------------- D1

def d1_nested_cv(data: dict, n_outer: int = 5) -> dict:
    """Nested grouped CV: inner threshold selection, outer held-out clusters."""
    X = data["X"][:, :data["vocab_size"]].astype(np.float32)
    y = np.asarray(data["y"], dtype=int)
    groups = np.asarray([str(value) for value in data["groups"]])
    folds = grouped_folds(groups, n_outer)
    scores = np.zeros(len(y), dtype=float)
    predictions = np.zeros(len(y), dtype=int)
    chosen = []
    for fold, (train_index, test_index) in enumerate(folds):
        x_train, y_train = X[train_index], y[train_index]
        g_train = groups[train_index]
        inner = grouped_folds(g_train, 4, seed=SEED + fold)
        oof = np.zeros(len(train_index), dtype=float)
        for inner_train, inner_test in inner:
            model = make_model("lightgbm")
            model.fit(x_train[inner_train], y_train[inner_train])
            oof[inner_test] = model.predict_proba(x_train[inner_test])[:, 1]
        threshold = best_f1_threshold(y_train, oof)
        model = make_model("lightgbm")
        model.fit(x_train, y_train)
        scores[test_index] = model.predict_proba(X[test_index])[:, 1]
        predictions[test_index] = (scores[test_index] >= threshold).astype(int)
        chosen.append(threshold)
    positive_clusters = len({group for group, label in zip(groups, y) if label == 1})
    return {
        "folds": len(folds),
        "outer_thresholds": [float(value) for value in chosen],
        "positive_clusters": positive_clusters,
        "clusters": len(set(groups)),
        "metrics": score_block(y, predictions, scores, groups),
        "note": "inner grouped CV picks the threshold; outer folds hold out "
                "whole clusters; never tuned on the frozen test split",
    }


def d1_held_out_test(train: dict, test: dict) -> dict:
    """The frozen held-out cluster test: fresh LightGBM and the frozen model."""
    result = {"rows": int(len(test["y"])), "clusters": len(set(test["groups"]))}
    score, pred = score_model("lightgbm", train, test)
    result["fresh_lightgbm_at_0.5"] = score_block(
        np.asarray(test["y"], dtype=int), pred, score,
        np.asarray([str(v) for v in test["groups"]]))
    booster, manifest = load_frozen()
    x_test = test["X"][:, :test["vocab_size"]].astype(np.float32)
    frozen_score = np.asarray(booster.predict(x_test), dtype=float)
    frozen_pred = (frozen_score >= FROZEN_THRESHOLD).astype(int)
    result["frozen_capability_at_0.559"] = score_block(
        np.asarray(test["y"], dtype=int), frozen_pred, frozen_score,
        np.asarray([str(v) for v in test["groups"]]))
    result["frozen_threshold"] = float(manifest["threshold"])
    result["note"] = "held-out clusters only; diagnostic; gate stays FAIL"
    return result


# ------------------------------------------------------------------- D2

def d2_model_families(train: dict, test: dict) -> dict:
    """Same split, same capability features, six model families."""
    y_true = np.asarray(test["y"], dtype=int)
    groups = np.asarray([str(value) for value in test["groups"]])
    rows = {}
    for name in MODEL_FAMILY:
        score, pred = score_model(name, train, test)
        block = score_block(y_true, pred, score, groups)
        block["threshold"] = ("decision>=0" if name == "linear_svm"
                              else "score>=0.5")
        if name == "tlsh_knn":
            train_score, _ = baseline.tlsh_predict(train, train)
            floor = best_f1_threshold(np.asarray(train["y"], dtype=int),
                                      train_score)
            block["threshold"] = (f"score>={floor:.3f} "
                                  "(picked on train, never on test)")
        rows[name] = block
    return {
        "train_rows": int(len(train["y"])),
        "test_rows": int(len(test["y"])),
        "features": "capability presence (identical for every family)",
        "models": rows,
        "note": "TLSH kNN uses TLSH distances instead of the capability "
                "matrix; cluster-bootstrap CIs on the held-out test split",
    }


# ------------------------------------------------------------------- D3

def d3_learning_curve(train: dict, validation: dict, draws: int = 3) -> dict:
    """Score vs number of training clusters; evaluated on validation only.

    Each cluster count is averaged over `draws` seeded cluster samples so a
    single lucky ordering cannot define the curve.
    """
    clusters = sorted(set(str(value) for value in train["groups"]))
    y_train = np.asarray(train["y"], dtype=int)
    y_val = np.asarray(validation["y"], dtype=int)
    g_val = np.asarray([str(v) for v in validation["groups"]])
    x_val = validation["X"][:, :validation["vocab_size"]].astype(np.float32)
    counts = list(dict.fromkeys([*LEARNING_CLUSTER_COUNTS, len(clusters)]))
    points = []
    for count in counts:
        if count > len(clusters):
            continue
        rows, f1_values, pr_values, roc_values = [], [], [], []
        for draw in range(draws):
            order = list(clusters)
            np.random.default_rng(SEED + draw).shuffle(order)
            chosen = set(order[:count])
            mask = np.array([str(value) in chosen
                             for value in train["groups"]])
            if len(set(y_train[mask])) < 2:
                continue
            x_train = train["X"][mask][:, :train["vocab_size"]].astype(
                np.float32)
            model = make_model("lightgbm")
            model.fit(x_train, y_train[mask])
            score = np.asarray(model.predict_proba(x_val)[:, 1], dtype=float)
            pred = (score >= REFERENCE_THRESHOLD).astype(int)
            block = score_block(y_val, pred, score, g_val)
            rows.append(int(mask.sum()))
            f1_values.append(block["f1"])
            pr_values.append(block["pr_auc"])
            roc_values.append(block["roc_auc"])
        if not f1_values:
            continue
        points.append({"training_clusters": count,
                       "training_rows": int(np.mean(rows)),
                       "draws": len(f1_values),
                       "f1": float(np.mean(f1_values)),
                       "pr_auc": float(np.mean(pr_values)),
                       "roc_auc": float(np.mean(roc_values))})
    return {"points": points, "evaluation_split": "validation",
            "seed": SEED, "draws_per_point": draws,
            "note": "cluster counts are seeded samples averaged over draws; "
                    "never evaluated on the frozen test split"}


# ------------------------------------------------------------------- D4

def d4_calibration(train: dict, validation: dict, test: dict) -> dict:
    """Reliability curve plus a validation-only operating point at FPR<=1%."""
    y_val = np.asarray(validation["y"], dtype=int)
    y_test = np.asarray(test["y"], dtype=int)
    score, _ = score_model("lightgbm", train, validation)
    test_score, _ = score_model("lightgbm", train, test)
    chosen = threshold_at_fpr(y_val, score, max_fpr=0.01)
    applied = {"threshold": chosen["threshold"],
               "fpr": float((test_score[y_test == 0]
                             >= chosen["threshold"]).mean()),
               "recall": float((test_score[y_test == 1]
                                >= chosen["threshold"]).mean())}
    return {
        "operating_point": chosen,
        "applied_to_test": applied,
        "reliability_test": reliability_bins(y_test, test_score),
        "reliability_validation": reliability_bins(y_val, score),
        "note": "threshold chosen on validation only; the test columns are "
                "reported, never used for selection",
    }


# ------------------------------------------------------------------- D5

def d5_weak_labels(conn: sqlite3.Connection, manifest: dict,
                   booster: object) -> dict:
    """Unverified MB-signature rows scored against weak voter verdicts."""
    index = {name: position for position, name in enumerate(
        json.loads((FEATURES / "feature_names.json").read_text())[
            "feature_names"][:manifest["vocab_size"]])}
    vocab = int(manifest["vocab_size"])
    rows = db_rows(
        conn,
        "SELECT d.sha256, e.verdict FROM dataset d "
        "JOIN label_evidence e ON e.sha256=d.sha256 "
        "WHERE d.lbl_sts='unverified' AND e.source='malwarebazaar' "
        "AND e.verdict='AsyncRAT'")
    shas = [row[0] for row in rows]
    x_all = capability_from_db(conn, shas, index, vocab)
    scores = np.asarray(booster.predict(x_all), dtype=float)
    pred = (scores >= FROZEN_THRESHOLD).astype(int)
    combined = np.zeros(len(shas), dtype=int)
    for position, sha in enumerate(shas):
        row = conn.execute(
            "SELECT structure_typeref_count, structure_memberref_count "
            "FROM dataset WHERE sha256=?", (sha,)).fetchone()
        combined[position] = int(row[0] or 0) + int(row[1] or 0)
    abstained = combined < int(manifest["abstain_threshold"])
    sets: dict[str, list[int]] = {"mb_signature_asyncrat": list(range(len(shas)))}
    for source in ("rat_king_parser", "own_yara", "yaraify"):
        positives = [position for position, sha in enumerate(shas)
                     if conn.execute(
                         "SELECT verdict FROM label_evidence "
                         "WHERE sha256=? AND source=?", (sha, source)
                     ).fetchone()[0] != "no_match"]
        sets[f"weak_positive_{source}"] = positives
    return {
        "pool": "unverified rows with a MalwareBazaar AsyncRAT signature",
        "rows": len(shas),
        "label": "weak-label, no ground truth",
        "abstain_threshold": int(manifest["abstain_threshold"]),
        "frozen_threshold": FROZEN_THRESHOLD,
        "recall": weak_recall(scores, pred, abstained, sets),
        "note": ("the 30/30 independent review found the unverified pool "
                 "noisy (8/18 reviewed unverified rows looked benign); these "
                 "are weak labels and never gold"),
    }


# ------------------------------------------------------------------- D6

def d6_robustness(conn: sqlite3.Connection, train: dict, test: dict) -> dict:
    """Obfuscated stratum, temporal ordering of positives, drift note."""
    y_true = np.asarray(test["y"], dtype=int)
    shas = [str(value) for value in test["sha256"]]
    score, pred = score_model("lightgbm", train, test)
    obf = []
    for position, sha in enumerate(shas):
        row = conn.execute("SELECT obf_lvl, first_seen FROM dataset "
                           "WHERE sha256=?", (sha,)).fetchone()
        obf.append(str(row[0] or ""))
    mask = np.array([value.startswith("obfuscated") for value in obf])
    stratum = {"rows": int(mask.sum()),
               "positives": int(y_true[mask].sum()),
               "metrics": None}
    if y_true[mask].sum() >= 20:
        stratum["metrics"] = score_block(y_true[mask], pred[mask],
                                         score[mask],
                                         np.array([f"obf{p}" for p in
                                                   np.where(mask)[0]]))
    else:
        stratum["note"] = (f"only {int(y_true[mask].sum())} obfuscated "
                           f"positives; counts only")
    positive_rows = conn.execute(
        "SELECT sha256, first_seen FROM dataset "
        "WHERE lbl_sts IN ('verified','verified_other') AND first_seen "
        "IS NOT NULL ORDER BY first_seen").fetchall()
    dates = [row[1] for row in positive_rows]
    ordered = [str(row[0]) for row in positive_rows]
    split = max(1, int(len(ordered) * 0.7))
    return {
        "obfuscated_stratum": stratum,
        "temporal_positives": {
            "rows": len(ordered),
            "first": dates[0] if dates else None,
            "last": dates[-1] if dates else None,
            "train_era_rows": split,
            "later_era_rows": len(ordered) - split,
            "note": "first_seen comes from the download ledger; a temporal "
                    "split is reported as counts only",
        },
        "concept_drift_note": (
            "positive first_seen values span ledger collection dates, not "
            "authoring dates; benign dates are 10 collection batches. "
            "Drift cannot be measured from these fields"),
    }


# ------------------------------------------------------------------- D7

def d7_explainability(train: dict, test: dict) -> dict:
    """Top-10 contributing references per test row with the frozen model."""
    import tlsh
    from Tools.Models import evaluate
    booster, manifest = load_frozen()
    names = json.loads((FEATURES / "feature_names.json").read_text())[
        "feature_names"][:manifest["vocab_size"]]
    x_test = test["X"][:, :test["vocab_size"]].astype(np.float32)
    raw = booster.predict(x_test, pred_contrib=True)
    contribution = np.asarray(raw.toarray() if hasattr(raw, "toarray")
                              else raw, dtype=float)
    hashes = baseline.tlsh_map(DATA)
    train_shas = [str(value) for value in train["sha256"]]
    rows = []
    for position, sha in enumerate(str(value) for value in test["sha256"]):
        target = hashes.get(sha)
        nearest_sha, nearest_distance = "", None
        if target:
            for candidate in train_shas:
                other = hashes.get(candidate)
                if not other:
                    continue
                try:
                    distance = tlsh.diff(target, other)
                except Exception:
                    continue
                if nearest_distance is None or distance < nearest_distance:
                    nearest_distance, nearest_sha = distance, candidate
        top = top_contributions(contribution[position][:-1], names)
        references = [item["feature"] for item in top]
        rows.append({
            "sha8": sha[:8],
            "top10": top,
            "template": evaluate.template_sentence(references, nearest_sha,
                                                   nearest_distance),
            "nearest_tlsh_sha8": nearest_sha[:8] if nearest_sha else "",
            "nearest_tlsh_distance": nearest_distance,
        })
    return {"rows": rows,
            "model": "frozen capability model (LightGBM pred_contrib)",
            "note": "diagnostic attribution only; no sample was executed"}


# ------------------------------------------------------------------- D8

def d8_abstention(test: dict, manifest: dict, booster: object) -> dict:
    """Coverage vs accuracy around the frozen 357-reference floor."""
    y_true = np.asarray(test["y"], dtype=int)
    structure = np.asarray(test["X_struct"], dtype=float)
    type_index = list(STRUCTURAL_FEATURES).index("structure_typeref_count")
    member_index = list(STRUCTURAL_FEATURES).index("structure_memberref_count")
    combined = structure[:, type_index] + structure[:, member_index]
    x_test = test["X"][:, :test["vocab_size"]].astype(np.float32)
    score = np.asarray(booster.predict(x_test), dtype=float)
    pred = (score >= FROZEN_THRESHOLD).astype(int)
    frozen_floor = int(manifest["abstain_threshold"])
    thresholds = sorted({0, 100, 200, frozen_floor, 500, 1000,
                         int(np.median(combined))})
    curve = coverage_accuracy(combined.astype(int), y_true, pred,
                              tuple(thresholds))
    return {
        "frozen_abstain_threshold": frozen_floor,
        "curve": curve,
        "accuracy_definition": "correct among covered rows at threshold 0.559",
        "note": "coverage/accuracy on the frozen held-out test split; "
                "diagnostic only",
    }


# ------------------------------------------------------------------- main

def load_splits() -> dict[str, dict]:
    return {name: baseline.load_split(FEATURES / f"{name}.npz")
            for name in ("train", "val", "test")}


def script_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Path B frozen-data diagnostics (diagnostic only)")
    parser.add_argument("--out", type=Path, default=OUT_PATH)
    args = parser.parse_args()

    splits = load_splits()
    combined = evaluate_combined(splits)
    booster, manifest = load_frozen()
    conn = db_connection()
    try:
        payload = {
            "header": HEADER,
            "schema": "diagnostics_v2",
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "generated_at": datetime.datetime.now(
                datetime.timezone.utc).isoformat(timespec="seconds"),
            "script_sha256": script_sha256(),
            "seed": SEED,
            "gate": "FAIL",
            "path": "B (frozen data only; no new data)",
            "d1_nested_grouped_cv": d1_nested_cv(combined),
            "d1_held_out_test": d1_held_out_test(splits["train"],
                                                 splits["test"]),
            "d2_model_families": d2_model_families(splits["train"],
                                                   splits["test"]),
            "d3_learning_curve": d3_learning_curve(splits["train"],
                                                   splits["val"]),
            "d4_calibration": d4_calibration(splits["train"], splits["val"],
                                             splits["test"]),
            "d5_weak_label": d5_weak_labels(conn, manifest, booster),
            "d6_robustness": d6_robustness(conn, splits["train"],
                                           splits["test"]),
            "d7_explainability": d7_explainability(splits["train"],
                                                   splits["test"]),
            "d8_abstention": d8_abstention(splits["test"], manifest,
                                           booster),
        }
    finally:
        conn.close()
    payload["run_id"] = hashlib.sha256(
        f"{payload['script_sha256']}{payload['generated_at']}".encode()
    ).hexdigest()[:32]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(args.out), "run_id": payload["run_id"],
                      "gate": "FAIL", "header": HEADER}, indent=1))
    return 0


def evaluate_combined(splits: dict[str, dict]) -> dict:
    """train+val+test concatenated, exactly as the frozen primary rows."""
    from scipy.sparse import vstack
    train, val, test = (splits["train"], splits["val"], splits["test"])
    return {
        "X": vstack([train["X"], val["X"], test["X"]], format="csr"),
        "X_struct": np.vstack([train["X_struct"], val["X_struct"],
                               test["X_struct"]]),
        "y": np.concatenate([train["y"], val["y"], test["y"]]),
        "groups": np.concatenate([train["groups"], val["groups"],
                                  test["groups"]]),
        "sha256": np.concatenate([train["sha256"], val["sha256"],
                                  test["sha256"]]),
        "vocab_size": train["vocab_size"],
    }


if __name__ == "__main__":
    raise SystemExit(main())
