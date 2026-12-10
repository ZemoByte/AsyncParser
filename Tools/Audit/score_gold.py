#!/usr/bin/env python3
"""Score voter evidence against the human-filled blind gold packet.

This is a post-labeling tool. It never writes to Data/Gold or DataSet.db and
never treats voter evidence or the independent AI review as ground truth.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from collections import Counter, defaultdict
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
DEFAULT_PACKET = ROOT / "Docs" / "Evidence" / "GOLD_LABELING_PACKET.csv"
DEFAULT_EVIDENCE = ROOT / "Data" / "Evidence"

POSITIVE_LABELS = {"in_scope_asyncrat_client", "in_scope_rat_client"}
NEGATIVE_LABELS = {"benign"}
EXCLUDED_LABELS = {"out_of_scope", "uncertain"}
ALL_LABELS = POSITIVE_LABELS | NEGATIVE_LABELS | EXCLUDED_LABELS


def read_packet(path: Path) -> list[dict]:
    """Read the CSV packet, ignoring leading comment lines."""
    text = Path(path).read_text(encoding="utf-8-sig")
    data_lines = [line for line in text.splitlines() if not line.startswith("#")]
    if not data_lines:
        raise ValueError("packet has no CSV header")
    return list(csv.DictReader(io.StringIO("\n".join(data_lines))))


def read_evidence(evidence_root: Path, sha256: str) -> dict[str, dict]:
    """Read evidence rows keyed by source; no network and no label files."""
    directory = Path(evidence_root) / sha256
    if not directory.is_dir():
        return {}
    result = {}
    for path in sorted(directory.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        fields = payload.get("fields")
        if not isinstance(fields, dict):
            continue
        source = str(fields.get("source") or path.stem)
        verdict = str(fields.get("verdict") or "no_match")
        result[source] = {
            "source": source,
            "group": str(fields.get("independence_group") or ""),
            "verdict": verdict,
            "strength": str(fields.get("strength") or ""),
            "positive": verdict != "no_match",
        }
    return result


def _metrics(rows: list[tuple[int, int]]) -> dict:
    tp = sum(1 for truth, pred in rows if truth == 1 and pred == 1)
    fp = sum(1 for truth, pred in rows if truth == 0 and pred == 1)
    tn = sum(1 for truth, pred in rows if truth == 0 and pred == 0)
    fn = sum(1 for truth, pred in rows if truth == 1 and pred == 0)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None
          and precision + recall else None)
    return {
        "rows": len(rows), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
    }


def score(packet: Path, evidence_root: Path) -> dict:
    rows = read_packet(packet)
    errors = []
    seen = set()
    included = []
    excluded = Counter()
    label_counts = Counter()
    for row in rows:
        sha = str(row.get("sha256") or "").strip().lower()
        label = str(row.get("human_label") or "").strip()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            errors.append(f"invalid sha256: {sha!r}")
            continue
        if sha in seen:
            errors.append(f"duplicate sha256: {sha}")
            continue
        seen.add(sha)
        label_counts[label or "<blank>"] += 1
        if not label:
            continue
        if label not in ALL_LABELS:
            errors.append(f"unknown human_label {label!r} for {sha}")
            continue
        if label in EXCLUDED_LABELS:
            excluded[label] += 1
            continue
        truth = 1 if label in POSITIVE_LABELS else 0
        included.append((sha, truth))

    evidence_by_sha = {sha: read_evidence(evidence_root, sha) for sha, _ in included}
    by_group = defaultdict(list)
    by_source = defaultdict(list)
    for sha, truth in included:
        evidence = evidence_by_sha[sha]
        groups = {}
        for item in evidence.values():
            group = item["group"] or item["source"]
            by_source[item["source"]].append((truth, int(item["positive"])))
            groups[group] = groups.get(group, False) or item["positive"]
        for group, positive in groups.items():
            by_group[group].append((truth, int(positive)))

    def block(mapping, field):
        def key_of(item):
            return item["group"] or item["source"] if field == "group" else item["source"]

        result = {}
        for name, pairs in sorted(mapping.items()):
            missing = [
                (truth, 0) for sha, truth in included
                if not any(key_of(item) == name
                           for item in evidence_by_sha[sha].values())
            ]
            result[name] = {
                "coverage": len(pairs) / len(included) if included else None,
                "covered": len(pairs),
                "metrics_on_covered": _metrics(pairs),
                "metrics_missing_as_no_match": _metrics(pairs + missing),
            }
        return result

    return {
        "packet": str(packet),
        "evidence_root": str(evidence_root),
        "rows_total": len(rows),
        "rows_scored": len(included),
        "rows_unlabeled": sum(1 for r in rows if not str(r.get("human_label") or "").strip()),
        "excluded_out_of_scope": excluded["out_of_scope"],
        "excluded_uncertain": excluded["uncertain"],
        "label_counts": dict(sorted(label_counts.items())),
        "groups": block(by_group, "group"),
        "sources": block(by_source, "source"),
        "errors": errors,
        "note": ("Human labels only; out_of_scope and uncertain are excluded "
                 "from binary metrics. Missing voter evidence is reported as "
                 "reduced coverage and, separately, as no_match."),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Score voter evidence against human gold labels")
    parser.add_argument("--packet", type=Path, default=DEFAULT_PACKET)
    parser.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    result = score(args.packet, args.evidence_root)
    text = json.dumps(result, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
