#!/usr/bin/env python3
"""Shared label vocabulary and final-label loader.

One map lives here so the labeler, aggregator, clusterer and importer cannot
drift apart.  `load_final_label` returns the aggregated label when it exists,
merged over the parser label so downstream fields such as `is_dotnet` and
`config` survive.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "Data"

FAMILY_MAP = {
    "asyncrat": "AsyncRAT",
    "dcrat": "DcRat",
    "darkcrystal": "DcRat",
    "njrat": "NjRAT",
    "bladabindi": "NjRAT",
    "remcos": "Remcos",
    "remvio": "Remcos",
    "socmer": "Remcos",
    "quasarrat": "QuasarRAT",
    "quasar": "QuasarRAT",
    "cinarat": "QuasarRAT",
    "yggdrasil": "QuasarRAT",
    "venomrat": "VenomRAT",
    "xworm": "XWorm",
    "xenorat": "XenoRat",
    "othermalware": "OtherMalware",
    "benign": "Benign",
    "no match": "",
    "": "",
}

FAMILY_VERDICTS = frozenset({
    "AsyncRAT", "DcRat", "NjRAT", "Remcos",
    "QuasarRAT", "VenomRAT", "XWorm", "XenoRat",
})

STRENGTHS = frozenset({"strong", "medium", "weak"})
LABEL_STATUSES = frozenset({
    "verified", "verified_other", "unverified", "rejected_non_dotnet",
    "rejected_hash_mismatch", "reference_only", "review", "benign",
})
GOLD_COLUMNS = (
    "sha256", "cluster_id", "current_status", "current_family",
    "gold_status", "gold_family", "confidence", "analyst", "date",
    "notes", "evidence",
)


def canonical_family(raw) -> str:
    """Map a raw parser/voter family string to the fixed vocabulary.

    Empty input maps to "" (no family).  Unknown values are rejected; the
    caller decides whether that is a parse error or a hard failure.
    """
    value = str(raw or "").strip()
    if not value:
        return ""
    canonical = FAMILY_MAP.get(value.lower())
    if canonical is None:
        raise RuntimeError(f"unknown suggested family: {value}")
    return canonical


def _read_envelope(path: Path, sha256: str) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"JSON in {path} is not an object")
    if str(payload.get("sha256") or "") != sha256:
        raise RuntimeError(f"sha256 mismatch in {path}")
    fields = payload.get("fields")
    if not isinstance(fields, dict):
        raise RuntimeError(f"missing fields object in {path}")
    return fields


def load_final_label(sha256: str, data_dir: Path | None = None) -> dict:
    """Return the final label fields for one sample.

    The aggregated label, when present, overrides the parser label field by
    field.  The merge is deliberate: the aggregator does not need to repeat
    `is_dotnet`, `config` or `obf_lvl`, and the clusterer still needs them.
    """
    base = Path(data_dir) if data_dir is not None else DATA_DIR
    label_path = base / "Labels" / f"{sha256}.json"
    aggregate_path = base / "Aggregated" / f"{sha256}.json"

    fields: dict = {}
    if label_path.is_file():
        fields.update(_read_envelope(label_path, sha256))
    if aggregate_path.is_file():
        fields.update(_read_envelope(aggregate_path, sha256))
    if not fields:
        raise RuntimeError(
            f"missing final label for {sha256}: looked for {label_path} and {aggregate_path}"
        )
    return fields


def lineage_only_verified(data_dir: Path | None = None) -> list[dict]:
    """Verified rows supported only by own-YARA/MB lineage groups."""
    base = Path(data_dir) if data_dir is not None else DATA_DIR
    results = []
    for path in sorted((base / "Aggregated").glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        fields = payload.get("fields")
        if not isinstance(fields, dict) or fields.get("lbl_sts") != "verified":
            continue
        reason = fields.get("lbl_reason")
        if isinstance(reason, str):
            try:
                reason = json.loads(reason)
            except json.JSONDecodeError:
                continue
        if isinstance(reason, dict) and reason.get("lineage_only"):
            results.append({"sha256": str(payload.get("sha256") or path.stem),
                            "groups": reason.get("groups") or {}})
    return results


def load_gold_labels(data_dir: Path | None = None) -> dict[str, dict]:
    """Read Data/Gold/gold.csv, if it exists.

    Human fields may be blank.  A non-empty `gold_status` is validated against
    the fixed vocabulary and a non-empty `gold_family` against the family map.
    """
    base = Path(data_dir) if data_dir is not None else DATA_DIR
    path = base / "Gold" / "gold.csv"
    if not path.is_file():
        return {}
    result: dict[str, dict] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = set(reader.fieldnames or [])
        missing = {"sha256"} - fieldnames
        if missing:
            raise RuntimeError(f"gold CSV missing columns: {sorted(missing)}")
        if "gold_status" not in fieldnames and "gold_family" not in fieldnames:
            # A provisional-only manifest (no human gold columns) carries no
            # gold labels. Never treat provisional values as human gold.
            return {}
        if "gold_status" not in fieldnames or "gold_family" not in fieldnames:
            raise RuntimeError(
                "gold CSV must contain both gold_status and gold_family"
            )
        for line_number, row in enumerate(reader, start=2):
            sha256 = str(row.get("sha256") or "").strip()
            if not sha256:
                continue
            if sha256 in result:
                raise RuntimeError(f"duplicate gold row for {sha256} at line {line_number}")
            status = str(row.get("gold_status") or "").strip()
            if status and status not in LABEL_STATUSES:
                raise RuntimeError(f"unknown gold_status {status!r} at line {line_number}")
            family = str(row.get("gold_family") or "").strip()
            if family:
                canonical_family(family)
            result[sha256] = {"gold_status": status, "gold_family": family}
    return result
