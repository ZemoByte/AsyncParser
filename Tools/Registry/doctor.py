#!/usr/bin/env python3
"""Local doctor for the tool registry, assets, DB freeze, queue and markers."""

from __future__ import annotations

import argparse
import importlib
import io
import json
import sqlite3
from contextlib import redirect_stdout
from pathlib import Path

from Tools.Registry.registry import (
    ROOT,
    load_tools,
    validate_records,
)

DATA = ROOT / "Data"
SAMPLES = ROOT / "Samples"
ASSETS = ROOT / "Tools" / "Models" / "assets"


def _check(name: str, ok: bool, detail: str) -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail}


def _skip(name: str, detail: str = "local data not present") -> dict:
    return {"name": name, "ok": True, "skip": True, "detail": detail}


def check_registry() -> dict:
    tools = load_tools()
    problems = validate_records(tools)
    imported = 0
    for tool in tools:
        try:
            importlib.import_module(tool.module)
            imported += 1
        except Exception as exc:  # pragma: no cover - report real breakage
            problems.append(f"{tool.name}: import failed: {exc}")
    try:
        from Tools.Pipeline.run import CARVER_MODULES, STAGE_MODULES, VOTER_MODULES
        expected = (set(STAGE_MODULES.values())
                    | set(CARVER_MODULES.values())
                    | set(VOTER_MODULES.values()))
        missing = sorted(expected - {tool.module for tool in tools})
        if missing:
            problems.append(f"pipeline stages not in registry: {missing}")
    except Exception as exc:  # pragma: no cover
        problems.append(f"cannot read pipeline modules: {exc}")
    detail = f"{len(tools)} tools, {imported} imported"
    if problems:
        detail += "; " + "; ".join(problems)
    return _check("registry", not problems, detail)


def check_assets() -> dict:
    from Tools.Models import validate_assets
    buffer = io.StringIO()
    try:
        with redirect_stdout(buffer):
            code = validate_assets.main()
    except Exception as exc:
        return _check("assets", False, f"validator raised: {exc}")
    lines = [line for line in buffer.getvalue().splitlines() if line.strip()]
    return _check("assets", code == 0,
                  lines[-1] if lines else f"validator exit {code}")


def check_db_freeze() -> dict:
    from Tools.Pipeline import run
    buffer = io.StringIO()
    try:
        with redirect_stdout(buffer):
            code = run.freeze_check()
    except Exception as exc:
        return _check("db_freeze", False, f"freeze check raised: {exc}")
    lines = [line.strip() for line in buffer.getvalue().splitlines()
             if line.strip() and not line.strip().startswith("FAIL:")]
    detail = " | ".join(lines[-4:]) if lines else f"freeze exit {code}"
    if code != 0:
        failures = [line.strip() for line in buffer.getvalue().splitlines()
                    if line.strip().startswith("FAIL:")]
        detail = "; ".join(failures) or detail
    return _check("db_freeze", code == 0, detail)


def check_queue() -> dict:
    active = DATA / "Audit" / "phase41_deferred.json"
    archived = DATA / "Audit" / "phase41_deferred_deleted.json"
    path = active if active.is_file() else archived
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _check("queue", False, f"cannot read {path}: {exc}")
    deferred = int(payload.get("deferred", 0))
    incoming = sorted((SAMPLES / "_incoming").iterdir()) if (SAMPLES / "_incoming").is_dir() else []
    batch = sorted((SAMPLES / "_batch").iterdir()) if (SAMPLES / "_batch").is_dir() else []
    incoming_files = [p for p in incoming if p.is_file()]
    batch_files = [p for p in batch if p.is_file()]
    if path == active:
        ok = (
            payload.get("status") == "deferred_stopped"
            and deferred == 197
            and len(incoming_files) == deferred
            and not batch_files
        )
    else:
        ok = (
            payload.get("status") == "deleted_deferred"
            and deferred == 0
            and not incoming_files
            and not batch_files
        )
    detail = (f"status={payload.get('status')}; deferred={deferred}; "
              f"incoming={len(incoming_files)}; batch={len(batch_files)}")
    return _check("queue", ok, detail)


def check_markers() -> dict:
    required = [
        DATA / "Labels" / ".labeler.done",
        DATA / "Evidence" / ".rat_king_parser.done",
        DATA / "Evidence" / ".own_yara.done",
        DATA / "Evidence" / ".elastic.done",
        DATA / "Evidence" / ".malpedia.done",
        DATA / "Evidence" / ".malwarebazaar.done",
        DATA / "Evidence" / ".yaraify.done",
        DATA / "Evidence" / ".detect_it_easy.done",
        DATA / "Aggregated" / ".aggregator.done",
        DATA / "Clusters" / ".done",
        DATA / "Structure" / ".done",
        DATA / "Splits" / ".done",
        DATA / "Features" / "metadata.json",
        DATA / "Reports" / "dataset_report.md",
        ASSETS / "capability.json",
    ]
    missing = [str(path.relative_to(ROOT)) for path in required if not path.exists()]
    problems = list(missing)
    try:
        conn = sqlite3.connect(f"file:{DATA / 'DataSet.db'}?mode=ro", uri=True)
        rows = conn.execute("SELECT COUNT(*) FROM dataset").fetchone()[0]
        conn.close()
        labels = len(list((DATA / "Labels").glob("*.json")))
        evidence = len([p for p in (DATA / "Evidence").iterdir() if p.is_dir()])
        clusters = len(list((DATA / "Clusters").glob("*.json")))
        splits = len(list((DATA / "Splits").glob("*.json")))
        if not (labels == evidence == clusters == rows):
            problems.append(f"artifact counts labels={labels} evidence={evidence} "
                            f"clusters={clusters} rows={rows}")
        from Tools.Pipeline.run import FROZEN_SPLIT_COUNT
        if splits != FROZEN_SPLIT_COUNT:
            problems.append(f"split count {splits} != {FROZEN_SPLIT_COUNT}")
    except Exception as exc:
        problems.append(f"marker count check failed: {exc}")
    detail = f"{len(required)} required paths; {len(missing)} missing"
    if problems:
        detail += "; " + "; ".join(problems)
    return _check("markers", not problems, detail)


def run_doctor(skip_data: bool = False) -> dict:
    checks = [check_registry(), check_assets()]
    if not skip_data:
        if (DATA / "DataSet.db").is_file():
            checks += [check_db_freeze(), check_queue(), check_markers()]
        else:
            checks += [
                _skip("db_freeze"),
                _skip("queue"),
                _skip("markers"),
            ]
    problems = [
        f"{item['name']}: {item['detail']}"
        for item in checks if not item["ok"]
    ]
    return {"ok": not problems, "checks": checks, "problems": problems}


def main() -> int:
    parser = argparse.ArgumentParser(description="AsyncParser local doctor")
    parser.add_argument("command", nargs="?", default="doctor",
                        choices=("doctor",))
    parser.add_argument("--skip-data", action="store_true",
                        help="skip DB/freeze/queue checks (public CI)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = run_doctor(skip_data=args.skip_data)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result["checks"]:
            label = "skip" if item.get("skip") else (
                "ok" if item["ok"] else "FAIL")
            print(f"[{label}] {item['name']}: {item['detail']}")
        print("doctor: " + ("ok" if result["ok"] else "FAILED"))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
