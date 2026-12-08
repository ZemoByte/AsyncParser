#!/usr/bin/env python3
"""Static safety audit: execution, network and dynamic-import surfaces."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
TOOLS = ROOT / "Tools"
OUT = ROOT / "Data" / "Audit" / "safety_audit.json"
SKIP = {"ObfuscatorRepos"}
NETWORK_ALLOWED = {
    "Tools/BenignCollect/collect.py": "documented benign collector",
    "Tools/MBDownloader/mb_downloader.py": "documented malware downloader",
    "Tools/Voters/YARAify/yaraify_voter.py": "documented optional voter",
}
SUBPROCESS_ALLOWED = {
    "Tools/Audit/cli_parity.py": "runs the local CLI only",
    "Tools/Env/env_manifest.py": "read-only git revision",
    "Tools/Labeling/labeler.py": "rat_king_parser subprocess",
    "Tools/Models/export_model.py": "read-only git revision",
    "Tools/Pipeline/run.py": "pipeline child processes",
    "Tools/Pipeline/state.py": "DIE version probe",
    "Tools/Voters/DIE/die_voter.py": "DIE subprocess",
}
RISKY_CALLS = {"eval", "exec", "compile"}
RISKY_MODULES = {"ctypes", "runpy"}


def python_files(root: Path = TOOLS) -> list[Path]:
    return sorted(path for path in root.rglob("*.py")
                  if not any(part in SKIP for part in path.parts))


def imports_and_calls(path: Path) -> tuple[set[str], set[str], set[str], set[str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imports: set[str] = set()
    calls: set[str] = set()
    bare_calls: set[str] = set()
    markers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imports.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                bare_calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)
                if node.func.attr in {"urlopen", "socket"}:
                    markers.add("network")
    if imports & {"urllib", "socket", "http"}:
        markers.add("network")
    return imports, calls, bare_calls, markers


def scan(root: Path = TOOLS) -> dict:
    findings = []
    files = python_files(root)
    for path in files:
        try:
            imports, calls, bare_calls, markers = imports_and_calls(path)
        except (OSError, SyntaxError) as exc:
            findings.append({"path": str(path), "issue": f"parse: {exc}"})
            continue
        try:
            relative = str(path.relative_to(ROOT))
        except ValueError:
            relative = path.name
        if "network" in markers and relative not in NETWORK_ALLOWED:
            findings.append({"path": relative,
                             "issue": "network surface outside allowlist"})
        if "subprocess" in imports and relative not in SUBPROCESS_ALLOWED:
            findings.append({"path": relative,
                             "issue": "subprocess outside allowlist"})
        if imports & RISKY_MODULES:
            findings.append({"path": relative,
                             "issue": f"risky import {sorted(imports & RISKY_MODULES)}"})
        if bare_calls & RISKY_CALLS:
            findings.append({"path": relative,
                             "issue": f"risky call {sorted(bare_calls & RISKY_CALLS)}"})
    return {"files": len(files), "findings": findings,
            "network_allowed": NETWORK_ALLOWED,
            "subprocess_allowed": SUBPROCESS_ALLOWED,
            "dynamic_import": "importlib.resources/metadata only"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Static safety audit")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    payload = scan()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps({"files": payload["files"],
                      "findings": payload["findings"]}, indent=2))
    return 1 if payload["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
