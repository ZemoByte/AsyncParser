#!/usr/bin/env python3
"""Central registry of AsyncParser tools.

The registry is data, not discovery logic: every tool has a small record with
its module, stage, command, inputs, outputs, schema versions, health check and
tests. ``Tools.Registry doctor`` validates the records and imports the modules.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

REGISTRY = Path(__file__).with_name("tools.json")
ROOT = Path(__file__).resolve().parents[2]
REQUIRED_FIELDS = (
    "name", "path", "module", "stage", "pipeline", "entry_point", "command",
    "inputs", "outputs", "schema_versions", "health_check", "tests",
)


@dataclass(frozen=True)
class Tool:
    name: str
    path: str
    module: str
    stage: str
    pipeline: bool
    entry_point: bool
    command: str
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    schema_versions: dict
    health_check: str
    tests: tuple[str, ...]


def load_tools(path: Path = REGISTRY) -> list[Tool]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    tools = []
    for item in payload:
        missing = [field for field in REQUIRED_FIELDS if field not in item]
        if missing:
            raise RuntimeError(f"registry record missing {missing}: {item}")
        tools.append(Tool(
            name=str(item["name"]),
            path=str(item["path"]),
            module=str(item["module"]),
            stage=str(item["stage"]),
            pipeline=bool(item["pipeline"]),
            entry_point=bool(item["entry_point"]),
            command=str(item["command"]),
            inputs=tuple(str(value) for value in item["inputs"]),
            outputs=tuple(str(value) for value in item["outputs"]),
            schema_versions=dict(item["schema_versions"]),
            health_check=str(item["health_check"]),
            tests=tuple(str(value) for value in item["tests"]),
        ))
    return tools


def validate_records(tools: list[Tool]) -> list[str]:
    problems = []
    names = set()
    modules = set()
    for tool in tools:
        if tool.name in names:
            problems.append(f"duplicate tool name: {tool.name}")
        names.add(tool.name)
        if tool.module in modules:
            problems.append(f"duplicate tool module: {tool.module}")
        modules.add(tool.module)
        if not tool.path.endswith(".py"):
            problems.append(f"{tool.name}: path does not end in .py")
        elif not (ROOT / tool.path).is_file():
            problems.append(f"{tool.name}: missing file {tool.path}")
        if not tool.module.startswith("Tools."):
            problems.append(f"{tool.name}: module is outside Tools.*")
        if tool.entry_point and not tool.command.startswith("python3 -m "):
            problems.append(f"{tool.name}: entry point has no module command")
        if not tool.inputs:
            problems.append(f"{tool.name}: no inputs recorded")
        if not tool.outputs:
            problems.append(f"{tool.name}: no outputs recorded")
    return problems


def pipeline_tools(tools: list[Tool]) -> list[Tool]:
    return [tool for tool in tools if tool.pipeline]
