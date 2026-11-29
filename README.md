# AsyncParser

AsyncParser is a static, capability-based research prototype for analysing
.NET AsyncRAT client payloads. It extracts external references from .NET
metadata and PE imports, evaluates them with cluster-aware machine-learning
experiments, and exposes a read-only command-line classifier. The project is
intended for research and education, not operational deployment.

## Status

**Research prototype — NOT VALIDATED. The dataset gate is FAIL.**

The frozen evaluation is diagnostic only. Capability features rank above a
single P/Invoke baseline on threshold-free metrics, but the operating-point
confidence intervals overlap and the dataset does not satisfy the gate.
Nothing in this repository is a validated detector or a real-world detection
claim.

## Safety

- Static parsing only: samples are never executed, imported as modules or
  built.
- No malware samples are published in this repository.
- Do not upload samples, credentials or sensitive metadata to public
  services.
- Treat any locally obtained corpus and derived metadata as sensitive.

## Installation

Python 3.10+ is required. From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e .
```

The project is CPU-only; no GPU is required.

## Command-line interface

```bash
asyncparser-detect --file /path/to/file.exe
asyncparser-detect --json --file /path/to/file.exe
asyncparser-detect --dir /path/to/folder
```

`--dir` scans `.exe` files non-recursively. The equivalent module invocation
is `python3 -m Tools.Models.predict`.

Every output begins with:

```text
NOT VALIDATED — dataset gate failed; research prototype; not a detector.
```

Exit codes: `0` scored, `2` abstained, `1` error. Stage 1 abstains for
non-.NET files, parse failures, fewer than 357 combined TypeRef+MemberRef
entries, or when the frozen model does not predict RAT. Stage 2 is a narrow
AsyncRAT-vs-XWorm diagnostic only.

## Capabilities

- External .NET metadata references: TypeRef, MemberRef, AssemblyRef,
  ImplMap and PE imports.
- Training-only capability vocabularies and cluster-disjoint evaluation.
- Grouped out-of-fold thresholds, cluster bootstrap intervals, mixed LOCO,
  calibration and abstention analysis.
- Native LightGBM text models with JSON manifests; no joblib inference.
- Optional extension analyses for CIL opcode profiles, TLSH similarity,
  cluster projection and static feature-to-behaviour mapping.

## Data and model availability

No malware samples are included. Native model manifests and text files under
`Data/Models/` are tracked so the static CLI can run. Corpus databases,
derived feature matrices, split files, cluster files and evidence directories
are local research artifacts and are not part of the public tree.

## Reproduce the public CLI

```bash
python3 -m pip install -e .
asyncparser-detect --help
python3 -m compileall Tools
asyncparser-detect --file /path/to/a/local/file.exe
```

Use only files you are authorised to analyse. The CLI performs static parsing
and does not execute the input.
