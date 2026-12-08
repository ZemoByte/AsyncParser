# AsyncParser

AsyncParser is a static, capability-based research prototype for analysing
.NET AsyncRAT client payloads. It extracts external references from .NET
metadata and PE imports, evaluates them with cluster-aware machine-learning
experiments, and exposes a read-only command-line classifier. The project is
intended for research and education, not operational deployment.

## Status

**Research prototype — NOT VALIDATED. The overall dataset gate is FAIL.**

The **Stage 1 RAT-vs-benign data-composition gate passes** on the current
1,826-row snapshot after config-based reclustering: AsyncRAT 154 rows / 110
clusters / largest 17 = 11.04%; active benign 129 / 70 / 19 = 14.7%.
**Stage 1 PASS is a dataset-composition gate (cluster count/share), not model
validation.** The headline test F1 .9062 is inflated by **9 near-duplicate
test clusters** (9/51; 8 with capability Jaccard >= 0.99; 9/32 = 28.1% of
test positives); the conservative
leakage-adjusted F1 is **.8696 on 23 positives** (.8750 on 24 if only the 8
near-identical rows are dropped). Coverage is limited: **464/704 benign rows
abstain (65.9%)**; the test split covers **45/52 (86.5%)** under the CLI
external-reference rule (47/52 = 90.4% by total structure counts; 4 test
positives abstain).

**Stage 2 is partial**: QuasarRAT 4/3/50%, XWorm 49/36/8.2% and VenomRAT
5/5/20% pass; DcRat is **1/1/100%** (one row / one cluster) and is
**excluded** for insufficient independent evidence. The single DcRat
candidate remains under a MalwareBazaar DcRat vs YARAify XWorm conflict and
is not used. The overall gate remains **FAIL**, so the CLI stays **NOT
VALIDATED**. Clusters use TLSH distance plus a shared parsed config value
(mutex, AES key or C2 host), with a TLSH-only fallback for rows without
parsed config; the old 89-row component splits into 57 clusters and 18 rows
use the fallback. The Stage 1 model was retrained on the resulting 342-row
split; Stage 2 remains the narrow AsyncRAT-vs-XWorm diagnostic. This is not a validated detector or a real-world detection claim.

## Safety

- Static parsing only: samples are never executed, imported as modules or
  built.
- No malware samples are published in this repository.
- Do not upload samples, credentials or sensitive metadata to public
  services.
- Treat any locally obtained corpus and derived metadata as sensitive.

## Installation

Python 3.12+ is required. From the repository root:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Optional reporting figures:

```bash
python -m pip install -e ".[reports]"
```

Optional `uv` route:

```bash
uv venv --python 3.12 .venv
uv sync --locked
```

`python-tlsh==4.5.0` is source-only and requires a C++ compiler plus Python
development headers. No prebuilt wheel or pure-Python replacement is added.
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

The banner is derived from the packaged gate evidence. A manifest that claims
PASS without passing Stage 1 and Stage 2 evidence falls back to
NOT VALIDATED. Exit codes: `0` scored, `2` abstained, `1` error. Stage 1 abstains for
non-.NET files, parse failures, fewer than 357 combined TypeRef+MemberRef
entries, or when the packaged model does not predict RAT. Stage 2 is a narrow
AsyncRAT-vs-XWorm diagnostic only.

Additional options: `--verbose` logs to stderr, `--fail-on` selects
`all-abstain` (default), `any-rat` or `none`, `--max-files N` bounds a
directory scan, `--redact-sha` shortens the SHA in human output, and
`--allow-untrusted-models` bypasses the shipped model hash allowlist. JSON
output carries a stable `schema_version` and additive evidence fields; default
the default decision threshold, abstain rule and exit codes are unchanged. Stage 2 uses metadata-only
reference digests shipped with the package and abstains when no eligible
neighbour is available.

Example human output:

```text
NOT VALIDATED — dataset gate failed; research prototype; not a detector.

AsyncParser - static diagnostic
File        : sample.exe
SHA-256     : da6546f251345864e2e70ae5a3f4c20ca7b095bd153e73880ddc06c156e628da

STAGE 1 - RAT VS BENIGN
Score       : ###########|######## 100.0%
Threshold   : 0.559
Decision    : RAT (diagnostic)

Research prototype - no operational detection claim.
```

Set `NO_COLOR=1` to disable ANSI colour. Non-interactive output is plain
text, and `TERM=dumb` also disables colour.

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

No malware samples or download ledger are included. Native model manifests and
text files are packaged with the project so the static CLI can run. The
training corpus, derived feature matrices, split files, cluster files and
evidence directories are local research artifacts and are not distributed.
Stage 1 provenance is reproducible locally from the feature matrices; Stage 2
remains a legacy frozen artifact and is not fully reproducible.

## Reproduce the public CLI

```bash
python3 -m pip install -e .
asyncparser-detect --help
python3 -m compileall Tools
python tests/test_cli_smoke.py
asyncparser-detect --file /path/to/a/local/file.exe
```

Use only files you are authorised to analyse. The CLI performs static parsing
and does not execute the input.
