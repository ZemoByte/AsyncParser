# AsyncParser

AsyncParser is a static, capability-based research prototype for analysing
.NET AsyncRAT client payloads. It extracts external references from .NET
metadata and PE imports, evaluates them with cluster-aware machine-learning
experiments, and exposes a read-only command-line classifier. The project is
intended for research and education, not operational deployment.

## Status

**Research prototype — dataset gate PASS; diagnostic model; not a real-world
detector.**

The **Stage 1 RAT-vs-benign data-composition gate passes** on the current
**1,865-row / 1,354-cluster** snapshot: AsyncRAT 154 rows / 110 clusters /
largest 17 = 11.04%; active benign 129 / 70 / 19 = 14.7%.
**Stage 1 PASS is a dataset-composition gate (cluster count/share), not model
validation.** The capability model's test F1 is **.9024** at 0.5 (precision
.8409, recall .9737; PR-AUC .9930, ROC-AUC .9855) on **38 test positives**;
at the frozen .559 threshold F1 is **.9136**. It is inflated by **17
near-duplicate test clusters** (17/57 by TLSH <=100; 16 with capability
Jaccard >= 0.99). The conservative leakage-adjusted F1 is **.8511 on 21
positives** (drop all 17) or **.8571 on 22** (drop the 16 Jaccard >= 0.99
rows). Coverage is limited: **464/704 benign rows abstain (65.9%)**; the test
split covers **52/58 (89.7%)** under the CLI external-reference rule (35/38
positives; 3 positives and 3 negatives abstain). The temporal val split is
degenerate at the 40% threshold (largest positive share 40.5%); the model
result remains diagnostic.

**Stage 2 passes** on the composition gate: QuasarRAT 9/8/22.2%, **DcRat
10/10/10.0%**, XWorm 56/43/7.1%, and **VenomRAT 23/22/8.7%**. DcRat and
VenomRAT are not fitted as Stage 2 models; the added rows are
`verified_other` .NET clients with independent family-level evidence in
distinct clusters. The overall gate is **PASS**, so the CLI banner is
**VALIDATED — dataset gate passed; diagnostic model**. Clusters use TLSH
distance plus a shared parsed config value (mutex, AES key or C2 host), with a
TLSH-only fallback. The Stage 1 model was retrained on the resulting
**381-row** split; Stage 2 remains the narrow AsyncRAT-vs-XWorm diagnostic
plus family-neighbour rules. Phase 42B pruned the capability model to
**263 features** (274 with structural features) with bit-identical test
predictions and unchanged metrics. Phase 42C replaces the four separate .NET
metadata carvers with one metadata pass (exact parity on 1,559 carved
samples) and retires ImportTable from the active pipeline; the ImportTable
module remains as an archived fallback and every tool remains. This is not a
validated detector or a real-world detection claim.

Family samples are organized under `Samples/AsyncRAT`, `Samples/DcRat`,
`Samples/XWorm`, `Samples/QuasarRAT`, `Samples/VenomRAT`, `Samples/Benign`,
with `_incoming` and `_rejected` staging. A resumable DcRat queue targets up
to 300 candidates; Phase 41 processed 80 queue entries, imported three
verified clients and quarantined 77 rejects without deleting samples. Duplicate
cluster members were represented once to preserve the composition gate.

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
VALIDATED — dataset gate passed; diagnostic model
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
VALIDATED — dataset gate passed; diagnostic model.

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
