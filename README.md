# AsyncParser

AsyncParser is a static, capability-based research prototype for analysing
.NET AsyncRAT client payloads. It extracts external references from .NET
metadata and PE imports, evaluates them with cluster-aware machine-learning
experiments, and exposes a read-only command-line classifier. The project is
intended for research and education, not operational deployment.

## Status

**Research prototype — dataset-composition gate PASS; model NOT validated.**

Stage 1 (RAT vs benign) passes the **dataset-composition gate** on the current
**1,865-row / 1,354-cluster** snapshot: AsyncRAT 154 rows / 110 clusters /
largest 17 = 11.04%; active benign 129 / 70 / 19 = 14.7%.

Stage 2 (family composition) passes: XWorm 56 / 43 / 7.1%, QuasarRAT
9 / 8 / 22.2%, VenomRAT 23 / 22 / 8.7%, DcRat 10 / 10 / 10.0%.

These gates compare cluster counts and shares; they are **not model
validation**. The capability model is a diagnostic research prototype. The
CLI banner is `DATASET GATE PASSED — model NOT validated; research prototype`.

The Stage 1 model uses 263 capability features (274 with structural features)
and a cluster-disjoint **381-row** split. Clusters use TLSH distance plus a
shared parsed config value (mutex, AES key or C2 host), with a TLSH-only
fallback. Phase 42C replaced the four separate .NET metadata carvers with one
metadata pass and retired ImportTable from the active pipeline; the module
remains as an archived fallback. Phase 42E added 7 XWorm and 5 QuasarRAT
clients in new clusters. Phase 42G deleted the deferred DcRat queue; no sample
is executed.

Family samples are organized under `Samples/AsyncRAT`, `Samples/DcRat`,
`Samples/XWorm`, `Samples/QuasarRAT`, `Samples/VenomRAT`, `Samples/Benign`,
with `_incoming` staging. Duplicate cluster members were represented once to
preserve the composition gate.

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
DATASET GATE PASSED — model NOT validated; research prototype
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
output carries a stable `schema_version` and additive evidence fields; it
reports `dataset_gate` (`PASS`/`FAIL`) and `model_validated` (always `false`)
instead of a positive validation flag. The decision threshold, abstain rule
and exit codes are unchanged. Stage 2 uses metadata-only reference digests
shipped with the package and abstains when no eligible neighbour is available.

Example human output:

```text
DATASET GATE PASSED — model NOT validated; research prototype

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

## Model card

- **Stage 1:** 263 capability features (274 with structural), LightGBM;
  frozen threshold **0.559** (`0.559490936548379`); abstain below **357**
  combined TypeRef+MemberRef references.
- **Test result:** F1 **.9136** at 0.559 (raw **.9024** at 0.5); precision
  .8409; recall .9737; PR-AUC **.9930**; ROC-AUC **.9855**; **38** test
  positives.
- **Leakage:** **17/58** test clusters have a nearest train cluster at
  TLSH <= 100; 16 at capability Jaccard >= 0.99. Conservative F1 **.8511 on
  21 positives** (drop all 17) or **.8571 on 22** (drop 16).
- **Coverage:** **52/58** test rows (35/38 positives); benign abstention
  **464/704 (65.9%)**.
- **Stage 2:** narrow AsyncRAT-vs-XWorm diagnostic; DcRat, QuasarRAT and
  VenomRAT are not modeled by the Stage 2 classifier.

## Limitations

- Stage 1 PASS is a **dataset-composition gate**, not model validation.
- Stage 2 PASS is a **family-composition gate**, not family-classifier
  validation.
- DcRat, QuasarRAT and VenomRAT rows are not modeled by the Stage 2
  classifier.
- The Stage 2 model is the legacy AsyncRAT-vs-XWorm artifact
  (`legacy_frozen_unverified`); it is not reproducible.
- No real-world validation. The corpus is curated, the test set has 38
  positives, and near-duplicate leakage plus limited coverage inflate the
  diagnostic result.
- The author hand-checked all **9/9** added rows on 2026-12-12: 3 DcRat,
  3 QuasarRAT and 3 VenomRAT. FlareVM static evidence is recorded in
  `Data/Audit/phase42i_flarevm_evidence.csv`.
- One QuasarRAT row uses `Pulsar.Client` / `Pulsar.Common` naming, a
  QuasarRAT derivative; it is recorded as a **variant note** with no label
  change. This is static review evidence only; no dynamic validation is
  claimed.
- The temporal val split is degenerate (largest positive share 40.5%);
  results are diagnostic.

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

## Checks

```bash
make check        # public-safe; skips local tests/data when absent
make check-local  # full local suite, gold scorer, freeze and gate
```

`make check` runs the public smoke test, compileall, pip check, asset
validator, safety audit and registry doctor. It runs the local test suite only
when `Data/DataSet.db` and `Data/Splits` are present; otherwise it prints
`[skip] local tests/data not present`. `make check-local` always runs the full
local checks.

Use only files you are authorised to analyse. The CLI performs static parsing
and does not execute the input.
