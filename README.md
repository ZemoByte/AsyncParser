# AsyncParser

[![smoke](https://github.com/ZemoByte/AsyncParser/actions/workflows/smoke.yml/badge.svg)](https://github.com/ZemoByte/AsyncParser/actions/workflows/smoke.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Research prototype](https://img.shields.io/badge/status-research%20prototype-orange.svg)](#status)

**Static, capability-based research prototype for .NET AsyncRAT client payloads.**

AsyncParser extracts external references from .NET metadata and PE imports,
scores them with a cluster-aware LightGBM model, and exposes a read-only
command-line classifier. It is built for research and education, not for
operational deployment.

> **Status:** dataset-composition gate **PASS** — model **NOT validated**.
> The CLI banner always states this. Read the [limitations](#limitations)
> before using any output.

## At a glance

| | |
|---|---|
| **Scope** | Static analysis of .NET AsyncRAT client payloads; other families are comparison data |
| **Stage 1** | RAT vs benign, 263 capability features, LightGBM |
| **Stage 2** | AsyncRAT vs XWorm diagnostic only (legacy artifact, n=29) |
| **Dataset** | 1,865 rows / 1,354 clusters / 381 cluster-disjoint splits |
| **Test result** | F1 **.9136** at 0.559; conservative **.8511–.8571** |
| **Runtime** | Python 3.12+, CPU-only |
| **Safety** | Static parsing only; samples are never executed or distributed |

## What it does

- Extracts **external references** from .NET metadata — TypeRef, MemberRef,
  AssemblyRef and ImplMap — plus PE imports. The model does not use a sample's
  own type, method, field or user-string names.
- Fits capability vocabularies on the **training split only** and counts
  **clusters**, not files, so near-duplicates do not inflate the results.
- Runs two stages:
  - **Stage 1** — RAT vs benign.
  - **Stage 2** — family diagnostic for AsyncRAT vs XWorm only.
- Both stages may **abstain** when the input has too little readable metadata
  or no close family reference.
- Ships native LightGBM text models and JSON manifests; prediction does not
  require joblib or a GPU.

## Quick start

Python **3.12** is the supported runtime.

```bash
git clone https://github.com/ZemoByte/AsyncParser.git
cd AsyncParser
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
asyncparser-detect --file /path/to/sample.exe
```

`python-tlsh` is source-only and needs a C++ compiler plus Python development
headers. On Python 3.14+, `pip install -e .` may fail while building
`yara-python`; use Python 3.12 for the full install.

## Command-line interface

```bash
asyncparser-detect --file suspicious.exe        # human report
asyncparser-detect --json --file suspicious.exe # machine-readable
asyncparser-detect --dir ./samples              # non-recursive .exe scan
```

Every run starts with:

```text
DATASET GATE PASSED — model NOT validated; research prototype
```

Exit codes: `0` scored, `2` abstained, `1` error. `--verbose` sends parser
diagnostics to stderr; `--redact-sha` shortens the SHA in human output;
`--fail-on` selects `all-abstain` (default), `any-rat` or `none`.

Example:

```text
DATASET GATE PASSED — model NOT validated; research prototype

AsyncParser · static diagnostic
File        : sample.exe
SHA-256     : 6d7a6fde95a2b8793af1d9338fd6f911ef2bd755ea64048668045dbd39959242

STAGE 1 — RAT VS BENIGN
Score       : ░░░░░░░░░░░│░░░░░░░░   0.2%
Threshold   : 0.559
Decision    : benign (diagnostic)

STAGE 2 — FAMILY
Status      : ABSTAIN
Reason      : only AsyncRAT vs XWorm is modeled; other families are not

Research prototype — no operational detection claim.
```

## Model card

### Stage 1 — RAT vs benign

| Metric | Value |
|---|---|
| Features | 263 capability features (274 with structural) |
| Model | LightGBM, frozen threshold **0.559** |
| Abstain rule | fewer than **357** combined TypeRef+MemberRef references |
| F1 at 0.559 | **.9136** (raw **.9024** at 0.5) |
| Precision / recall | .8409 / .9737 |
| PR-AUC / ROC-AUC | **.9930** / **.9855** |
| Test positives | 38 |
| Leakage | 17/58 test clusters within TLSH <= 100 of train |
| Conservative F1 | **.8511** on 21 positives (drop all 17) or **.8571** on 22 (drop 16) |
| Coverage | 52/58 test rows (35/38 positives) |
| Benign abstention | 464/704 (65.9%) |

### Stage 2 — family diagnostic

Stage 2 is the legacy AsyncRAT-vs-XWorm artifact
(`legacy_frozen_unverified`). It is a **diagnostic**, not a family
classifier, and it is not fully reproducible. DcRat, QuasarRAT and VenomRAT
are not modeled. The CLI abstains when the nearest family reference is farther
than TLSH distance 100.

### Composition gate

The gate compares cluster counts and shares. It is **not** model validation.

| Family | Rows | Clusters | Largest share |
|---|---:|---:|---:|
| AsyncRAT | 154 | 110 | 11.04% |
| Benign | 129 | 70 | 14.7% |
| XWorm | 56 | 43 | 7.1% |
| VenomRAT | 23 | 22 | 8.7% |
| DcRat | 10 | 10 | 10.0% |
| QuasarRAT | 9 | 8 | 22.2% |

## Limitations

- **The gate is not validation.** Dataset-composition PASS means the cluster
  counts and shares are acceptable; it does not prove the model generalizes.
- The corpus is curated, the test set has only 38 positives, and
  near-duplicate leakage plus limited coverage inflate the diagnostic result.
  The conservative F1 is **.8511–.8571**.
- **Benign coverage is limited:** 464/704 benign files (65.9%) abstain, mostly
  because they have fewer than 357 TypeRef+MemberRef references. Abstention
  is not a benign call.
- **Stage 2 is narrow and legacy.** It only distinguishes AsyncRAT from
  XWorm, is not reproducible, and does not model DcRat, QuasarRAT or VenomRAT.
- **Packed or obfuscated .NET may be unreadable.** If the metadata tables
  cannot be parsed, the extractor gets zero references and Stage 1 abstains.
- The temporal validation split is degenerate (largest positive share 40.5%).
  Results are diagnostic.
- No dynamic analysis, no execution, no real-world validation.

## Evidence

| Artifact | Path |
|---|---|
| Composition gate | [`Docs/figures/gate.csv`](Docs/figures/gate.csv) |
| Author-confirmed label packet (30/30) | [`Docs/Evidence/GOLD_LABELING_PACKET.csv`](Docs/Evidence/GOLD_LABELING_PACKET.csv) |
| Path B experiments | [`Docs/figures/pathb_*`](Docs/figures) |
| Similarity experiments | [`Docs/figures/re_*`](Docs/figures) |

The 9/9 manual review of added DcRat, QuasarRAT and VenomRAT rows is recorded
in the local audit trail. The public label packet is the authoritative
distributed evidence.

## Repository layout

```text
Tools/              static analysis, features, models and pipeline
Tools/Models/       CLI and packaged model assets
Docs/Evidence/      public label packet
Docs/figures/       public evidence tables
tests/              public smoke test (full local suite is not distributed)
```

`Samples/`, `Reference/`, databases, feature matrices and the local test suite
are intentionally not published.

## Development

```bash
make check        # public-safe checks; skips local tests when data is absent
make check-local  # full local suite, gold scorer, freeze and gate
```

The public CI runs the smoke test, asset validation, compileall, ruff critical
checks and `Tools.Registry doctor --skip-data` on Python 3.12.

## Safety

- Static parsing only: samples are never executed, imported as modules or
  built.
- No malware samples are published in this repository.
- Do not upload samples, credentials or sensitive metadata to public services.
- Analyse only files you are authorised to handle.

## License

[MIT](LICENSE). The license covers the code; malware samples, derived corpora
and local research artifacts are not distributed.
