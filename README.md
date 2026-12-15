# AsyncParser

[![CI](https://github.com/ZemoByte/AsyncParser/actions/workflows/smoke.yml/badge.svg)](https://github.com/ZemoByte/AsyncParser/actions/workflows/smoke.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Static analysis and machine learning for .NET AsyncRAT payloads.

AsyncParser reads a .NET executable, extracts external references from its
metadata and PE imports, and scores it as RAT or benign. The repository
contains the CLI, a LightGBM model with its capability vocabulary, the
feature-extraction pipeline and a small AsyncRAT-vs-XWorm family diagnostic.

> **Status:** experimental project. The model has not been externally
> validated and is not a production detector. See [Limitations](#limitations).

## Features

- **Static only** — parses files; never executes, loads or uploads them.
- **Capability-based features** — TypeRef, MemberRef, AssemblyRef, ImplMap
  and PE imports, with no use of a sample's own names or user strings.
- **Cluster-aware evaluation** — vocabularies are fit on the training split
  only; splits and metrics group samples by cluster, not by file.
- **Two-stage output** — RAT vs benign, plus a narrow AsyncRAT-vs-XWorm
  family diagnostic. Both stages can abstain.
- **Native model assets** — LightGBM text models and JSON manifests; no
  joblib needed at inference time.
- **CLI and JSON** — human-readable report or machine-readable output.

## Quick start

Python 3.12 is the supported runtime.

```bash
git clone https://github.com/ZemoByte/AsyncParser.git
cd AsyncParser
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
asyncparser-detect --file /path/to/sample.exe
```

`python-tlsh` builds from source and needs a C++ compiler and Python
development headers. On Python 3.14+, `pip install -e .` may fail while
building `yara-python`; use Python 3.12.

## Usage

```bash
asyncparser-detect --file sample.exe
asyncparser-detect --json --file sample.exe
asyncparser-detect --dir ./samples
```

Exit codes: `0` scored, `2` abstained, `1` error. `--verbose` sends parser
diagnostics to stderr, `--redact-sha` shortens the SHA in human output, and
`--fail-on` selects `all-abstain` (default), `any-rat` or `none`.

Example:

```text
DATASET GATE PASSED — model NOT validated; experimental project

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

Experimental project — no operational detection claim.
```

## How it works

1. The CLI validates the input, reads it once, and extracts external
   references from .NET metadata and PE imports.
2. A capability vector is matched against a fixed 263-feature vocabulary.
3. Stage 1 scores RAT vs benign with LightGBM. If the combined
   TypeRef+MemberRef count is below 357, it abstains.
4. Stage 2 runs only for Stage 1 RAT results. It compares the file's TLSH
   reference against known AsyncRAT and XWorm references and abstains when
   the nearest reference is farther than distance 100.

## Evaluation

Stage 1 on the held-out split (38 positives):

| Metric | Value |
|---|---|
| F1 at 0.559 | .9136 |
| F1 at 0.5 | .9024 |
| Precision / recall | .8409 / .9737 |
| PR-AUC / ROC-AUC | .9930 / .9855 |
| Leakage | 17/58 test clusters within TLSH <= 100 |
| Conservative F1 | .8511 (21 positives) to .8571 (22 positives) |
| Coverage | 52/58 test rows (35/38 positives) |
| Benign abstention | 464/704 (65.9%) |

The dataset has 1,865 labeled rows in 1,354 clusters, split into 381
cluster-disjoint folds. The dataset validation check covers cluster counts
and shares; it is not evidence that the model generalizes. A 30-sample label
review set is in [`Docs/Evidence/verified_labels.csv`](Docs/Evidence/verified_labels.csv).

## Limitations

- This is an experimental project with a small, curated corpus; the held-out
  set has only 38 positives.
- Benign coverage is limited: many benign files have fewer than 357
  TypeRef+MemberRef references and abstain. Abstention is not a benign call.
- Stage 2 is a narrow AsyncRAT-vs-XWorm diagnostic, not a general family
  classifier. It is a frozen legacy artifact and is not fully reproducible.
- Packed or obfuscated .NET files may have unreadable metadata and will
  abstain.
- No dynamic analysis is performed, and there is no real-world validation.

## Project layout

```text
Tools/              extraction, features, models, pipeline and CLI
Tools/Models/       CLI and packaged model assets
Docs/               evaluation tables and label review data
tests/              public smoke test
```

Malware samples, databases, feature matrices and the local test suite are not
published. The public repository contains a smoke test for the CLI and model
assets.

## Development

```bash
make check        # public checks; skips local tests when data is absent
make check-local  # full local suite, scorer, freeze and dataset validation
```

CI runs the public smoke test, asset validation, compileall, ruff critical
checks and `Tools.Registry doctor --skip-data` on Python 3.12.

## Safety

Use only files you are authorized to analyze. The CLI parses input statically
and never executes, loads or uploads it.

## License

[MIT](LICENSE)
