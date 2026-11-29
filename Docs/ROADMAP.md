# Roadmap

## Done

- Frozen dataset: 1,824 rows / 1,228 clusters, 0 NULL clusters.
- Stage 1 diagnostics and a cluster-aware evaluation.
- Capability-only detector experiments, OOF thresholds and mixed LOCO.
- Automated label-quality audit; gold handoff is ready.
- Static single-EXE prototype and CLI parity check.
- FlareVM confirmation final **17/17** (16 confirmed, 0 refuted, 1 uncertain:
  `49494f29`, BadImageFormatException, no retry); snapshot confirmed,
  `ilspycmd` only, no execution/internet, no labels changed or merged.
- Portable training/inference bundle and CPU-only host notes.
- Model packaging: native LightGBM text + JSON manifest,
  `asyncparser-detect` console entry point and folder scan
  (`--dir`). Prototype only.
- AI-assisted thesis draft (`Docs/THESIS_DRAFT.md`) with **25 verified
  references/web resources / 0 citation placeholders**, 15-slide defense
  pack, 10-question Q&A and three-case static demo script; author review
  required.

## Open

- **Gold audit:** 0/30 filled; human static review required.
- **Positive diversity:** Stage 1 gate FAIL; AsyncRAT 52 clusters, largest 89
  (57.8%); 24 verified rows short at that cluster size.
- **Stage 2 decision:** only AsyncRAT vs XWorm is modeled; decide whether to
  collect independent family data or keep the diagnostic-only scope.

## Process

- Path B frozen-data D/F (D1-D8) and figure/table set; output
  `Data/Features/diagnostics_v2.json` + `Docs/figures/pathb_*`.
- E1–E4 reverse-engineering/similarity extension track; output
  `Docs/RE_SIMILARITY.md` + `Docs/figures/re_e*.csv` (extension only,
  never a frozen feature).
- Current verification: **308 tests** (281 + 13 Path B + 14 E-track);
  `run.py --freeze` ok. `cleanup` was deleted locally and on origin after
  live merge verification. Final bundle:
  `/tmp/opencode/asyncparser_bundle_final.tar.gz`; size/SHA are in
  `/tmp/opencode/asyncparser_bundle_final.tar.gz.sha256`.
- One-time lint environment: `ruff`/`radon` ran from `/tmp/lintenv` and were
  removed. No further network installs without explicit user approval.

## Not planned without explicit approval

- New downloads, batch 3, family queue, network calls, or sample execution.
- Hassan 70/30 ablation 70/30 Hassan partition (unapproved; see the recorded decision).
- Changes to labels, clusters, splits or gate thresholds.
