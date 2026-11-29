# Roadmap

## Done

- Frozen dataset: 1,824 rows / 1,228 clusters, 0 NULL clusters.
- Stage 1 diagnostics and a cluster-aware evaluation.
- Capability-only detector experiments, OOF thresholds and mixed LOCO.
- Automated label-quality audit; gold handoff is ready.
- Static single-EXE prototype and CLI parity check.
- Portable training/inference bundle and CPU-only host notes.

## Open

- **Gold audit:** 0/30 filled; human static review required.
- **Positive diversity:** Stage 1 gate FAIL; AsyncRAT 52 clusters, largest 89
  (57.8%); 24 verified rows short at that cluster size.
- **Stage 2 decision:** only AsyncRAT vs XWorm is modeled; decide whether to
  collect independent family data or keep the diagnostic-only scope.
- **Model packaging:** native LightGBM text artifact + manifest, console
  entry point, optional folder scan; prototype only.

## Not planned without explicit approval

- New downloads, batch 3, family queue, network calls, or sample execution.
- Hassan 70/30 ablation 70/30 Hassan partition (unapproved; see the recorded decision).
- Changes to labels, clusters, splits or gate thresholds.
