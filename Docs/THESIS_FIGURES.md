# Thesis figures and tables

All figures are frozen-data and **DIAGNOSTIC ONLY — the dataset gate is
FAIL**. None is a detector result. matplotlib is not installed in this
environment, so curves are CSV; `Tools/Report/pathb_tables.py` renders PNG
when matplotlib is available.

## Path B D/F (2026-11-29, `Data/Features/diagnostics_v2.json`)

| item | file |
|---|---|
| PR curves (LightGBM, logistic, TLSH kNN) | `Docs/figures/pathb_pr_*.csv` |
| ROC curves (LightGBM, logistic, TLSH kNN) | `Docs/figures/pathb_roc_*.csv` |
| Confusion matrices (held-out + six families) | `Docs/figures/pathb_confusion.csv` |
| Learning curve (F1 vs training clusters) | `Docs/figures/pathb_learning_curve.csv` |
| Calibration reliability bins | `Docs/figures/pathb_calibration.csv` |
| Cluster-size distribution | `Docs/figures/pathb_cluster_sizes.csv` (+ `_summary`) |
| Feature importance (frozen model, gain) | `Docs/figures/pathb_feature_importance.csv` |
| Similarity (nearest TLSH, test vs train) | `Docs/figures/pathb_similarity.csv` (+ `_summary`) |
| Dataset, gate, model comparison with CIs, ablations, 30/30 review | `Docs/figures/pathb_tables.tex` |
| Index of every Path B item | `Docs/figures/pathb_index.md` |
| E2 nearest-neighbour retrieval (TLSH / IL / embedding) | `Docs/figures/re_e2_nn.csv` |
| E3 cluster projection (PCA, 152 clusters) | `Docs/figures/re_e3_projection.csv` |
| E3 dendrogram (average linkage, cosine) | `Docs/figures/re_e3_dendrogram.csv` |
| FlareVM confirmation summary (17/17; 16/0/1; cluster flags) | `Docs/figures/flarevm_summary.csv` |

## Frozen-run figures (Phase 5 diagnostics)

| item | file |
|---|---|
| PR/ROC (frozen run) | `Docs/figures/pr_roc.csv` |
| Test F1 by model | `Docs/figures/test_f1.csv` |
| Holdout FPR by operating point | `Docs/figures/holdout_fpr.csv` |
| LOCO | `Docs/figures/loco.csv` |
| Gate | `Docs/figures/gate.csv` |
| Split composition | `Docs/figures/split.csv` |
| Label audit | `Docs/figures/label_audit.csv` |
| Labels | `Docs/figures/labels.csv` |
| CLI parity | `Docs/figures/cli_parity.csv` |

The E1–E4 outputs are an extension track: they are never frozen detector
features (`Docs/RE_SIMILARITY.md`). Every caption must keep the
**DIAGNOSTIC ONLY — gate FAIL** marker and must not claim a detector result. The 30/30 independent review is reported as
label quality only, never as gold.
