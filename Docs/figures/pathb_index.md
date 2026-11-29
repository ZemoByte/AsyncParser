# Path B figures and tables

Diagnostic only — the dataset gate is **FAIL** and none of these is a detector result.

matplotlib is not installed in this environment, so every curve is written as CSV (the plotting code still renders PNG when matplotlib is available).

| figure/table | source |
|---|---|
| `pathb_calibration.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_cluster_sizes.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_confusion.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_feature_importance.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_learning_curve.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_pr_lightgbm.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_pr_logistic_regression.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_pr_tlsh_knn.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_roc_lightgbm.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_roc_logistic_regression.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_roc_tlsh_knn.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_similarity.csv` | `Tools/Report/pathb_tables.py` |
| `pathb_tables.tex` (LaTeX, 5 tables) | `Tools/Report/pathb_tables.py` |

Inputs: `Data/Features/diagnostics_v2.json`, `Data/Features/diagnostics_results.json`, `Data/Audit/agent_review/review_exit.json`.
