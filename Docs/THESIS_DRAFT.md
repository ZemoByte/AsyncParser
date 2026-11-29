# Capability-Based Static Analysis of .NET AsyncRAT Clients: A Cluster-Aware Diagnostic Methodology Study

**AI-assisted draft for author review; not a final submission.**

## Title page

- **University:** [University]
- **Author:** [Author]
- **Advisor:** [Advisor]
- **Date:** [Date]
- **Degree / programme:** [Degree / programme]

## Abstract

This thesis studies whether external .NET metadata references can rank
AsyncRAT client payloads above benign .NET software, and whether a two-stage
RAT-to-family design is identifiable with the available labels. The frozen
dataset contains 1,824 rows in 1,228 clusters. Capability features achieved a
held-out F1 of .903 at the frozen threshold and .921 at the fixed 0.5
reference, compared with .788 for a single P/Invoke-count baseline at its
F1-optimal grouped threshold. The operating-point confidence intervals
overlap, while threshold-free PR-AUC and ROC-AUC favour capability features.
The dataset gate fails because the largest AsyncRAT cluster contains 89 of
154 verified rows (57.8%), and several Stage 2 families lack independent
clusters. A 30-row independent static review and final 17-row FlareVM
confirmation are reported as label-quality evidence, not gold. The
contribution is therefore a diagnostic methodology: a reproducible,
cluster-aware evaluation of capability features, calibration, abstention,
similarity and static reverse-engineering support. It is not a detector and
makes no real-world detection claim.

## 1. Introduction

### 1.1 Problem

AsyncRAT is a .NET remote-access Trojan whose client payloads run on victim
machines and provide command-and-control, configuration, persistence and
plugin-related behaviour. Static detection is attractive because it does not
require executing an untrusted file. It is also difficult: obfuscators rename
internal symbols, packers change file layout, and legitimate .NET applications
share many of the same framework libraries as malware.

A detector based on a sample's own type, method, field or user-string names is
fragile under obfuscation. This work instead asks a narrower question: can the
**external references** visible in .NET metadata—TypeRef, MemberRef,
AssemblyRef, ImplMap and PE import-table entries—provide a stable capability
signal? These references describe framework APIs and imported functions that
a program expects to use, rather than the author's chosen internal names.

### 1.2 Research questions

The study follows the three questions fixed in `Docs/SCOPE_DECISION.md`:

1. **RQ1 — Capability ranking.** Do external-metadata capability features
   rank AsyncRAT clients above benign .NET software better than a single
   P/Invoke-count baseline under cluster-aware evaluation?
2. **RQ2 — Split optimism and gate validity.** How much optimism does a
   random split add relative to whole-cluster splits, and does the frozen
   data support a deployable gate?
3. **RQ3 — Two-stage identifiability and label quality.** Is a RAT-to-family
   design identifiable with the current label base, and what do the
   independent review and FlareVM confirmation imply for label quality?

The success criteria are measurement criteria, not deployment criteria:
report F1, PR-AUC and ROC-AUC with cluster-bootstrap intervals; quantify the
random-split gap; report the gate verdict with exact cluster counts; and
report Stage 2 eligibility and label-quality evidence without treating the
review as gold.

### 1.3 Contributions

The implementation contributes:

- a capability-only feature pipeline that excludes sample-specific names and
  file-format indicators;
- cluster-disjoint train/validation/test splits and grouped out-of-fold
  threshold selection;
- a frozen diagnostic evaluation with nested grouped cross-validation,
  mixed leave-one-cluster-out (LOCO), six model families, a learning curve,
  validation-only calibration, weak-label checks and abstention analysis;
- an extension track for static CIL opcode profiles, TLSH/IL/embedding
  similarity, cluster projection and feature-to-behaviour mapping;
- a 30-row independent static review and a final 17-row FlareVM confirmation,
  both explicitly separated from gold; and
- a static CLI, reproducible scripts, CSV/LaTeX figures and a release bundle.

The central negative result is as important as the ranking result: the
capability signal is useful for diagnostic ranking, but the dataset gate
fails and the evidence does not support a detector claim.

## 2. Background and related work

### 2.1 .NET metadata and static capabilities

A .NET assembly combines a PE container with CLR metadata and CIL method
bodies. The PE format and managed-code model are documented by Microsoft
[2–4]. External metadata tables expose references to types and members in
other assemblies, while ImplMap and the PE import directory expose native
imports. These references are attractive features because they are external
to the sample's internal naming choices.

The local implementation uses `dnfile` and `pefile` for static parsing. The
Hassan et al. paper [1] studies CLR-header features for malicious .NET files
and reports 92% accuracy with random forests on its dataset. That result is
not directly comparable to this thesis: the feature families, label base,
split protocol and evaluation questions differ. It is used as related work,
not as a benchmark claim.

Other local references document the .NET file format, ILSpy, PeNet, PE Bear
and Malpedia's AsyncRAT entry [5–9]. The AsyncRAT source repository is used
only as read-only reference material when authoring independent YARA strings
[17]; it is never training data.

### 2.2 Malware machine learning

EMBER [19] is a widely used feature-based benchmark for Windows malware.
MalConv [20] studies raw-byte neural models. capa [21] maps static file
evidence to behavioural capabilities.
These approaches differ from the present work: EMBER and MalConv operate on
PE-oriented representations, while capa is a rule-based capability tool.
This thesis uses a deliberately narrow .NET external-reference vocabulary
and treats capability names as features, not as label voters.

Related .NET and PE classification work includes attention-based feature
extraction [10], import-table deep neural networks [11], supervised PE
classifiers [12], and CLR-profiling analysis of fileless .NET malware [13].
The local dotnetfile documentation [14] and category-encoder documentation
[15] provide additional parsing and encoding context. MITRE's process
hollowing page [16] is relevant to the out-of-scope loader/dropper cases.

### 2.3 Similarity, gradient boosting and evaluation

TLSH [23] is used for approximate similarity and clustering. LightGBM [24]
is the principal gradient-boosted model. YARA [22] supplies independent
static rules for labeling evidence. MalwareBazaar [25] supplies metadata and
signatures; it is cited as an official web resource with no stated
publication year or venue [25].

Cluster-aware evaluation matters because near-duplicate samples otherwise
leak across train and test. The implementation therefore groups by
`cluster_id`, selects thresholds with grouped out-of-fold predictions and
uses cluster bootstrap intervals. Calibration and abstention are reported
separately from ranking: a model can rank positives well while its operating
point is costly or unstable.

## 3. Data and labels

### 3.1 Frozen corpus

The frozen database contains **1,824 rows / 1,228 clusters / 0 NULL
`cluster_id`**. Labels are:

| label | rows |
|---|---:|
| verified AsyncRAT | 154 |
| verified_other | 58 |
| benign | 704 |
| unverified | 624 |
| rejected_non_dotnet | 278 |
| review | 4 |
| reference_only | 2 |

Class databases contain 154 AsyncRAT, 58 other-malware and 704 benign rows.
The active benign population excludes the external holdout, fixtures and
non-EXE files.

### 3.2 Voters and aggregation

Seven independent evidence sources are used at labeling time:
`rat_king_parser`, `own_yara`, Elastic rules, Malpedia rules,
`malwarebazaar`, `detect_it_easy` and `yaraify`. The aggregator combines
independent groups and records conflicts. Feature fields are excluded from
voting to avoid leakage; model features are not label voters.

Clusters are built from TLSH distance and shared configuration evidence.
`cluster_id` is deterministic. Reference builders, server components and
stubs are never training data. Droppers, loaders, PowerShell/VBS stagers,
native Go/C++ builds and dynamic analysis are out of scope.

### 3.3 External holdout and primary split

The external benign holdout contains **565 `clrheader2023` EXEs**. The
primary split contains **341 rows**:

| split | rows | positives | positive clusters | largest cluster share |
|---|---:|---:|---:|---:|
| train | 238 | 148 | 23 | 60.1% |
| validation | 51 | 32 | 30 | 6.2% |
| test | 52 | 32 | 29 | 12.5% |

No cluster spans splits. The training split is dominated by one 89-row
cluster, which is the central limitation.

### 3.4 Gate

Stage 1 requires at least 10 AsyncRAT clusters with largest share at most
50%, and at least 10 active-benign clusters with the same share limit.
Stage 2 requires at least two families; each family needs at least two
clusters and a largest share at most 50%.

The frozen gate is **FAIL**:

- AsyncRAT: **52 clusters**, largest **89 = 57.8%**; 24 verified rows short
  at that cluster size;
- active benign: **70 clusters**, largest **14.7%** — PASS;
- Stage 2: XWorm 49/23/49.0% PASS; VenomRAT 5/4/40% PASS; AsyncRAT 57.8%
  FAIL; QuasarRAT 3/2/66.7% FAIL; DcRat 1/1/100% FAIL; overall FAIL.

### 3.5 Independent static review and FlareVM confirmation

The 30 gold-row candidates received an independent static review:
**30/30 reviewed**, with **11 exact status+family agreements, 2 family-match
status upgrades and 17 real disagreements**. Verdicts were verified 2,
verified_other 6, benign 9, rejected_non_dotnet 6 and review 7. Unverified
rows reviewed benign: **8/18**.

FlareVM confirmation is **final 17/17: 16 confirmed, 0 refuted, 1 uncertain**.
`49494f29` remains uncertain after one `ilspycmd` attempt
(`System.BadImageFormatException: Illegal tables in compressed metadata`;
no retry). Confirmed cases include VenomRAT for `10102a03` (DB DcRat
refuted), MasonRAT for `89f0becb` (outside the project vocabulary, family
blank), six out-of-scope loaders/droppers/stagers and eight benign
applications. Seven cluster flags / 55 rows remain flags only.

The review and FlareVM pass are confirmation evidence. They are **not human
gold**, no labels were changed and nothing was merged. Gold remains
**30 rows / 0 filled**.

## 4. Methods

### 4.1 Capability vocabulary and policy

The capability vocabulary is the sorted set of external reference names
fitted on the training split only. Presence is binary. The P1 policy excludes
file size, section count and entropy from the policy feature set; those
counts are diagnostic ablations only. No sample-specific type, method,
field or user-string name is used.

### 4.2 Models and thresholds

The frozen capability model is LightGBM. Thresholds are selected on grouped
out-of-fold training predictions. The fixed 0.5 probability is the primary
reference; the F1-optimal OOF threshold is a sensitivity column. The frozen
capability threshold is **0.559**. The external FPR remains the full 565-row
holdout.

### 4.3 Nested grouped CV and held-out test

D1 uses five outer grouped folds over all 152 primary clusters (82 positive
clusters). Inner grouped CV selects the threshold. The resulting nested-CV
F1 is **.976 [.925, .992]**, PR-AUC .998 and ROC-AUC .996. This number is
optimistic and is **not the headline**. The held-out test is the reference:
the frozen model at .559 gives F1 **.903**, PR-AUC .988 and ROC-AUC .980; a
fresh LightGBM at 0.5 gives F1 **.921** with the same PR/ROC values.

### 4.4 LOCO and model families

Mixed LOCO holds out one positive cluster and a round-robin set of benign
clusters. It trains on whole clusters and reports per-fold metrics. Three
LOCO implementations are retained because they answer different questions:
the small-train fallback, the legacy four-model diagnostic and the frozen
nine-model diagnostic.

D2 compares logistic regression, LightGBM, random forest, linear SVM, a
small MLP and TLSH kNN on identical splits and capability features. TLSH kNN
uses TLSH distances and a train-selected threshold. Cluster-bootstrap 95%
intervals are reported on the held-out test.

### 4.5 Learning curve and calibration

D3 trains on increasing numbers of seeded training clusters and evaluates
only on the validation split. Each point averages three draws. D4 computes
reliability bins and chooses the validation operating point at FPR ≤ 1%.
With 19 validation negatives, FPR moves in 1/19 = 5.3% steps, so only FPR 0
fits the 1% target. The selected threshold is applied unchanged to test.

### 4.6 Weak labels, robustness and abstention

D5 scores unverified MalwareBazaar-signature rows and compares the model
with rat-king, own-YARA and YARAify verdicts. These are **weak labels, no
ground truth**. D6 reports the obfuscated stratum and positive `first_seen`
ordering; where positives are fewer than 20, counts are reported instead of
a metric. D8 sweeps the combined TypeRef+MemberRef floor around the frozen
abstention threshold of 357 and reports coverage and accuracy among covered
rows.

### 4.7 Explainability and extension track

D7 uses native LightGBM `pred_contrib` to report the top-10 contributing
references for every held-out row, a template sentence and the nearest TLSH
training sample. No sample is executed.

E1 statically decodes CIL method bodies into opcode histograms. E2 compares
TLSH, IL histograms and a learned MLP embedding with leave-one-out
same-cluster retrieval. E3 projects cluster means with PCA and writes an
average-linkage dendrogram. E4 maps D7 references to static behaviour
categories using a frozen name-pattern table. E1–E4 are an extension track;
they are not added to the frozen capability model or the gate.

## 5. Results

### 5.1 Gate and headline performance

The gate fails as reported in §3.4. The held-out headline is **F1 .903/.921**,
not the nested .976. At 0.5, capability F1 is .921 versus .795 for the
P/Invoke baseline. At the F1-optimal grouped OOF threshold, capability is
.903 [.800, .971] versus .788 [.677, .904]. The intervals overlap.
Threshold-free PR-AUC is .988 versus .695, and ROC-AUC is .980 versus .645;
those intervals separate. The supported conclusion is diagnostic ranking,
not a superior operating point.

The random split is leaky: F1 .960 versus .903 cluster-aware, a **+.057**
gap. It is not a result.

### 5.2 Model families

| model | F1 | F1 95% CI | PR-AUC | ROC-AUC |
|---|---:|---|---:|---:|
| logistic regression | .951 | [.880, 1.000] | .991 | .983 |
| linear SVM | .951 | [.880, 1.000] | .989 | .980 |
| MLP | .933 | [.847, .985] | .978 | .945 |
| LightGBM | .921 | [.823, .985] | .988 | .980 |
| random forest | .921 | [.851, .986] | .992 | .986 |
| TLSH kNN | .750 | [.585, .864] | .786 | .753 |

All F1 intervals overlap at 32 positives. **No model-family ranking is
established.**

### 5.3 Learning curve and calibration

Validation F1 rises from .39 at two training clusters to .57 at 16, .92 at
32 and .98 at all 55 training clusters. PR-AUC rises from .63 to .86, .98
and 1.00. This is a validation learning curve, not test tuning.

The validation-only operating point at FPR ≤ 1% achieves **FPR 0 and recall
.969**. Applied unchanged to test, it gives **FPR .100 and recall .906**.
The test FPR is therefore **.100, not 1%**.

### 5.4 Weak labels and robustness

D5 contains 549 unverified MalwareBazaar AsyncRAT-signature rows. 303
abstain below the 357-reference floor, 246 are scored and 56 receive RAT
calls (rate .228). Weak-positive rat-king rows are 19/19 RAT; own-YARA
19/19; YARAify family verdicts 13/30. These numbers are weak-label agreement,
not recall against ground truth.

The obfuscated test stratum contains 6 rows and 4 positives, so only counts
are reported. Positive `first_seen` spans 2020-02-27 to 2026-11-25 across
212 rows; 148 are in the earlier era and 64 in the later era. Ledger dates
cannot measure concept drift.

### 5.5 Abstention and explainability

At the frozen 357 floor, **47/52 rows are covered (90.4%)**, with accuracy
**.936** among covered rows at threshold .559. Coverage/accuracy falls as
the floor rises.

D7 produces top-10 contributions, template sentences and nearest-TLSH
neighbours for all 52 held-out rows. SHAP is not installed; native LightGBM
contributions are used.

### 5.6 Extension track

E1 parsed 341/341 rows, 243,133 method bodies and 6,654,900 instructions;
6,356 opcodes were unknown (0.096%). The CIL histogram alone gives F1 .903,
and capability+CIL gives .918, versus .921 for capability alone; all
intervals overlap. **CIL does not improve the frozen reference features.**

E2 leave-one-out retrieval over 341 rows / 152 clusters gives TLSH
precision@1 .929, precision@10 .751 and recall@10 .434. The MLP embedding
gives .781 / .675 / .354. The raw IL histogram is near random
(.010 / .016 / .021), because common opcodes dominate. **TLSH is the best
same-cluster retriever.**

E3 writes a PCA projection and dendrogram for 152 frozen clusters. E4 maps
520 top-10 references to static behaviour categories; frozen config keys are
present in 11/52 rows. C2 endpoints, runtime plugin content, evasion success,
persistence outcome and exfiltration targets remain unsupported and are not
asserted.

### 5.7 Label quality

The independent static review is 30/30 with 11 exact, 2 upgrades and 17 real
disagreements. FlareVM confirmation is 17/17 with 16 confirmed and 1
uncertain. Neither is gold; no labels changed and nothing was merged.

## 6. Discussion

### 6.1 Ranking is not an operating point

The capability signal is strong in threshold-free ranking, but the F1
intervals overlap at the operating point. This distinction is the main
methodological result. A thesis that reported only PR-AUC would overstate
the evidence; a thesis that reported only overlapping F1 intervals would
understate the ranking signal.

### 6.2 Label noise and cluster dominance

The largest AsyncRAT cluster contributes 89 of 154 verified rows. The
independent review found real disagreements, and FlareVM confirmed that
some database suggestions were wrong: `10102a03` is VenomRAT rather than
DcRat. The unverified pool is noisy. These facts limit both model evaluation
and family interpretation.

### 6.3 Temporal and obfuscation limits

Benign dates are collection batches, not authoring dates. Positive
`first_seen` values come from the download ledger. A temporal split is
therefore descriptive, not a clean drift experiment. The obfuscated test
stratum has only four positives, below the 20-positive reporting rule.

### 6.4 False-positive cost

The 565-row holdout gives a concrete cost: capability-only at 0.5 produces
35/565 false positives (6.2%). The validation-only 1% operating point does
not transfer: test FPR is .100. A low FPR target cannot be claimed from 19
validation negatives.

### 6.5 Generalisation

The study does not establish performance on new AsyncRAT campaigns, new
versions or real-world deployments. It does not establish a family model:
Stage 2 fails overall and the only trained family comparison is AsyncRAT
versus XWorm on 29 test rows.

## 7. Conclusion and future work

Path B is the appropriate scope: keep the frozen dataset, report the
diagnostic methodology and preserve the measured gate failure. Capability
features rank above a P/Invoke baseline, but the operating point does not
separate and the dataset gate fails. The independent review and FlareVM
confirmation strengthen label-quality reporting without creating gold.

Future work should target independent evidence rather than more of the same
cluster. The immediate need is at least **24 independent verified AsyncRAT
rows outside the dominant cluster** at the current cluster size, or a larger
number of independent clusters. Stage 2 needs more independent families and
clusters. Any new campaign requires new labels, clusters, splits, gate
evaluation and a new commit; it is outside this frozen study.

## 8. Ethics, safety and data availability

All analysis is static. No sample was executed, imported as a module or
built. No malware sample is published in the repository or release bundle.
The bundle excludes `Samples/`, `.env`, keys, reference rule trees and
pipeline logs.

The database and derived JSON contain malware metadata and configuration
values; they are sensitive and are not public data. The Hassan et al. paper
is licensed CC BY 4.0 [1]; any reuse of its dataset must follow the dataset's
stated terms. The independent static review and FlareVM confirmation are not
human gold, and no labels were changed or merged.

The thesis and defense are AI-assisted drafts. The author must review, edit
and submit them, and must present the defense. The implementation does not
claim attendance, authorship of the research narrative or a detector result.

## 9. Reproducibility appendix

### 9.1 Frozen identifiers

- Base code commit: `9c21ec2b` on `cleanup` before the Phase 20 documentation
  overlay.
- `DataSet.db` SHA-256:
  `e2db6434824f4f7952c68cda5d31ef538bfcceb122bdaac1cdf64eff1e3d1a75`.
- Split JSONs: **341**.
- Frozen diagnostic run id:
  `c7a21a6c37f14f5aabcc821dd26729cd`.
- Frozen diagnostic script SHA-256:
  `6598bfce845eca72666753b7cd8ae2f21172947e83c4a43e43c9bc9c7e2cc5ef`.
- Path B D/F run id: `e97dc0f6b1a653d7bbfa4e3b1aa45a42`.
- Path B D/F script SHA-256:
  `e21fb36841cc5524c3031ed3847616773e071e8067ff407e3a1b98076b726ade`.
- Seed: **42**.
- Tests: **308**.
- Final Phase 20 commit, merge and bundle identifiers are recorded in
  `Data/Audit/fixer_exit.json` and the external bundle sidecar.

### 9.2 Commands

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e .
python3 tests/run_tests.py
python3 Tools/Pipeline/run.py --freeze
python3 Tools/Models/diagnostics.py
python3 Tools/Models/pathb.py
python3 Tools/Report/pathb_tables.py
python3 Tools/Features/il_features.py
python3 Tools/Models/e1_ablation.py
python3 Tools/Report/re_similarity.py
asyncparser-detect --help
```

`diagnostics.py` writes the frozen result; `pathb.py` writes
`Data/Features/diagnostics_v2.json`; `pathb_tables.py` writes the D/F figures;
`il_features.py`, `e1_ablation.py` and `re_similarity.py` write the E-track
outputs. The final bundle is CPU-only and excludes samples.

## 10. Bibliography

Verified entries are marked **verified locally** or **verified web resource**.
All seven former placeholders are resolved; sources and access dates are
recorded in `Docs/BIBLIOGRAPHY.md`.

1. **[verified locally]** Hassan, M., Eid, M., Elnems, H., Ahmed, E., Mesak,
   E., and Branco, P. “Detecting Malicious .NET Files Using CLR Header
   Features and Machine Learning.” *The 36th Canadian Conference on
   Artificial Intelligence*, 5–9 June 2023, Montréal. Local PDF:
   `Reference/Detecting_Malicious_NET_Files_Using_CLR_Header_Fea.pdf`.
2. **[verified locally]** Microsoft. “PE Format — Win32 apps.”
   <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format>.
3. **[verified locally]** Microsoft. “What is managed code?”
   <https://learn.microsoft.com/en-us/dotnet/standard/managed-code>.
4. **[verified locally]** Microsoft. “Automatic Memory Management.”
   <https://learn.microsoft.com/en-us/dotnet/standard/automatic-memory-management>.
5. **[verified locally]** ILSpy. Microsoft Store application page.
   <https://apps.microsoft.com/store/detail/ilspy/9MXFBKFVSQ13>.
6. **[verified locally]** Malpedia. “AsyncRAT (Malware Family).”
   <https://malpedia.caad.fkie.fraunhofer.de/details/win.asyncrat>.
7. **[verified locally]** PeNet. <https://penet.azureedge.net/>.
8. **[verified locally]** hasherezade. “pe-bear.”
   <https://github.com/hasherezade/pe-bear>.
9. **[verified locally]** “The .NET File Format.”
   <https://www.ntcore.com/files/dotnetformat.htm>.
10. **[verified locally]** Choi, S., Bae, J., Lee, C., Kim, Y., and Kim, J.
    “Attention-based automated feature extraction for malware analysis.”
    *Sensors* 20.10 (2020), 2893.
11. **[verified locally]** Visweswaran, N., Jeevanantham, M., Kani, C. T.,
    Deepalakshmi, P., and Sathiyandrakumar, S. “Automated PE32 Threat
    Classification using Import Table and Deep Neural Networks.” *2019
    IEEE International Conference on Clean Energy and Energy Efficient
    Electronics Circuit for Sustainable Development (INCCES)*, IEEE, 2019,
    pp. 1–5.
12. **[verified locally]** Shukla, H., Patil, S., Solanki, D., Singh, L.,
    Swarnkar, M., and Thakkar, H. K. “On the design of supervised binary
    classifiers for malware detection using portable executable files.”
    *2019 IEEE 9th International Conference on Advanced Computing (IACC)*,
    IEEE, 2019, pp. 141–146.
13. **[verified locally]** Leemreize, T. “Analyzing fileless malware for the
    .NET Framework through CLR profiling.” MA thesis, University of Twente,
    2021.
14. **[verified locally]** Unit 42. “dotnetfile Open Source Python Library:
    Parsing .NET PE Files Has Never Been Easier.”
    <https://unit42.paloaltonetworks.com/dotnetfile/>.
15. **[verified locally]** “Category Encoders — Category Encoders 2.5.1.post0
    documentation.”
    <https://contrib.scikit-learn.org/category_encoders/>.
16. **[verified locally]** MITRE ATT&CK. “Process Injection: Process
    Hollowing (T1055.012).”
    <https://attack.mitre.org/techniques/T1055/012/>.
17. **[verified locally]** AsyncRAT-C-Sharp source repository, commit
    `0f0cba4ec3985c38082c6abb3e1e01895120ffb6`.
    <https://github.com/NYAN-x-CAT/AsyncRAT-C-Sharp>. Local read-only
    reference recorded in `Reference/README.md`.
18. **[verified locally]** Elastic protections-artifacts rule set, local
    reference copy under `Reference/Elastic/rules/`; Elastic License 2.0.
19. **[verified locally]** Anderson, H. S., and Roth, P. “EMBER: An Open
    Dataset for Training Static PE Malware Machine Learning Models.”
    arXiv:1804.04637, 2018. DOI: 10.48550/arXiv.1804.04637.
    <https://arxiv.org/abs/1804.04637>.
20. **[verified locally]** Raff, E., Barker, J., Sylvester, J., Brandon, R.,
    Catanzaro, B., and Nicholas, C. “Malware Detection by Eating a Whole EXE.”
    arXiv:1710.09435, 2017. DOI: 10.48550/arXiv.1710.09435.
    <https://arxiv.org/abs/1710.09435>.
21. **[verified locally]** The FLARE Team. “capa, a tool to identify
    capabilities in programs and sandbox traces.” Mandiant / Google Cloud,
    2020-07-16. <https://github.com/mandiant/capa>.
22. **[verified locally]** Alvarez, V. M. “YARA: The pattern matching swiss
    knife for malware researchers (and everyone else).” Official project
    documentation; manual dated 2008-09-22. <https://virustotal.github.io/yara/>.
23. **[verified locally]** Oliver, J., Cheng, C., and Chen, Y. “TLSH — A
    Locality Sensitive Hash.” *2013 Fourth Cybercrime and Trustworthy
    Computing Workshop (CTC)*, IEEE, 2013, pp. 7–13.
    DOI: 10.1109/CTC.2013.9.
24. **[verified locally]** Ke, G., Meng, Q., Finley, T., Wang, T., Chen, W.,
    Ma, W., Ye, Q., and Liu, T.-Y. “LightGBM: A Highly Efficient Gradient
    Boosting Decision Tree.” *Advances in Neural Information Processing
    Systems 30*, 2017, pp. 3146–3154.
    <https://proceedings.neurips.cc/paper/2017/hash/6449f44a102fde848669bdd9eb6b76fa-Abstract.html>.
25. **[verified web resource]** abuse.ch. “MalwareBazaar.” n.d. Accessed
    2026-11-29. <https://bazaar.abuse.ch/about/>. Official project page; no
    formal publication year or venue is stated.
