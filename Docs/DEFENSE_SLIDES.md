# Defense slides

**AI-assisted defense preparation; the author must review and present it.**
All results are diagnostic; the dataset gate is FAIL and the CLI is NOT
VALIDATED.

## Slide 1 — Title

**Capability-Based Static Analysis of .NET AsyncRAT Clients: A Cluster-Aware
Diagnostic Methodology Study**

[University] · [Author] · [Advisor] · [Date]

## Slide 2 — One-sentence claim

**Capability features rank above a P/Invoke baseline, but the dataset gate
fails; this is a diagnostic methodology study, not a detector.**

- Held-out F1: .903 frozen / .921 fresh.
- P/Invoke F1-optimal grouped baseline: .788.
- PR/ROC favour capability; operating-point F1 CIs overlap.

## Slide 3 — Research questions

1. Do external .NET references rank AsyncRAT above benign .NET software?
2. How much optimism does a random split add, and does the gate pass?
3. Is a two-stage family design identifiable, and how noisy are the labels?

Success means measured answers, including a negative gate result.

## Slide 4 — Frozen data

- 1,824 rows / 1,228 clusters.
- 154 verified AsyncRAT; 58 verified_other; 704 benign; 624 unverified;
  278 non-.NET; 4 review; 2 reference-only.
- 341 primary rows: train 238 / validation 51 / test 52.
- No cluster spans splits.
- External benign holdout: 565 EXEs.

## Slide 5 — Capability features

- TypeRef, MemberRef, AssemblyRef, ImplMap and PE imports.
- External references only: no sample-specific names or user strings.
- Vocabulary fitted on training clusters only.
- P1 policy excludes file size, section count and entropy.

## Slide 6 — Cluster-aware evaluation

- TLSH + shared-config clustering.
- Grouped OOF threshold selection.
- Mixed LOCO and cluster-bootstrap CIs.
- Random split shown only as a leaky diagnostic (+.057 F1).

## Slide 7 — The gate fails

- AsyncRAT: 52 clusters; largest 89/154 = 57.8% — **FAIL**.
- 24 verified rows short at that cluster size.
- Active benign: 70 clusters; largest 14.7% — PASS.
- Stage 2 overall FAIL: only XWorm and VenomRAT pass their family checks.

## Slide 8 — Held-out result

| model | F1 | PR-AUC | ROC-AUC |
|---|---:|---:|---:|
| capability at 0.5 | .921 | .988 | .980 |
| frozen capability at .559 | .903 | .988 | .980 |
| P/Invoke baseline | .788 F1-optimal | .695 | .645 |

Ranking separates; the F1 operating point does not.

## Slide 9 — D2: no model-family ranking

Logistic .951, linear SVM .951, MLP .933, LightGBM .921, random forest .921,
TLSH kNN .750. Every F1 interval overlaps at 32 positives. More model capacity
does not establish superiority on this split.

## Slide 10 — Calibration and abstention

- Validation FPR ≤ 1% means FPR 0 with recall .969 (19 negatives).
- Applied unchanged to test: FPR **.100**, recall .906.
- Frozen 357-reference floor covers 47/52 rows (90.4%) with accuracy .936.
- Low-FPR claims do not transfer from 19 validation negatives.

## Slide 11 — Reverse engineering and similarity track

- E1 CIL profile: 341/341 parsed; CIL does not improve capability
  (.903 alone / .918 combined vs .921).
- E2 TLSH is best same-cluster retrieval: precision@1 .929.
- E3 PCA/dendrogram: 152 frozen clusters.
- E4 name-pattern mapping: 520 references; unsupported runtime behaviours
  are explicitly not asserted. B4 narrative case studies remain human.

## Slide 12 — Label quality

- Independent static review: **30/30**; 11 exact, 2 upgrades, 17 real
  disagreements.
- FlareVM confirmation: **17/17**; 16 confirmed, 0 refuted, 1 uncertain.
- `49494f29`: BadImageFormatException, one attempt, no retry.
- `10102a03` VenomRAT confirmed; `89f0becb` MasonRAT confirmed, family blank.
- Not gold; no labels changed; not merged; gold remains 0/30.

## Slide 13 — Limitations

- Dominant cluster: **89/154** verified AsyncRAT rows.
- 24 independent rows short at the current cluster size.
- Only **32 test positives**; all model-family F1 CIs overlap.
- Obfuscated test positives: 4 (<20), counts only.
- Positive dates are ledger dates; concept drift is not measurable.
- No real-world generalisation and no validated detector.

## Slide 14 — Conclusion and future work

Path B is the honest scope: a frozen diagnostic methodology study.
Capability ranking is useful; the gate failure is measured, not hidden.
Future work needs at least 24 independent AsyncRAT rows outside the dominant
cluster and more independent Stage 2 families, followed by new labels,
clusters, splits, gate evaluation and a new commit.

## Slide 15 — Reproducibility and demo

- 308 synthetic tests; seed 42; frozen run ids and script hashes recorded.
- Thesis bibliography: 25 verified references/web resources, 0 placeholders.
- Static CLI: `asyncparser-detect --help` and three parity-set cases.
- CPU-only release bundle; no Samples directory; SHA256SUMS included.
- Every output begins: **NOT VALIDATED — dataset gate failed; research
  prototype; not a detector.**
