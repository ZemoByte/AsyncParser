# Scope decision — Path B approved

**Status:** approved — **Path B** (2026-11-29). No downloads, new data or
label changes were made; the frozen dataset, gate and results are unchanged.

**Recommendation:** **Path B** — keep the freeze and write the diagnostic
thesis from the existing frozen results.

## Path A vs Path B

| | Path A — lift the freeze | Path B — keep the freeze (recommended) |
|---|---|---|
| Data | Targeted, independent AsyncRAT campaign; new downloads and labels | Existing 1,824 rows / 1,228 clusters; no new data |
| Gate | New gate evaluation after new clusters/splits | Keep gate **FAIL** as a measured result |
| Output | New commit, new gate, new tables; old results become historical | Diagnostic/methodology thesis from the frozen tables |
| Cost | Download approvals, human labeling time, cluster/split rebuild, reruns | Writing and verification only |
| Risk | Label quality and time; results may still fail the gate | No new-data risk; report is a documented negative |
| Label appendix | Requires human gold review to be meaningful | Partial independent static review, explicitly **not gold** |

Path A is not started and would require explicit approval for network access,
new labels, new clusters, new splits and a new gate.

## A3 — How Stage 1 positives are defined in code today

- `Tools/Importer/importer.py:target_class_db` maps `lbl_sts=verified` to
  `AsyncRAT.db` and `lbl_sts=verified_other` to `OtherMalwares.db`.
- `Tools/_gate.py:evaluate_gate` builds the Stage 1 AsyncRAT cluster list from
  `target_class_db == "AsyncRAT.db"` only. `verified_other` rows are excluded
  from Stage 1 and appear only in Stage 2.
- `Tools/Splits/split.py:read_rows` classes both `verified` and
  `verified_other` as `positive`, and `Tools/Features/build_matrix.py` sets
  `y=1` for that class. The trained Stage 1 model therefore pools all verified
  .NET RATs, while the gate measures AsyncRAT only.

**Report only, no change:** the frozen evaluation is AsyncRAT-vs-benign at the
gate but pooled-RAT-vs-benign in training and test metrics (212 positives =
154 AsyncRAT + 58 other). A "RAT vs benign" Stage 1 is a different research
question and would need a new label definition, gate and split; it is not
changed here.

## A4 — Three research questions and success criteria

| # | Question | Success criterion | Frozen anchor |
|---|---|---|---|
| RQ1 | Do external-metadata capability features rank AsyncRAT clients above benign .NET software better than a single P/Invoke count? | Report F1 at the fixed 0.5 reference, F1-optimal grouped OOF, and threshold-free PR/ROC with cluster bootstrap CIs; conclude “diagnostic ranking” only if the ranking separates and the operating point does not overclaim | F1 .921 vs .795 at 0.5; OOF .903 [.800, .971] vs .788 [.677, .904]; PR-AUC .988 vs .695; ROC-AUC .980 vs .645 |
| RQ2 | How much optimism does a random split add relative to whole-cluster splits, and does the frozen data support a deployable gate? | Quantify the split gap; report the gate verdict with exact cluster counts and the 50% rule; success is a measured negative, not a passing gate | Random split F1 .960 vs cluster-aware .903 (+.057); Stage 1 AsyncRAT 52 clusters, largest 89 = 57.8% **FAIL**; active benign 70 clusters, largest 14.7% **PASS** |
| RQ3 | Is a two-stage RAT-to-family design identifiable with the current label base, and what does the final independent static review imply for label quality? | Report per-family cluster counts and the Stage 2 verdict; report label-audit counts and the independent review without treating either as gold | Stage 2 **FAIL** overall (XWorm 49/23/49.0% PASS; VenomRAT 5/4/40% PASS; AsyncRAT 57.8% FAIL; QuasarRAT 3/2/66.7% FAIL; DcRat 1/1 FAIL); 154 verified / 58 other / 704 benign / 624 unverified / 278 non-.NET / 4 review / 2 reference-only; gold 0/30 |

All three questions are answered from the existing frozen run
(`Data/Features/diagnostics_results.json`, run id
`c7a21a6c37f14f5aabcc821dd26729cd`). No evaluator is rerun.

## A5 — Proposed title

**Capability-Based Static Analysis of .NET AsyncRAT Clients: A Cluster-Aware
Diagnostic Methodology Study.**

This matches the working title in `Docs/THESIS_OUTLINE.md` and avoids a
detector claim. “Diagnostic” and “methodology” describe the contribution: a
frozen, cluster-aware measurement with a measured gate failure, not a deployed
classifier.

## Human tasks and label quality

- **B1/B4 are human review tasks.** No manual gold review is performed.
- Gold stays **30 rows / 0 filled / no merge**; the thesis must not describe
  gold as ground truth.
- The label-quality appendix uses the **independent static review** documented
  in `Docs/results.md` §8 and `Docs/limitations.md`: final **30/30**, with
  **11 exact agreements, 2 family-match/status upgrades, and 17 real
  disagreements**; verdicts verified 2 / verified_other 6 / benign 9 /
  rejected_non_dotnet 6 / review 7; unverified reviewed benign 8/18. It is
  **not human gold, not merged, and no labels were changed**.
- Flags, not labels: 6 out-of-scope loaders/droppers/stagers were recorded
  `review`; the 40-row `0384e80d` cluster is flagged as a possible MB-tag or
  cluster error. No labels, clusters or splits were changed.
- FlareVM confirmation is final **17/17** (16 confirmed, 0 refuted, 1
  uncertain: `49494f29`, BadImageFormatException, no retry). It confirms the
  independent static review, including VenomRAT for `10102a03`, MasonRAT for
  `89f0becb` (family blank), the out-of-scope loaders/droppers/stagers and the
  benign applications. Snapshot confirmed; `ilspycmd` only; no execution or
  internet; no labels changed; not merged. Human B4 narrative case studies
  remain human work.
- No persona names are used in the thesis documents.

## What approval would change

- **Approve Path B:** freeze remains; write the thesis from the frozen tables;
  rebuild the portable bundle only after the user commits.
- **Approve Path A:** lift the freeze, authorize new data and labels, rebuild
  clusters/splits, rerun the gate, and commit a new run. None of this is done
  here.
