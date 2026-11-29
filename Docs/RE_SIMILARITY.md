# Reverse engineering and similarity track (E1–E4)

**DIAGNOSTIC ONLY — the dataset gate is FAIL; nothing here is a detector
result.** This track is an extension/ablation line on the frozen dataset: no
new data, no new labels, no cluster, split or gate change, and no sample was
ever executed, loaded as a module or built. Static parsing only
(`dnfile`/`pefile`/TLSH over existing files).

Path B (approved 2026-11-29, `Docs/DECISIONS.md` §45) is the scope; the
reverse-engineering case studies labelled **B4 remain human work** and are
**not performed and not fabricated** here.

## E1 — static CIL opcode profile (extension/ablation)

**Method.** `Tools/Features/il_features.py` reads each frozen sample with
`dnfile`, extracts every method body (tiny and fat headers), decodes the CIL
opcodes with an explicit opcode table and counts them. Decoding stops at an
unknown opcode or a truncated operand and records the count instead of
guessing. The profile is cached in `Data/Features/e1/il_features.json`.

- 341/341 primary rows parsed, 0 failures, 0 retries.
- 243,133 method bodies, 6,654,900 decoded instructions.
- 6,356 unknown opcodes (**0.096%**), 207 distinct opcodes.
- The opcode vocabulary is fitted on the **training split only**, following
  the project split rule.

**Ablation** (`Tools/Models/e1_ablation.py`, same frozen cluster split and
LightGBM settings as D1/D2, cluster-bootstrap 95% CI on the held-out test):

| variant | F1 | F1 95% CI | PR-AUC | ROC-AUC |
|---|---|---|---|---|
| capability (reference) | .921 | [.823, .985] | .988 | .980 |
| CIL opcode profile only | .903 | [.818, .969] | .958 | .942 |
| capability + CIL profile | .918 | [.833, .974] | .989 | .981 |

**Result:** the CIL profile alone does not beat the reference features and
adding it does not improve them; every interval overlaps. The CIL histogram
is **not** added to the frozen capability model and the gate is unchanged.
Label: *extension/ablation, not the frozen detector feature*.

## E2 — similarity and nearest-neighbour retrieval

**Method.** Three representations of the same 341 frozen primary rows (152
clusters): pairwise **TLSH** distance, the **IL opcode histogram** (cosine on
log1p counts), and a **learned MLP embedding** (32-unit hidden layer fitted
on the training split only). Retrieval is leave-one-out; a neighbour is
relevant when it shares the frozen `cluster_id`. 210 queries have at least
one same-cluster partner.

| representation | precision@1 | precision@5 | precision@10 | recall@10 |
|---|---|---|---|---|
| TLSH | .929 | .810 | .751 | .434 |
| MLP embedding | .781 | .693 | .675 | .354 |
| IL opcode histogram | .010 | .015 | .016 | .021 |

**Result:** TLSH is the strongest same-cluster retriever; the learned
embedding follows; the raw IL histogram is close to random because common
opcodes dominate it (mean cosine .847 overall vs .873 within a cluster).
Diagnostic only — no label or cluster change.

## E3 — cluster projection and dendrogram

PCA of the cluster-mean capability vectors (152 clusters) plus average
linkage on cosine distance. Output: `Docs/figures/re_e3_projection.csv`
(cluster, rows, positives, x, y) and `Docs/figures/re_e3_dendrogram.csv`
(merge steps, left, right, height, size). PNG only if matplotlib is
installed (it is not). Marked **diagnostic; frozen DB clusters only** — no
new labels are created and no cluster is merged or split.

## E4 — feature-to-behaviour mapping

**Method.** The D7 top-10 references for all 52 held-out rows (520 entries)
are mapped to static behaviour categories with an explicit name-pattern
table over the frozen capability vocabulary. Every mapped reference is one
observed in that row's own carved values, and each row carries its frozen
evidence (config keys, voter verdicts, obfuscation flag). Nothing is
inferred about runtime behaviour.

Category counts over the 520 entries:

| behaviour | count |
|---|---:|
| process activity | 97 |
| runtime/core types | 88 |
| compiler/runtime support | 69 |
| UI/stub | 69 |
| crypto | 52 |
| reflection/loader | 48 |
| resource access | 46 |
| binary/byte handling | 38 |
| host discovery | 13 |

Frozen config keys were present in **11 of 52** rows; the rest carry no
config evidence, so no config behaviour is asserted for them.

**Explicitly unsupported (never asserted for any row):** C2 endpoint values
(host, port, path), plugin payload content recovered at runtime,
anti-analysis effectiveness against a live sandbox, persistence outcome
after reboot, and data exfiltrated to a specific service. These need the
human B4 case studies.

## Limits

- Static only: no execution, no dynamic behaviour, no sandbox observation.
- B4 reverse-engineering case studies are **human**; none is written here
  and none is invented.
- The CIL decoder stops on unknown opcodes (0.096% of instructions), so the
  profile is a lower bound.
- Retrieval relevance uses the frozen `cluster_id`; a wrong cluster would
  look like a retrieval error.
- The behaviour table is a name-pattern heuristic over the frozen
  vocabulary, not a claim about what the sample does at runtime.
- matplotlib and SHAP are not installed: figures are CSV, explainability
  uses native LightGBM contributions.

## Reproduce

```bash
python3 Tools/Features/il_features.py        # E1 cache (static parse)
python3 Tools/Models/e1_ablation.py          # E1 ablation
python3 Tools/Report/re_similarity.py        # E2 + E3 + E4
```

Outputs: `Data/Features/e1/il_features.json`, `Data/Features/e1/e1_results.json`,
`Data/Features/re_similarity.json`, `Docs/figures/re_e2_nn.csv`,
`Docs/figures/re_e3_projection.csv`, `Docs/figures/re_e3_dendrogram.csv`.
