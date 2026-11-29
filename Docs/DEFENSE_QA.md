# Defense Q&A

**AI-assisted preparation; the author must review and present the answers.**
All numbers are from the frozen diagnostic run. The gate is FAIL, gold is
0/30, and the CLI is NOT VALIDATED.

## 1. Where is the reverse engineering?

The core model is not a reverse-engineering model; it is a capability-feature
model over external .NET metadata. The reverse-engineering support is in the
E track and the label-quality evidence:

- E1 statically decoded 341/341 samples into 243,133 method bodies and
  6,654,900 CIL instructions.
- E4 mapped 520 D7 top-10 references to static behaviour categories and
  attached frozen config/voter evidence. It does not claim runtime behaviour.
- The independent static review covered 30/30 candidates.
- FlareVM confirmation covered 17/17 rows: 16 confirmed, 0 refuted, 1
  uncertain. `49494f29` remains uncertain after one BadImageFormatException
  and no retry.

Human B4 narrative case studies remain human work. The implementation does
not fabricate them or claim dynamic analysis.

## 2. Why not a neural network?

A small MLP was evaluated in D2. It reached F1 .933 [.847, .985], but every
model-family F1 interval overlaps at 32 positives. Logistic regression and
linear SVM reached .951; LightGBM and random forest reached .921; TLSH kNN
reached .750. More capacity did not establish superiority on this frozen
split. The project also prioritises an auditable classical baseline on a
4 GB GPU-class laptop, not a large training pipeline.

The MLP is reused only as a learned embedding for the E2 similarity study;
it is not the frozen detector.

## 3. How do you know the labels are correct?

Labels are not assumed correct. Seven independent voters feed an aggregator,
conflicts are retained, and the automated audit reports disagreement. The
30-row independent static review found 11 exact agreements, 2 status upgrades
and 17 real disagreements. FlareVM then confirmed 16/17 rows and left one
uncertain. It resolved `10102a03` as VenomRAT rather than the database's DcRat
suggestion and confirmed MasonRAT for `89f0becb` while leaving its family
blank because MasonRAT is outside the vocabulary.

None of this is gold. No labels were changed or merged; gold remains 30/0.
The correct claim is that label quality was audited, not that every label is
ground truth.

## 4. Is it just rediscovering YARA?

No. YARA is one independent labeling source, not a model feature. The model
uses external .NET references such as TypeRef, MemberRef, AssemblyRef,
ImplMap and PE imports. A YARA rule is a hand-authored pattern; the model
learns weights over a training-only capability vocabulary. The two can
correlate, but they are not the same representation.

The leakage rule is explicit: anything used to decide a label is excluded
from the model feature matrix, and model features are not label voters.

## 5. What happens when the attacker obfuscates?

Internal renaming should have limited effect on external references, which
is the motivation for the feature family. But obfuscation is not solved. The
test set has only 6 obfuscated rows and 4 positives, below the 20-positive
reporting threshold, so the thesis reports counts rather than a robust
obfuscated metric. The CIL extension decoded 6.65 million instructions with
0.096% unknown opcodes, but CIL features did not improve the frozen
capability result (.903 alone, .918 combined, versus .921).

The honest answer is that obfuscation robustness is not established.

## 6. Why does the gate fail and what does that mean?

Stage 1 AsyncRAT fails because there are 52 clusters but the largest contains
89 of 154 verified rows (57.8%), above the 50% limit. At that cluster size,
24 verified independent rows are missing. Stage 2 also fails overall:
AsyncRAT, QuasarRAT and DcRat fail; XWorm and VenomRAT pass.

The gate is a dataset-quality and generalisation gate, not a model-score
threshold. Its failure means the frozen evidence cannot support a deployable
detector or a general family model. The study reports the failure instead of
tuning it away.

## 7. Why only 52 clusters?

There are 154 verified AsyncRAT rows, and near-duplicates are clustered by
TLSH distance plus shared configuration evidence. The largest component
contains 89 rows, leaving many rows without independent cluster support.
Whole-cluster splitting prevents those near-duplicates from leaking across
train and test, but it also exposes how little independent diversity exists.

The primary split has only 32 test positives. That is why the thesis reports
wide intervals and does not rank model families.

## 8. How does it behave on new versions?

The frozen study does not establish new-version performance. No new campaign
was collected in Path B, and no real-world detection claim is made. The
30/30 review and 17/17 FlareVM confirmation are label-quality checks on the
existing candidates, not a temporal or campaign holdout.

A new-version claim would require independent AsyncRAT clients outside the
dominant cluster, new labels and clusters, a new split and a new gate run.
The immediate target is at least 24 independent verified rows outside the
dominant cluster, or more independent clusters.

## 9. What is the false-positive cost?

The external 565-row benign holdout gives a concrete number: capability-only
at 0.5 produces 35/565 false positives, or 6.2%. The full model at 0.5 produces
13/565 (2.3%), but at a different recall, so those numbers are not directly
ranked.

Calibration does not remove the cost. A validation-only FPR ≤ 1% target can
only mean FPR 0 on 19 validation negatives; applied unchanged to test it
gives FPR .100 and recall .906. The 1% target does not transfer.

## 10. What would you do with 10x the data?

First, not merely train a larger model. The plan would be:

1. collect independent AsyncRAT campaigns and versions outside the dominant
   cluster;
2. label with independent voters, retain conflicts and run human review;
3. rebuild clusters and freeze new cluster-disjoint splits;
4. re-run the gate before any detector claim;
5. compare model families with cluster-bootstrap CIs and a temporal holdout;
6. collect more independent Stage 2 families; and
7. evaluate calibration, abstention and false-positive cost on a genuinely
   external set.

Until then, the correct output remains a diagnostic methodology study.
