# Demo script

**AI-assisted preparation; the author must review and present the demo.**
The CLI parses files statically. Never execute a sample. Every run begins
with the NOT VALIDATED banner; a scored result is not a detector result.

## Preconditions

From the repository or extracted release bundle root:

```bash
python3 -m pip install -e .
asyncparser-detect --help
```

The release bundle excludes `Samples/`. For the three parity-set cases below,
use the private working repository where the samples already exist, or copy
only the approved demo files to a private demo directory. Do not upload them.

## Case 1 — benign sample that scores

```bash
asyncparser-detect --file \
  Samples/Benign/0812885b44dc82fca465154a1649c1057043c7616f4c24f32a022ca9ae6d4fdc.exe
```

Captured static output:

```text
NOT VALIDATED — dataset gate failed; research prototype; not a detector.
stage1: score=0.015568 threshold=0.559 predicted=benign
family abstain: only AsyncRAT vs XWorm is modeled; other families are not
```

Exit code: `0` (Stage 1 scored). Explain that the score is diagnostic and the
family stage correctly abstains for a benign prediction.

## Case 2 — AsyncRAT sample that scores

```bash
asyncparser-detect --file \
  Samples/AsyncRAT/053fa0de75620861379f9dde8be711f1760f21e09701629d27cf6c3ce0d054e3.exe
```

Captured static output:

```text
NOT VALIDATED — dataset gate failed; research prototype; not a detector.
stage1: score=0.999983 threshold=0.559 predicted=RAT
stage2: AsyncRAT=0.999991 XWorm=0.000009 predicted=AsyncRAT (diagnostic, n=29)
```

Exit code: `0`. Explain that Stage 2 is a narrow AsyncRAT-vs-XWorm diagnostic
on 29 rows, not a general family detector.

## Case 3 — low-reference sample that abstains

```bash
asyncparser-detect --file \
  Samples/Benign/0600f7af8685ba8fe5ccef55f47fb8fc9007f748a9669a4660b79363e417a39f.exe
```

Captured static output:

```text
NOT VALIDATED — dataset gate failed; research prototype; not a detector.
stage1: abstain (too_few_typeref_memberref (273 < 357))
family abstain: stage 1 abstained
abstain: too_few_typeref_memberref (273 < 357)
```

Exit code: `2`. Explain that the frozen abstention floor is 357 combined
TypeRef+MemberRef entries; the model refuses to score below it.

## Closing line

“These examples demonstrate static parsing, scoring and abstention. They do
not validate a detector: the dataset gate is FAIL, the review is not gold,
and no sample was executed.”
