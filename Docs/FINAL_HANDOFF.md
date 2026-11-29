# Final handoff — AsyncParser cleanup release

**Release branch:** `main`. The `cleanup` branch was deleted locally and on
origin after live verification that it was fully merged. The citation/docs
commit and push result are recorded in `Data/Audit/fixer_exit.json`.

## Frozen state

- **308 synthetic tests pass** in the repository and in the extracted bundle.
- `Data/DataSet.db` SHA-256:
  `e2db6434824f4f7952c68cda5d31ef538bfcceb122bdaac1cdf64eff1e3d1a75`.
- **341** split JSONs; dataset gate **FAIL**; gold **30 rows / 0 filled**;
  no locks; freeze check ok.
- Independent static review **30/30** (11 exact, 2 upgrades, 17 real
  disagreements); not human gold, not merged, no labels changed.
- FlareVM confirmation is **final 17/17**: **16 confirmed, 0 refuted,
  1 uncertain**. `49494f29` remains uncertain after one `ilspycmd` attempt
  (`System.BadImageFormatException: Illegal tables in compressed metadata`;
  no retry). Snapshot confirmed; `ilspycmd` only; no sample execution; no
  internet; no labels changed; not merged.
- Confirmed cases: `10102a03` is VenomRAT (DB DcRat refuted); `89f0becb` is
  MasonRAT (outside the project vocabulary, family blank); the six
  loaders/droppers/stagers and eight benign applications are confirmed.
  Seven cluster flags / 55 rows remain flags only: `0384e80d` 40,
  `0a5cf965` 5, `0b1f1f6a` 1, `2a155204` 3, `49494f29` 2,
  `65bbb73e` 2, `6be0d87c` 2.

## Release bundle

- Path: `/tmp/opencode/asyncparser_bundle_final.tar.gz`
- Size and SHA-256: see the external sidecar
  `/tmp/opencode/asyncparser_bundle_final.tar.gz.sha256` (the archive hash is
  only known after packaging).
- Extracted verification: 308 tests pass; `asyncparser-detect --help` works;
  a synthetic benign fixture prints the **NOT VALIDATED** banner and
  abstains (`rejected_non_dotnet`, exit 2); DB hash and 341 splits match.
- Included: code, tests, Docs/figures, frozen DBs/features/models/splits,
  carves, audit review files and the final 17/17 FlareVM CSV/exit JSON.
- Excluded: `Samples/`, `.env`, key material, `Reference/`,
  `Tools/ObfuscatorRepos/`, `Data/Pipeline/`, `Data/MB/`, `.git/`, caches and
  `*.pyc`. No sample bytes are in the bundle.

## Diagnostic headlines

- **D/F:** held-out headline is F1 **.903/.921** (frozen/fresh); D1 .976 is
  nested/optimistic only. D2 has no family ranking (all CIs overlap); D4 test
  FPR is **.100**, not 1%; D5 is weak-label only.
- **E track:** E1 CIL features do not improve the frozen capability features
  (.903 alone / .918 combined vs .921); E2 TLSH is the best same-cluster
  retriever; E3/E4 are diagnostic projection and static name-pattern mapping,
  not runtime claims. B4 reverse-engineering case studies remain human.

Path B is approved: no new data, no detector claim, and the gate stays FAIL.
The CLI remains **NOT VALIDATED**.

## Host run

Extract the bundle, then from its root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e .
python3 tests/run_tests.py
asyncparser-detect --help
sha256sum -c SHA256SUMS
```

CPU only; no GPU and no `Samples/` directory are included. Use synthetic
fixtures from `tests/pe_fixtures.py` for smoke tests.

## Remaining user actions

1. No branch merge remains: `cleanup` was already merged and is deleted.
   Confirm the pushed `main` commit in `Data/Audit/fixer_exit.json`.
2. Copy the bundle and its SHA sidecar to the host when a destination is
   supplied.
3. Review, edit and submit the AI-assisted thesis draft
   `Docs/THESIS_DRAFT.md`; complete the university/author/advisor/date. The
   bibliography has **25 verified references/web resources and 0 citation
   placeholders**, with source/access-date records in `Docs/BIBLIOGRAPHY.md`.
   Use `THESIS_OUTLINE.md`, `THESIS_FIGURES.md`, `RE_SIMILARITY.md`,
   `results.md` and `limitations.md` as evidence.
4. Human B4 narrative case studies remain optional; the FlareVM
   confirmation is final. Do not treat either as gold without a separate
   approved labeling decision.
5. Review and present `Docs/DEFENSE_SLIDES.md` (15 slides) and
   `Docs/DEFENSE_QA.md` (10 answers); rehearse `Docs/DEMO_SCRIPT.md` (3 static
   CLI cases). The author presents the defense; the implementation does not.
6. Keep all results labelled diagnostic and the gate FAIL.
