# DECISIONS.md — Design interview log (Phase 0: labeling)

Date: 2026-11-26
Source: interview questions Q1–Q73 with the user.
Status: **decisions only — no code written**.

## 1. Labels, not "verified for everyone" (Q1)

- Each sample gets exactly **one `label_status`** from the fixed vocabulary in `Docs/DESIGN.md` §4: `verified | verified_other | unverified | rejected_non_dotnet | rejected_hash_mismatch | reference_only | needs_human_review | benign` (`benign` added in §31/Q71; `verified_other` added in §36/Q77).
- `verified` is one value among many. It is not the required outcome for every sample.
- **Unverified samples are kept**, not thrown away.
- Phase 0 goal has two jobs: labels and clusters. 0.1 does labels; clusters come later (0.2).

## 2. Databases (Q2, Q4)

| File | What it holds |
|---|---|
| `Tools/MBDownloader/samples.db` | append-only download ledger — **untouched**, read-only source |
| `Data/DataSet.db` | label index only: SHA-256 → `label_status`, `suggested_family`, `obfuscation_level`, target class DB, parser version, raw parser JSON |
| `Data/AsyncRAT.db` | detailed per-class rows copied from `samples.db` |
| `Data/OtherMalwares.db` | detailed per-class rows copied from `samples.db` |
| `Data/Benign.db` | detailed per-class rows copied from `samples.db` |

- No single mixed database. The three class DBs stay separate.
- Order of work: **label first**, write the status, then copy details into the chosen class DB.
- The class is decided by the label, **not** by the MalwareBazaar tag.

## 3. The `verified` rule (Q5, Q6, Q7)

- ".NET" = static read of the PE file for a CLR/.NET header. **Never** the Bazaar `file_type` text (tags lie).
- Family hint = `yara_possible_family` from `rat_king_parser`, which comes from a **YARA rule match**, not raw config parsing.
- `verified` = CLR/.NET header present **AND** `yara_possible_family` says AsyncRAT.
- Config is stored **only if the parser returns it**. Missing or placeholder config does **not** downgrade a sample.
- Reason: config may be split into mathematical functions and built at runtime, so it cannot be a gate.
- Native binary tagged AsyncRAT → `rejected_non_dotnet`.
- **No raw `strings` over PE bytes** — mostly trash. Only the parser's structured JSON fields are used.
- **Superseded for the final label by §36/Q76:** `rat_king_parser` is now one voter, not the only decision maker. `verified` needs ≥2 independent agreements. The §3 rule remains the parser voter's own status.

## 4. The parser (Q3, Q9)

- Installed in the user's shell: `rat-king-parser 4.2.4`. `-h` output was pasted and read.
- Output: a JSON list. Each report has `file_path`, `sha256`, `yara_possible_family`, `key`, `salt`, `config`.
- Match samples by `sha256` from the report — **never by filename**.
- One call accepts many paths: `rat-king-parser [-n] file_paths [file_paths ...]`.
- Flags chosen: `-n` (normalize config key names) **on**; `-p` (preserve obfuscated keys) **off** for now. Record version `4.2.4`.
- On parser exception, `config` is a string like `Exception encountered for <path>: <error>` → record parser failure and `unverified`.

## 5. Features and carving (Q6, Q8, Q10, Q12, Q15, Q16, Q18)

- Main focus: **Layer A external references** — import table (`ImplMap` / P/Invoke), TypeRef, MemberRef, AssemblyRef, ImplMap.
- These are system-wide references .NET needs; they survive obfuscation and encryption.
- **Layer B is kept, but Layer A stays primary.** Everything in Layer B and the extra signals is **[TEST]** — kept only if a stability/ablation check shows it helps: class/method signatures, inheritance, interfaces, field types, config-jar shape, byte-array hashes, resource inventory, metadata row order.
- **Class/method names and user strings** go at the **end of Layer B**, experimental only: one switch `own_names=off` by default, never in the main model, only in an ablation. This is an explicit exception to `AGENTS.md` §8; raw user strings are never stored in the DB.
- Avoid analyst-style carvings that depend on how one malware was built.
- Never use `is_dotnet` or any file-format column as a model feature (`AGENTS.md` §8).
- **One carving job per folder**: `Tools/ImportTable/`, `Tools/TypeRef/`, `Tools/MemberRef/`, `Tools/AssemblyRef/`, `Tools/ImplMap/`, with scripts inside each folder. Labeler separate under `Tools/Labeling/`. Each carver reads by SHA-256 and writes one JSON file.
- Carved JSON location: `Data/<Class>/<Tool>/<sha256>.json`, e.g. `Data/AsyncRAT/ImportTable/<sha256>.json`. §20/Q41 supersedes the earlier `Data/Carved/...` wording. Three class folders: `AsyncRAT`, `OtherMalwares`, `Benign`.
- **Label first, then carve into the class folder** (Phase 0: "before any carving").

## 6. File placement (user instruction, after Q10)

- Decisions are written under `Docs/` (this file), **not** `Tools/`.
- `Tools/MBDownloader/bazaar.md` was moved to `Docs/bazaar.md`.
- Short-name map lives in `Docs/SHORT_NAMES.md` (Q17).

## 7. Short names and family disagreement (Q11, Q14, Q17)

- Short, readable lowercase snake_case names are used in the DB. Full map: `Docs/SHORT_NAMES.md`.
- Parser names another family (e.g. DcRat) → do **not** verify as AsyncRAT; write `lbl_sts=review` (needs human review) and `sug_fam=DcRat`. The `hum_rev` flag was dropped in §11.

## 8. Config fields (Q19)

- Store only these parser fields when returned: `hosts`, `ports`, `mutex`, `key`, `salt`. Missing → empty/null. No `strings` on bytes.

## 9. `obfuscation_level` (Q20)

- `plain` = no known obfuscator fingerprint.
- `obfuscated:<Fingerprint>` = known fingerprint intact; name it, e.g. `obfuscated:ConfuserEx`. Naming it lets us revert later.
- `unknown` = parse failed or unclear.
- Never a model feature.

## 10. Obfuscator fingerprints (Q21)

- **Superseded by §30/Q61:** the vocabulary is the 8 cloned repos (BitMono, Codecepticon, Hydra, LoGiC.NET, MindLated, neo-ConfuserEx, obfuscar, Z00bfuscator). The earlier 5-name list is void.
- None found → `plain`; unclear → `unknown`; off-list → `unknown`. Marker detection remains `[TEST]` and unimplemented.

## 11. Label status value (Q22, Q26)

- `hum_rev` flag dropped. `lbl_sts=review` is the canonical short value for `needs_human_review`.
- Family disagreement example: `lbl_sts=review`, `sug_fam=DcRat`.

## 12. Carver JSON output (Q23)

- Shape: `{"sha256": "...", "kind": "<Tool>", "values": ["dll!symbol", ...]}` — sorted unique external references, presence only. For `ImplMap` the symbol is the P/Invoke import name; for `ImportTable` it comes from the PE import directory.
- Counts are **not** in carver JSON. Counts (TypeRefs, MemberRefs, P/Invokes, sections, entropy) stay in a separate group: the "trivial baseline" in `Docs/DESIGN.md` §6.

## 13. JSON-only tools, one importer (Q25, Q27, Q28, Q29, Q30)

- `Tools/Labeling/labeler.py`: reads `samples.db` by SHA-256, batches paths to `rat_king_parser -n`, checks CLR header statically. Writes `Data/Labels/<sha256>.json` only — never the DB.
- Label JSON fields: `sha256`, `lbl_sts`, `sug_fam`, `is_dotnet`, `obf_lvl`, `parser_version`, `config`.
- Carvers write only `Data/<Class>/<Tool>/<sha256>.json` (§20/Q41).
- `Tools/Importer/importer.py` is the **only** tool allowed to write **any** DB: `DataSet.db` plus the three class DBs (§20/Q41). It reads `Data/Labels/*.json` and `Data/<Class>/<Tool>/*.json`.
- No carver, labeler or writer imports a database module.
- Import runs explicitly after labeling + carving finish; no automatic DB writes during extraction.
- The importer knows the tools finished via `.done` markers next to their JSONs (§23), not by calling their code.

## 14. JSON envelope and auto-added columns (Q31, Q32, Q36)

- Every JSON: `{"schema_version": 1, "sha256": "...", "kind": "label"|"ImportTable"|..., "producer": "...", "fields": {...}}`. The importer reads `fields` generically.
- New fields are added to the DB with **auto-`ALTER TABLE`** (chosen over a generic key-value table).
- Column rules: name = field name from `fields`; type from value — text→`TEXT`, number→`INTEGER`, list/dict→`TEXT` (JSON string); name collision across tools → prefix with `kind` (e.g. `ImportTable_values`).

## 15. Done markers and importer run (Q33, Q37, Q39)

- Each tool writes a `<name>.done` marker **next to its JSONs**: `Data/Labels/.labeler.done`, `Data/<Class>/<Tool>/.done`.
- Importer runs only when all expected markers exist.
- Command: `python3 Tools/Importer/importer.py` — no arguments; the importer does not access the network and does not execute samples.

## 16. Label JSON `config` shape (Q34)

- `{"hosts": [...], "ports": [...], "mutex": "...", "key": "...", "salt": "...", "parse_error": "..."}`, or `null` when the parser returns no config.

## 17. Clusters (Q35)

- After labels, before carving: compute clusters (TLSH distance + shared config keys) and store one cluster column in `DataSet.db`.
- Carved JSON folders stay by class, not by cluster.

## 18. Schema mismatch (Q38)

- JSON with `schema_version` higher than the importer supports → exact error, never a silent skip.

## 19. Success check for 0.1 (Q40)

- Synthetic tests only: hand-made label JSON + tiny carved JSONs + a fake PE with a CLR header → importer writes the expected rows. No real samples touched.

## 20. Class DB writer (Q41)

- The importer reads `Data/<Class>/<Tool>/<sha256>.json` outputs and writes all four DBs.
- Earlier §5 wrote `Data/Carved/<Class>/<Tool>/...`; Q41 corrected this to `Data/<Class>/<Tool>/...`. §24 confirms the notation.

## 21. Obfuscator fingerprints (Q43)

- Detection is **[TEST]**. If no static marker can be identified → `unknown`, never a guess.
- Fingerprints to prepare: `ConfuserEx`, `dotFuscator`, `Eazfuscator`, `Obfuscar`, `Agile.NET`. Reference repos supplied by the user; static inspection only, never run or built.

## 22. Missing vs empty vs error (Q44)

Three distinct states, with exact sentinel strings:

| State | Value |
|---|---|
| genuine empty | `null` |
| field absent because JSON `schema_version` is older | `"<schema_absent>"` |
| parser exception | `"<parse_error>"` (plus `config.parse_error` text) |

- Reject unknown values. Confirm sentinel names at build time.

## 23. Done markers (Q45)

- Tools write `.done` only on success. Crash, error, or a re-run that does not finish → no marker → importer blocks.
- Importer deletes each marker after a successful import; the next run must regenerate them.

## 24. Carved path and sentinels (Q46, Q47)

- `Data/<Class>/<Tool>/<sha256>.json` is the same thing as `Data/AsyncRAT/<tool name>/<sha256>.json` — notation only, no change.
- Sentinels locked: `null` = genuine empty, `"<schema_absent>"` = older schema, `"<parse_error>"` = parser exception.

## 25. Row placement, copied fields, errors, family string (Q49–Q52)

- `unverified`, `review`, `rejected_non_dotnet`, `reference_only` → rows in `DataSet.db` only; no class-DB row.
- Copy from `samples.db` into the class-DB row: `tag`, `secondary_tag`, `api_tags`, `tag_rule`, `file_type`, `first_seen`, `downloaded_at`; more fields may be added later.
- Conflicting field types → importer stops with an exact error, never converts.
- The exact AsyncRAT family string emitted by the packaged YARA rule must be **read** before coding and mapped, never guessed.

## 26. User's Phase 0 outline (provided, not designed yet)

- **0.2 Cluster assignment:** TLSH via the `tlsh` package, distance ~100 + shared config keys (mutex, AES key, C2 host), `cluster_id` per sample, before any split. Not started. The clusterer (`Tools/Clustering/clusterer.py`) is agreed as a general-use tool (Q48): it writes JSON and never touches the DB.
- **0.3 Benign .NET collection:** hundreds of benign .NET EXEs; sources = user's machine (Windows .NET folders, installed programs, NuGet compiled from source); never MalwareBazaar. Not started.
- **Requirement (user):** the user will supply the benign PEs. 0.3 cannot proceed until they arrive.
- **Checkpoint:** `DataSet.db` has every sample with `sha256`, `label_status`, `cluster_id`, `is_dotnet`. `is_dotnet` is metadata only — **never** a model feature.

## 27. Ledger scope, DB creation, importer errors (Q53–Q57)

- Only successfully downloaded ledger rows get the parser run. Quarantined / hash-mismatch rows get `rejected_hash_mismatch` without running the parser.
- Importer creates `DataSet.db` and the three class DBs if missing (check → create if absent → read if present), then auto-`ALTER`s columns.
- Importer stops with an exact error on: missing JSON, invalid JSON, unknown `kind`, higher `schema_version`, conflicting field type, missing `.done` marker. No silent skip.
- Planned for 0.2: `Data/Clusters/.clusterer.done` will be required before import. **Not enforced** while clustering is deferred (§26/Q73).
- `is_dotnet` is metadata in `DataSet.db` only — **never** a model feature.

## 28. Status — closed

- Historical: the 0.1 **design** was closed at Q57. Interviewing continued through Q73 during the build (§30–§33).
- 0.2 and 0.3 remain noted in §26, not designed.

## 29. Build tasks recorded (user, 2026-11-27)

- Done markers live next to their JSONs: `Data/<Class>/<Tool>/.done` (corrects §15).
- `Tools/requirements.txt` must contain: `pyzipper`, `rat-king-parser==4.2.4`, `dnfile==0.18.0`, `pefile==2024.8.26`, `tlsh` (version unknown — do not invent one). Added this turn.
- Test folder location for the synthetic tests (Q40) is still undecided.

## 30. Build review decisions (Q58–Q61, 2026-11-27)

- **Q58 — class DB mapping:** §25 stands. `review` → `DataSet.db` only, never a class-DB row. The current `review` → `OtherMalwares.db` branch in `Tools/Importer/importer.py:31-32` violates this and must be removed.
- **Q59 — benign PEs:** the user hand-built benign PEs into `Samples/Benign/` purely for testing. They are not in the MalwareBazaar ledger, so the current labeler/importer ignore them; `Benign.db` stays unreachable until a benign labeling path exists. No automation added for this yet.
- **Q60 — family vocabulary:** fixed mapping from the parser's raw family string → canonical class vocabulary; off-list → `review` with **no** class DB. The case-sensitive `OTHER_RAT_FAMILIES` check in `importer.py:20-21` is not enough.
- **Q61 — obfuscator vocabulary:** use the 8 cloned repos as the set: BitMono, Codecepticon, Hydra, LoGiC.NET, MindLated, neo-ConfuserEx, obfuscar, Z00bfuscator. Drop dotFuscator, Eazfuscator and Agile.NET (no evidence). `obf_lvl` stays `unknown` until markers are derived from the repos by static reading.
- Ledger state: 170 rows, all `status=success`; 180 `.exe` files on disk. A real end-to-end run therefore needs all 170 labels, not a 3-sample label batch, or the importer stops on missing label JSONs.

## 31. Fix-queue decisions (Q71–Q73, 2026-11-27)

- **Q71 — benign label status:** add `benign` to the `label_status` vocabulary. Benign .NET files get `lbl_sts=benign` + `sug_fam=Benign` → `Benign.db`. **Never** reuse `verified`: `verified` still means ".NET + parser reports AsyncRAT" (§3). The review's proposal to mark benign as `verified` was rejected.
- **Q72 — done-marker correctness:** `write_marker` in all five carvers must run **after** the sample loop. Writing it inside the loop lets a crashed run leave a valid `.done`, so the importer would accept partial carving data. Severity: **HIGH**, not LOW.
- **Q73 — sequencing:** no 0.2 clustering design interview now. 0.2 stays deferred while the Q71/Q72 fixes land.
- Advisor judgement on the review: #1 (review router) correct; #2 rejected as above; #10 is **not** a typo — the whole `OTHER_RAT_FAMILIES` routing branch must be removed per Q58, and canonical values are `DcRat, NjRAT, Remcos, VenomRAT, XWorm, QuasarRAT, XenoRat, OtherMalware`; #3 sample index must be keyed by SHA-256 only; #7 read `rat-king-parser --version` at runtime.
- Observed DB state **before** these fixes (read-only check): 170 rows — 48 `verified`, 76 `unverified`, 31 `rejected_non_dotnet`, 15 `review`; all 15 review rows had `target_class_db=OtherMalwares.db` and lowercase raw `sug_fam`; no carved JSONs existed, so no capability columns were imported. These are in the user's fix queue.

## 33. Fix queue and rerun — resolved (2026-11-27)

- Earlier state: `labeler.py` wrote `lbl_sts=unverified` for benign files; `importer.py` routed any `sug_fam=Benign` to `Benign.db` without checking `lbl_sts`.
- **Applied fixes:** `labeler.py` benign branch now writes `status = "benign" if is_net else "rejected_non_dotnet"` with `suggested_family = "Benign"` (`labeler.py:221-222`); `importer.py` routes to `Benign.db` only when `status == "benign" and suggested == "Benign"` (`importer.py:50-51`).
- Rerun performed in order: labeler (`--samples-root Samples --benign-root Samples/Benign`), five carvers, importer.
- **Verified after rerun (read-only):** `DataSet.db` 180 rows — 48 `verified`, 76 `unverified`, 31 `rejected_non_dotnet`, 15 `review`, 10 `benign`; `AsyncRAT.db` 48 rows; `Benign.db` 10 rows; `OtherMalwares.db` absent (no verified non-AsyncRAT label); all 15 review rows have `target_class_db=NULL`; all five carving columns present in all DBs; 0 `.done` markers left.
- Carving now complete: 134 / 5 / 10 JSONs per tool in `AsyncRAT` / `OtherMalwares` / `Benign` for each of the five carvers.
- Phase 0.1 is satisfied. Deferred by agreement: the full obfuscator fingerprint set (two markers implemented in §34; no matches in current data, so `obf_lvl=unknown`), clusters / `cluster_id`, splits, models, live downloader paths.

## 34. Fingerprint detection fix and state (2026-11-27)

- `detect_obfuscator()` in `Tools/Labeling/labeler.py` now correctly navigates `CustomAttribute` → `MemberRefRow` → `Class.row` → `TypeRef/TypeDef` to read the attribute type name. Previously it read `target.TypeName` which does not exist on `MemberRefRow`, so attribute type names were never collected.
- Scanned all 180 samples: no `ConfusedByAttribute` or `LoGiCdotNetAttribute` found. All 180 rows correctly remain `obf_lvl=unknown`.
- `obf_lvl` detection is now functional; future samples with these markers will be labeled `obfuscated:ConfuserEx` or `obfuscated:LoGiC.NET`.
- Test path fix: `a temporary path/test_mb.py` line 237 updated from `REPO / "Tools/MBDownloader/bazaar.md"` to `REPO / "Docs/bazaar.md"`. All 12 downloader tests now pass.
- Outstanding: human review of 15 review rows, true live MalwareBazaar calls, clustering / `cluster_id` (tlsh not installed).

## 35. Environment and network (2026-11-27)

- The working environment is a **Fedora VM**. Windows PE/.NET samples cannot execute on Linux, so "run the sample" is not a realistic risk on this machine.
- The safety rule is still **static-only**: never execute, load, import, or build a sample or any builder/server/stub component (`AGENTS.md` §9). The OS being unable to run a PE is not a licence to try.
- Network access is available. Live MalwareBazaar/YARAify/Malpedia calls are allowed when the user authorizes them. Never print or log an API key.
- **Decision (user, 2026-11-27): live MalwareBazaar calls are AUTHORIZED.** Real samples may be downloaded into `Samples/`. Supply `MB_AUTH_KEY` securely.
- The 429, cap, error-limit, single-pass and Ctrl+C paths are covered by synthetic mocked-API tests (12/12 downloader tests pass). A live call would additionally prove connectivity and API compatibility.
- Status: **authorized, not yet executed.**

## 36. Label evidence redesign (2026-11-27)

Source: user proposal (independent voters, `label_evidence`, aggregator, gold set) plus a read-only check of the actual tools, rule sets and source defaults. Applies to `Docs/DESIGN.md` §4, `Docs/ROADMAP.md` 0.4 and the importer.

### Q74 — Independence rule (label vs feature)

- A voter must not be a model feature. Anything used to decide a label is removed from the feature matrix.
- `is_dotnet` is the exception: metadata-only, never a feature, and the first gate.
- **Consequence:** PE/.NET metadata (TypeRef, MemberRef, AssemblyRef, ImplMap) and TLSH-to-reference **cannot** be label voters. The proposal listed both; they are excluded here to avoid label leakage. YARA strings, config/default-value checks and MalwareBazaar metadata are safe because they are not in Layer A.
- Independence is counted by `independence_group`, not by rule file. Two rules from the same upstream repo count once. Own YARA must be authored from the AsyncRAT source/builder, not copied from rat-king-parser or Elastic.

### Q75 — `label_evidence` schema

Proposed columns: `sha256, source, source_version, verdict, strength, raw`. Added:

- `independence_group` — the aggregator counts distinct groups, not rows. Without it, Elastic + a copied Elastic rule would count as two votes.
- `observed_at` — ISO-8601 UTC; makes a stale lookup visible.

Table lives in `Data/DataSet.db`. `raw` is a JSON summary (rule name, matched strings, API fields), capped at about 8 KB; never sample bytes. One row per `(sha256, source, source_version)`. Voters write `Data/Evidence/<sha256>/<source>.json`; the importer remains the only DB writer.

### Q76 — Aggregator

- No CLR header → `rejected_non_dotnet`, regardless of votes.
- No match from a voter = **abstain**, never a contradiction.
- `verified` = CLR + ≥2 independent `strong`/`medium` AsyncRAT agreements + no contradiction.
- `verified_other` = the same rule for a canonical non-AsyncRAT family.
- `review` = contradiction (different known families, or family vs benign). Default counts `medium`/`strong`; `contradiction_min_strength=weak` gives the strict "any contradiction" rule. Recommended default: `medium`, otherwise noisy MB tags flood the queue.
- `unverified` = one `strong`/`medium` voter, weak voters only, or none.
- `benign` stays hand-supplied until benign voters exist.
- `reference_only` overrides everything for the reference archive.
- A human gold label overrides the aggregator and sets `label_source=human_gold`.

### Q77 — `verified_other` promotion path

- This closes the HIGH finding in `Docs/DECISIONS.md` (no hard negatives).
- `verified_other` rows go to `OtherMalwares.db` with a canonical `sug_fam`; `verified` stays AsyncRAT-only.
- `target_class_db()` in `Tools/Importer/importer.py` must add: `verified_other` → `OtherMalwares.db`.
- `FAMILY_MAP` already covers `asyncrat, dcrat, njrat, remcos, quasarrat, venomrat, xworm, xenorat`. A `verified_other` row without a canonical family is an error, not a silent skip.
- Prefer ≥2 `strong` votes for `verified_other`; one strong + human confirmation is also acceptable. Weak-only agreement stays `review`.

### Q78 — Gold set

- About 30 samples, selected by **cluster**, stratified across `verified`, `review`, `unverified`, `benign`, `rejected_non_dotnet`. Freeze the SHA-256 list before labeling.
- Storage: `Data/Gold/gold.csv` plus `.gold.done`; columns `sha256, gold_family, gold_status, confidence, analyst, date, notes, evidence`.
- Importer adds `is_gold` and `gold_family`. Gold rows stay in `DataSet.db` only and are excluded from every split and from the class DBs.
- Audit per voter: coverage, precision, recall, F1, contradiction rate, and `obf_lvl` agreement with the human label. Report in `Docs/results.md`.
- Do not tune the aggregator on the same gold set used for the final audit. Either freeze the aggregator before labeling, or split gold into dev/test (15/15 is small; report uncertainty).

### Q79 — Research findings (exact names and fields)

**rat-king-parser 4.2.4**
- Rules: `asyncrat`, `dcrat`, `quasarrat`, `xenorat`, `xworm`, `venomrat`.
- AsyncRAT condition: `(not any of ($dcrat*)) and 6 of them and #patt_config >= 10`. Strings include `AsyncClient`, `masterKey can not be null or empty`, `schtasks /create /f /sc onlogon /rl highest`.
- A positive is strong. A no-match is abstention because the rule is conservative. 60/180 samples currently fail config parsing with `Could not identify config: No valid configuration could be parsed from any .cctor methods`; 2 with `No .cctor method could be found`. Do not treat those as negative votes.

**Elastic protections-artifacts**
- `yara/rules/Windows_Trojan_Asyncrat.yar` → rule `Windows_Trojan_Asyncrat_11a11ba1`, id `11a11ba1-c178-4415-9c09-45030b500f50`, fingerprint `715ede969076cd413cebdfcf0cdda44e3a6feb5343558f18e656f740883b41b8`, 2021-08-05. Strings `$a1..$a6` include `/c schtasks /create /f /sc onlogon /rl highest /tn "`, `Stub.exe`, `get_ActivatePong`, `vmware`, the reversed `Software\Microsoft\Windows\CurrentVersion\Run`, `get_SslClient`; condition `all of them`.
- Family files: `Windows_Trojan_DCRat_1aeea1ac`, `Windows_Trojan_XWorm_732e6c12`, `_b7d6eaa8`, `_7078e1c8`, `Windows_Trojan_Quasarrat_e52df647`.
- License: Elastic License 2.0. Local use is allowed; do not redistribute as a hosted service; keep notices.

**signature-base**
- Tree scan found **no AsyncRAT-specific rule**: no `asyncrat` path and no AsyncRAT rule in `gen_rats_malwareconfig.yar`. It does have `apt_quasar_rat.yar` and `crime_cn_campaign_njrat.yar`.
- Do not count it as an AsyncRAT voter until a rule is found. License: Detection Rule License 1.1.

**Malpedia**
- `/api/find/family/<needle>` (no auth) returns: `win.asyncrat`, `win.dcrat` (alt DarkCrystal RAT), `win.xworm`, `win.quasar_rat` (alt CinaRAT, QuasarRAT, Yggdrasil), `win.venom` (Venom RAT), `win.njrat` (alt Bladabindi, Lime-Worm), `win.remcos` (alt RemcosRAT, Remvio, Socmer), `win.xenorat`.
- `/api/get/yara/<family_id>` (no auth for white TLP) returns, for `win.asyncrat`, `win.asyncrat_auto.yar` / rule `win_asyncrat_auto` (YARA-Signator, 2020-10-14, CC BY-SA 4.0). `win.venom` returns `{}` (no white rules). Registration gives green/amber rules.
- Use the rules locally; store rule name/version/date. Do not bundle CC BY-SA rules without complying.

**YARAify**
- Auth-Key required. `POST https://yaraify-api.abuse.ch/api/v1/` with `{"query":"lookup_hash","search_term":"<sha256>"}`. Response has `tasks[].rule_name`, `tasks[].description` and hashes.
- Family-specific rule names are medium; generic matches are weak. `get_tlsh`/`get_imphash` are similarity, not family; do not use them as label votes. License varies per rule; store only the verdict.

**MalwareBazaar metadata**
- Fields: `signature` (family), `tags`, `vendor_intel` (ANY.RUN, CAPE, CERT-PL, vxCube, DocGuard, ReversingLabs), `intelligence.clamav`, `code_sign.subject_cn`, `imphash`, `tlsh`, `gimphash`, `file_type`, `first_seen`, `last_seen`, `reporter`, `origin_country`, `delivery_method`, `comments`.
- Use `signature` (medium), `tags`/`vendor_intel`/ClamAV (weak). Never `file_type`. Never `tlsh`/`imphash` as a family vote (TLSH is a model feature; imphash is similarity). `signature` and tags share one uploader, so one `metadata:mb` group.
- **Live DB gap:** `Tools/MBDownloader/samples.db` has 13 columns and no `signature`; `api_tags` is empty for all 170 rows. The code defines the column but the live DB predates the migration. Rerun the downloader schema migration or `ALTER` before the voter.

**Detect It Easy**
- CLI: `diec -j -d -e <file>` (`-j` JSON, `-d` deep, `-e` entropy). Avoid `-u` (heuristic false positives).
- JSON shape: `{"records":[{"fileType","filePart","type","name","version","info"}],"errors":[...]}`.
- `type` values include `.NET obfuscator`, `Protector`, `Packer`, `.NET compressor`, `Compiler`.
- Signatures exist for `db/PE/protector_Confuser.2.sg`, `protector_Dotfuscator.2.sg`, `protector_Eazfuscator.2.sg`, `protector_Agile.2.sg`, `protector_BitMono.2.sg`, `protector_LoGiC.NET.2.sg`, `protector_Obfuscar.2.sg`, `protector_Smart_Assembly.2.sg`, `protector_NetReactor.2.sg`.
- Map any `.NET obfuscator`/`Protector`/`Packer` record to `obfuscated:<name>`. A clean scan → `plain` (means "no known fingerprint", not proof). Scan error → `unknown`.
- DIE is **not installed**. Reference guide version: `die 3.10`; read `diec --version` at runtime.
- capa v4+ supports .NET (`capa -f dotnet -j <file>`, `--backend dotnet`), but it is optional and not installed. Keep it out of labeling: capa rules overlap with the capability features.

**AsyncRAT source defaults (reference-only, never build)**
- Client `Settings.cs` placeholders: `%Ports%`, `%Hosts%`, `%Version%`, `%Install%`, `%Folder%`, `%File%`, `%Key%`, `%MTX%`, `%Certificate%`, `%Serversignature%`, `%Anti%`, `%Pastebin%`, `%BDOS%`, `%Delay%`, `%Group%`.
- Debug build: `Ports=6606`, `Hosts=127.0.0.1`, `Version=0.5.7B`, `Key=NYAN CAT`, `MTX=%MTX%`.
- Default ports in `FormPorts.cs`: `6606`, `7707`, `8808`.
- Mutex: `FormBuilder.cs` generates a random 12-char string when empty (`Helper.Methods.GetRandomString(12)`). **No fixed mutex prefix.** `%MTX%` is the only stable marker.
- Certificate: `CreateCertificateAuthority(caName, 4096)`, CN is user-supplied; `ServerCertificate.p12` is server-side. **No fixed cert subject.** Do not use cert subject as a default-value check.
- Server version string: `AsyncRAT 0.5.8`.
- Stable client strings for own YARA: `masterKey can not be null or empty`, `AsyncClient`, `get_ActivatePong`, `get_SslClient`, `schtasks /create /f /sc onlogon /rl highest`, reversed `Software\Microsoft\Windows\CurrentVersion\Run`, `NYAN CAT`. Avoid AssemblyRef/TypeRef/MemberRef (model features).

**AVClass**
- `malicialab/avclass` `default.tagging` has `quasarrat → quasar`, `njrat → bladabindi`, `rescoms → remcos`, and `xworm → loveletter` (wrong for our purpose). `default.taxonomy` has `FAM:asyncrat`, `FAM:dcrat`, `FAM:quasar`, `FAM:remcos`.
- AVClass is built for AV-label normalization and does not cover all RATs. Do not use `xworm → loveletter`. Build the alias table from Malpedia `common_name`/`alt_names` plus the rat-king family strings, and map to the fixed vocabulary in `Docs/DESIGN.md` §4.

### Q80 — Starting voters and suggested order

- The proposal says three voters: own YARA, MalwareBazaar metadata, DIE. DIE is an **attribute** voter, not a family voter, so it cannot count toward the ≥2 family agreements.
- Recommended starting set: **four** voters — rat-king-parser (already implemented), own YARA, MalwareBazaar metadata, DIE. Without rat-king-parser the first run will produce almost no `verified` rows.
- Build order: (1) fix the MB ledger `signature` column; (2) own YARA rules from the source strings; (3) DIE `obf_lvl`; (4) aggregator + `label_evidence`; (5) gold set; (6) Elastic/Malpedia/YARAify voters.
- Keep the first run conservative: `verified` only on ≥2 `strong`/`medium` agreements; `verified_other` only with a canonical family; everything else stays `unverified`/`review`.

## 37. Phase 0.4 offline core — implementation decisions (2026-11-27)

Scope: evidence contract, rat-king voter, own-YARA voter, aggregator, importer
routing, tests, real-data run, docs. No MalwareBazaar voter, no DIE, no
Elastic/Malpedia/YARAify voter, no gold set, no carver/feature/vocabulary
changes, no model code, no commits.

### Q81 — Evidence contract

- Path: `Data/Evidence/<sha256>/<source>.json`.
- Envelope: `{"schema_version":1,"sha256","kind":"evidence","producer","fields"}`.
- `fields`: `source`, `source_version`, `independence_group`, `verdict`,
  `strength`, `raw`, `observed_at`.
- `verdict` is a canonical family or `no_match`; `strength` is
  `strong|medium|weak`; `raw` is a JSON summary capped at about 8 KB and never
  contains sample bytes.
- Done markers: `Data/Evidence/.rat_king_parser.done` and
  `Data/Evidence/.own_yara.done`. The importer refuses to run without them.
- The aggregator writes `Data/Aggregated/<sha256>.json` (kind `aggregate`) and
  `Data/Aggregated/.aggregator.done`; the importer requires that marker too.

### Q82 — rat-king voter

- The labeler keeps its `Data/Labels/*.json` output byte-identical.
- It additionally writes one `rat_king_parser` evidence file per target:
  group `yara:rat-king`, strength `strong`, `source_version` = parser version.
- The parser family is canonicalised through `Tools/_label_common.py`
  (`canonical_family`); the map was moved there so the labeler, aggregator,
  clusterer and importer share one copy.
- `no_match` for empty/`No match`; parser error text is truncated to 1000
  chars in `raw.config_error`; `raw.config_present` records whether a config
  dict was returned.
- Hand-supplied benign samples are not parsed; their rat-king evidence is
  `no_match` with `raw.reason=benign_not_parsed`. Non-.NET samples use
  `raw.reason=not_dotnet`.
- No duplicate `is_dotnet` implementation was added.

### Q83 — Own-YARA voter

- Source: `Reference/AsyncRAT-C-Sharp/`, commit
  `0f0cba4ec3985c38082c6abb3e1e01895120ffb6`, read as text only.
- `Reference/` is gitignored; the user authorised the source download. The
  main vx-underground page is Cloudflare-protected (403); the mirror
  `mirrors.gpmidi.net/vx-underground/Builders/AsyncRAT/` was used to save the
  version READMEs. Builder `.7z` archives are listed in
  `Reference/README.md` but were **not** downloaded (they are builder binaries,
  not source).
- Rule: `Tools/Voters/OwnYara/asyncrat_own.yar`, 13 client strings, condition
  `uint16(0) == 0x5A4D and 4 of them`, `wide ascii`.
- Rejected strings and reasons are in `Tools/Voters/OwnYara/README.md`:
  rat-king/Elastic overlaps, unconfigured-stub placeholders, DEBUG-only
  defaults, ImplMap names, type-name strings.
- `yara-python 4.5.4` is installed; no CLI wrapper was needed. The rule was
  compiled and matched against a synthetic file before the real run.
- The rule is a **lineage** detector: it also hits AsyncRAT-derived forks
  (XWorm, DcRat, VenomRAT, QuasarRAT). Those become contradictions against the
  rat-king family, not automatic AsyncRAT labels.

### Q84 — Aggregator

- `Tools/Aggregator/aggregator.py` implements DESIGN.md §4 rules 1-10.
- Independence is counted by distinct `independence_group`, not by evidence
  row. Two rules in the same group count once.
- `no_match` is abstention; it never contradicts.
- `contradiction_min_strength` defaults to `medium`; `weak` gives the strict
  any-contradiction rule. A weak disagreement is recorded in `lbl_reason` but
  does not override two strong groups.
- On an AsyncRAT-vs-fork contradiction, `sug_fam` is set to the **non-AsyncRAT**
  family. This keeps the clusterer from merging XWorm/DcRat/VenomRAT forks back
  into the AsyncRAT partition. `lbl_sts` is still `review`.
- Benign rows pass through with `lbl_src=hand_benign`; `reference_only` passes
  through with `lbl_src=parser_only`.
- Gold override (rule 10) is a stub: no gold file exists, so the aggregator
  does not read or apply one.
- `lbl_reason` contains `votes`, `groups`, `contradictions`, `abstentions`,
  `evidence_count`, and `contradiction_min_strength`.

### Q85 — Shared final label and importer

- `Tools/_label_common.py` holds the family map and `load_final_label`.
- `load_final_label` merges `Data/Aggregated/<sha>.json` over
  `Data/Labels/<sha>.json`, so `is_dotnet`, `config` and `obf_lvl` survive.
- The clusterer reads the final label through this loader; the importer does
  the same.
- Importer `label_evidence` table:
  `sha256, source, source_version, independence_group, verdict, strength, raw, observed_at`,
  primary key `(sha256, source, source_version)`, `INSERT OR REPLACE` upsert.
- Importer adds `lbl_src`, `lbl_reason`, `is_gold` (0), `gold_fam` (NULL).
- `target_class_db`: `verified_other` routes to `OtherMalwares.db`; a
  `verified_other` row without a canonical family raises an error.
- Empty class folders are skipped in `collect_markers`, so an empty
  `Data/OtherMalwares` cannot block the importer.
- Importer reruns now preserve existing `split` values instead of writing
  NULL. This fixes the latent split-wipe found earlier.

### Q86 — Tests

- `tests/run_tests.py` is the one command. 25 tests pass.
- Coverage: aggregator rules 1-10, abstention vs contradiction, weak-vs-strong
  contradiction threshold, independence counting, `verified_other` routing,
  no-family error, evidence upsert idempotency, marker requirement, empty class
  folder skip, final-label merge, clusterer family read, own-YARA 4-of-13
  threshold and benign-like non-match.
- No tests existed in `a temporary path` to copy (only a snapshot helper).

### Q87 — Real-data run (2026-11-27)

Before (45 clusters, previous labels):

| lbl_sts | count |
|---|---:|
| verified | 48 |
| unverified | 76 |
| rejected_non_dotnet | 31 |
| review | 15 |
| benign | 10 |

After:

| lbl_sts | count |
|---|---:|
| verified | 48 |
| unverified | 78 |
| rejected_non_dotnet | 31 |
| review | 13 |
| benign | 10 |

- `sug_fam` after: 146 none, 10 Benign, 9 XWorm, 9 AsyncRAT, 3 QuasarRAT,
  2 DcRat, 1 VenomRAT.
- Clusters containing at least one `verified` AsyncRAT: **2 of 45 before and
  after**. The new voters confirm the existing 48 but do not add a second
  independent voter for the 9 own-YARA-only AsyncRAT samples, so cluster
  coverage does not improve.
- `verified_other`: **0**. `OtherMalwares.db` is absent. Only one family voter
  (rat-king) exists for non-AsyncRAT families; a second family-specific voter
  (Malpedia/Elastic) is needed before promotion.
- 13 contradictions, all AsyncRAT vs fork: 9 XWorm, 2 DcRat, 1 VenomRAT,
  1 QuasarRAT. The 2 QuasarRAT samples not hit by own YARA became `unverified`
  with `sug_fam=QuasarRAT`.
- Own YARA: 0 benign hits; 3 `rejected_non_dotnet` raw matches (7-8 wide
  AsyncRAT strings, no CLR header; rule 1 rejects them).
- `label_evidence`: 360 rows (180 rat-king + 180 own-YARA), 0 raw values over
  717 bytes. `lbl_src`: 170 `auto_aggregator`, 10 `hand_benign`.
- Data-loss check: `samples.db` hash unchanged; 180 label JSONs byte-identical;
  `DataSet.db` 180 rows, 0 NULL `cluster_id`; `AsyncRAT.db` 48; `Benign.db` 10;
  no missing/extra samples; 45 clusters, 14 multi-member, 0 mixed-family.

### Q88 — Deviations and open items

- The source download was a deliberate, user-authorised deviation from the
  original "no network" wording. The source is reference-only and gitignored.
- MalwareBazaar metadata, DIE, Elastic/Malpedia/YARAify voters and the gold set
  are not implemented; they remain in `Docs/ROADMAP.md` 0.4.
- `verified_other` routing is implemented and tested, but no real row exists
  because the second family voter is out of scope.
- The own-YARA rule is a lineage detector. It is independent in rule strings
  from rat-king/Elastic, but not independent in the statistical sense for
  forks; that is why contradicting forks stay in `review`.

## 38. Remaining voters, lineage scope, gold set and real promotion (2026-11-27)

Scope: MalwareBazaar, Detect It Easy, Elastic, Malpedia, YARAify voters; the
gold-set workflow; real `verified_other` promotion; no commits.

### Q89 — Voters built and run

- **Elastic**: `Reference/Elastic/rules/` (gitignored), rules
  `Windows_Trojan_Asyncrat_11a11ba1`, `Windows_Trojan_DCRat_1aeea1ac`,
  `Windows_Trojan_XWorm_*`, `Windows_Trojan_Quasarrat_e52df647`. 48/180 hits.
  Elastic License 2.0, local use only.
- **Malpedia**: white-TLP rules from `/api/get/yara/<family_id>` under
  `Reference/Malpedia/rules/` (gitignored). Families with white rules:
  `win.asyncrat`, `win.dcrat`, `win.xworm`, `win.quasar_rat`, `win.njrat`,
  `win.remcos`, `win.xenorat`; `win.venom` has none. 71/180 hits.
- **MalwareBazaar**: reads the ledger read-only. `signature` is used as medium
  when present, otherwise `tag`/`secondary_tag`/`api_tags` are weak. The live
  ledger has no `signature`, so this run is weak-only: 165/180 hits. Optional
  per-sample cache and API paths exist; no live API call was made.
- **Detect It Easy**: `Tools/Voters/DIE/die_voter.py`. `diec` is not installed,
  so all 180 samples are `no_match` with `raw.reason=diec_not_installed` and
  `raw.obf_lvl=unknown`. The importer already knows how to read
  `raw.obf_lvl` from this evidence and override `obf_lvl` when `diec` exists.
- **YARAify**: `Tools/Voters/YARAify/yaraify_voter.py`. `YARAIFY_AUTH_KEY` is
  not set, so all 180 are `no_match` with `raw.reason=auth_key_missing`. The
  `lookup_hash` client is implemented for later use.
- The aggregator and importer now require seven sources:
  `rat_king_parser, own_yara, elastic, malpedia, malwarebazaar,
  detect_it_easy, yaraify`.

### Q90 — Lineage scope (important)

- `own_yara`, `elastic`, `malpedia`, `malwarebazaar` and `yaraify` set
  `raw.scope="lineage"` when their verdict is AsyncRAT. Their AsyncRAT rules
  also hit AsyncRAT-derived forks.
- `rat_king_parser` AsyncRAT remains `scope="family"`.
- Lineage AsyncRAT counts toward `verified` but is **not** a contradiction
  against a family-specific fork vote.
- `verified_other` requires two **family-scoped** groups for the fork.
- Contradictions and review `sug_fam` use family-scoped groups only, so a
  DcRat/VenomRAT conflict is not labelled AsyncRAT.
- This is why the 9 XWorm rows promoted and `review` fell from 13 to 1.

### Q91 — Gold set

- `Tools/Gold/build_gold_set.py` selects one sample per cluster, stratified by
  `lbl_sts`, and writes `Data/Gold/gold.csv` with human fields blank.
- Real selection: 30 samples from 30 distinct clusters — 3 verified,
  1 review, 1 verified_other, 18 unverified, 1 benign, 6 rejected_non_dotnet.
- `is_gold=1` excludes a row from every class DB. The importer deletes stale
  gold rows from the class DBs after an earlier import. Verified after the
  run: `AsyncRAT.db` 55 (was 58), `OtherMalwares.db` 8 (was 9), `Benign.db` 9
  (was 10), 0 gold overlap.
- `gold_fam` is NULL until a human fills the CSV. The aggregator applies rule
  10 (`lbl_src=human_gold`) only when `gold_status` is non-empty.
- No sample was hand-labeled in dnSpyEx in this run; the template and checklist
  are in `Tools/Gold/README.md`.

### Q92 — Real run results

Before (Phase 0.4): 48 verified, 78 unverified, 31 rejected_non_dotnet,
13 review, 10 benign; 2 of 45 clusters had a verified AsyncRAT.

After the remaining voters:

| label | count |
|---|---:|
| verified | 58 |
| verified_other | 9 (all XWorm) |
| unverified | 71 |
| rejected_non_dotnet | 31 |
| review | 1 |
| benign | 10 |

- `sug_fam`: 155 empty, 10 Benign, 9 XWorm, 3 DcRat, 2 QuasarRAT, 1 AsyncRAT.
- Clusters: 45, 14 multi-member, 0 mixed-family.
- Clusters containing ≥1 verified AsyncRAT: **3 of 45** (was 2).
- `OtherMalwares.db`: **9 rows** before gold exclusion, **8** after; carved
  columns present (`ImportTable_values`, `TypeRef_values`, `MemberRef_values`,
  `AssemblyRef_values`, `ImplMap_values`).
- The one remaining review is
  `10102a03f784`: Elastic DcRat strong vs rat-king VenomRAT strong. This is a
  real family disagreement, not a lineage artefact.
- DcRat (2) and QuasarRAT (2) remain `unverified` because only rat-king votes
  for them; Elastic/Malpedia did not provide a second family-scoped group.
- `obf_lvl` remains `unknown` for all 180 because `diec` is not installed.
- `label_evidence`: 1260 rows (7 × 180), max `raw` 1246 bytes.
- Gold: 30 rows, `is_gold=1`, `gold_fam` NULL, 0 class-DB overlap.
- Data-loss check: 180 labels byte-identical, all 15 carved directories
  byte-identical, `samples.db` hash unchanged, `DataSet.db` 180 rows / 0 NULL
  clusters.

### Q93 — Deviations and open items

- The Ultimate-Rat-Collection AsyncRAT builder `.7z` archives
  (<https://github.com/Cy-Shadow/Ultimate-Rat-Collection/tree/main/AsyncRAT>)
  were downloaded to `Reference/Ultimate-Rat-Collection/AsyncRAT/` (gitignored,
  not extracted, not run). The client **source** is still
  `NYAN-x-CAT/AsyncRAT-C-Sharp` at `0f0cba4`; the collection contains builder
  archives, not source.
- `diec`, `YARAIFY_AUTH_KEY` and the MalwareBazaar `signature` column are the
  three external gaps. `obf_lvl` enrichment and MB medium evidence cannot be
  demonstrated until they exist.
- Gold rows are not hand-labeled; the audit precision/recall table is pending.
- No commits.

## 39. Phase 0 finish — correctness, doc accuracy, benign data (2026-11-27)

### Q94 — `is_gold` semantics

- `is_gold=1` only when `gold_status` is non-empty. A blank row is a gold
  **candidate**, not a gold row.
- Blank candidates stay in their class DB; only filled gold rows are removed.
- `gold_flags()` and `target_class_for_row()` make the rule testable.
- Final: 380 rows, `is_gold=0`, class DBs 58 / 9 / 210.

### Q95 — `results.md` correction

- The Phase 0.5 voter table was joined to the final `lbl_sts`, not to the
  pre-aggregation labels.
- Actual: own YARA AsyncRAT 73 → 58 verified, 1 review, 2 unverified,
  9 verified_other, 3 rejected_non_dotnet; Elastic AsyncRAT 45 → 45 verified;
  Malpedia AsyncRAT 59 → 58 verified + 1 unverified; MB 165 weak; DIE and
  YARAify 0 family.
- Phase 0.4 section is marked **SUPERSEDED BY PHASE 0.5**.

### Q96 — persisted vote scope

- `label_evidence.scope TEXT`; values are `lineage` or `family`.
- Attribute evidence (DIE) is stored as `family` because it cannot promote a
  family; `raw.scope` keeps the original `attribute` value.
- Backfilled from evidence JSONs on the importer run: 2,660 rows, 649 lineage,
  2,011 family, 0 NULL.

### Q97 — one PE/CLR parser

- `Tools/_pe.py` is the single `is_dotnet` implementation.
- `Tools/Labeling/labeler.py` and `Tools/_carver_common.py` import it; the
  duplicate bodies were deleted.
- Synthetic tests cover valid .NET PE, native PE, truncated file, non-MZ file.

### Q98 — threshold sweep

`--threshold` was added to the clusterer (default 100). On the final 380
samples, writing to `a temporary path/clusters_380_<n>`:

| threshold | clusters | largest | singletons | multi | mixed |
|---:|---:|---:|---:|---:|---:|
| 25 | 277 | 46 | 243 | 34 | 0 |
| 50 | 241 | 56 | 200 | 41 | 0 |
| 100 | 94 | 78 | 61 | 33 | 0 |

No cluster contains more than one known family at any threshold. The default
stays 100 and `Data/Clusters` was not overwritten.

### Q99 — dataset report

- `Tools/Report/dataset_report.py` is read-only and prints Markdown.
- It reports rows by status/family/class, size min/median/max and % .NET per
  class, cluster stats, `lbl_src`, `is_gold`, filled gold rows, and the class
  balance.
- Final: 380 rows, 210 benign vs 67 positive; 94 clusters (33 multi, largest
  78, 61 singletons, 0 mixed); Benign median 705 KiB vs AsyncRAT 45 KiB.

### Q100 — benign collection and `--benign-only`

- `Tools/BenignCollect/collect.py` supports `dotnet-sdk`, `nuget`,
  `chocolatey`, `dike`; static PE/CLR filtering only; writes only
  `Samples/Benign/` and `Data/BenignSources.csv`.
- Dry run NuGet: 91 .NET PE candidates / 65 unique / 20 selected.
- Dry run .NET SDK: 3,751 candidates / 3,152 unique / 20 selected.
- 10-file live run then full collection: **200 collected (21 EXE, 179 DLL)**
  plus 10 hand-built = **210 benign**. The SDK has only 21 .NET EXEs; DLLs
  were included to reach the 200 target.
- `labeler --benign-only` scans only `--benign-root`, never reads the ledger,
  never runs rat-king-parser, leaves existing labels/evidence untouched, and
  writes `.labeler.done` with the total label count (380).
- Full pipeline after collection: 380 rows, 210 benign, 94 clusters,
  2,660 evidence rows, class DBs 58 / 9 / 210, 0 NULL `cluster_id`.

### Q101 — gold quota warning

- `build_gold_set.py` prints each unmet quota and a substitution summary; the
  selection rule is unchanged.
- On the 380-row dataset: verified 8→3, review 7→1, 11 substituted rows
  (benign 9, unverified 1, verified_other 1).
- `Data/Gold/gold.csv` was not modified; all `gold_status` values are blank.

### Remaining external gaps

- `diec` is not installed, so `obf_lvl` remains `unknown` for all 380.
- `YARAIFY_AUTH_KEY` is not used in this task (no API calls allowed), so
  YARAify evidence is no_match.
- The live MalwareBazaar ledger has no `signature`; MB evidence is weak-only.
- The 30-row gold set is not hand-labeled; precision/recall audit is pending.

## 40. Fixup evaluation — approved diagnostics and corrections (2026-11-28)

Context: the Phase 1.9 dataset is frozen (1,824 rows). The data gate fails and
every model number is diagnostic. This entry records the fixup brief's
approvals; it does not change labels, clusters, splits or gate thresholds.

### D1 — largest-positive-cluster cap (APPROVED, train only)

- **Decision:** in `train` only, cap the largest positive cluster at 10 rows,
  chosen with numpy seed 42. No other cluster is capped; val/test are never
  capped. The DB, labels and split files are unchanged.
- **Reason:** the 89-row AsyncRAT cluster is 60.1% of train and makes the
  model memorise one build family. The cap is a diagnostic ablation.
- **What would change it:** a user decision to accept the degenerate train
  split, or a future dataset with a non-degenerate train split.
- **Verified by:** a synthetic test over cluster sizes, and by reporting
  capped vs uncapped train counts and rows removed.

### D2 — Hassan 70/30 partition (NOT APPROVED as main setup)

- **Decision:** keep the full 565-row `clrheader2023` external holdout for the
  main FPR. A 70/30 cluster partition may run only as a separate ablation
  after the user says "approve D2". No cluster may be in both partitions.
- **Reason:** moving 70% of the external holdout into training changes the
  main FPR definition and can disturb the split; the full holdout is the
  cleaner primary measurement.
- **What would change it:** explicit user approval. The brief's WS3 is then
  run with cluster/split checks.
- **Verified by:** not applicable yet. WS3 and the partition helper were not
  created or run; D2 remains unapproved.

### D3 — grade basis

- **Assumption:** the grade is based on method and an honest write-up, not on
  a detection number. Deadline unknown; no schedule assumptions.
- **What would change it:** the user states a different grading basis.

### P1 — feature policy (APPROVED, diagnostic)

- **Decision:** drop `structure_file_size`, `structure_section_count`,
  `structure_entropy_max`, `structure_entropy_mean` from model features.
  Keep them only in a clearly labelled diagnostic run. Keep the metadata
  counts (`type`, `method`, `typeref`, `memberref`, `implmap`, `importtable`,
  `resource`).
- **Reason:** AGENTS §8 bans file-format columns as model features.
- **What would change it:** a user decision to treat container fields as
  capacity signals. They still cannot be used as detection features.
- **Verified by:** the policy matrix under `Data/Features/policy/` and the
  paired ablation in `diagnostics.py`.

### P2 — Stage 2 eligibility (APPROVED, diagnostic)

- **Decision:** a family gets Stage 2 metrics only with at least 20 rows and
  10 clusters in the dataset. Today that is AsyncRAT and XWorm only. Label
  XWorm "low support" when the test split has fewer than 5 XWorm clusters.
  The gate code is unchanged.
- **Reason:** a 1-row or 3-row family cannot support a metric.
- **What would change it:** more independent clusters for a family.
- **Verified by:** the eligibility table with row/cluster/test-support counts.

### P3 — temporal split (APPROVED, diagnostic)

- **Decision:** keep the temporal split and label every temporal result
  diagnostic. Record the benign collection-batch artifact in
  `Docs/limitations.md`.
- **Reason:** Plan §5 requires a temporal split, but benign `first_seen` comes
  from `collected_at` (10 collection batches), not from real first-seen dates.
- **What would change it:** real benign first-seen dates or a user decision to
  drop temporal evaluation.
- **Verified by:** the benign timestamp fallback counts (WS8) and the
  limitation text.

### WS6b — LOCO addendum (APPROVED)

- **Decision:** leave-one-cluster-out over all 52 verified AsyncRAT clusters,
  and separately over verified + verified_other clusters, with the WS6 model
  list, per-cluster recall, aggregate metrics and cluster bootstrap CIs.
- **Reason:** the 70/15/15 split is degenerate; LOCO is the honest
  cluster-level check. It is still diagnostic.
- **What would change it:** a non-degenerate split.
- **Verified by:** `Tools/Models/diagnostics.py` and its synthetic tests.

### Corrections

- The earlier review said `Docs/limitations.md` was unstarted. It exists and
  contains the frozen ceiling; this entry corrects the status only.
- The benign temporal order is a **collection-batch artifact**: `split.py`
  falls back to `collected_at` (10 batches) or 1970-01-01, not real
  first-seen dates.
- The fixup brief says 192 tests; the actual count at WS0 is **202** because
  Phase 4 added 10 synthetic tests (`tests/test_phase4.py`). No data, gate or
  split number differs.

## 41. OOF threshold calibration for the fixup diagnostics (2026-11-28)

### Context

The Phase 2.1c threshold was selected on in-sample train predictions. LightGBM
train scores are near 0/1, so the threshold was ~0.998; test F1 fell from .921
at 0.5 to .877, and the 565-row holdout FPR fell to 0/565. That was an
operating-point artifact, not a detector result.

### Decision

The main fixup threshold is selected on **grouped out-of-fold (OOF)** scores
from the train split only: 5-fold `GroupKFold` by `cluster_id`, the same model
fitted on each fold-train and scored on fold-test, then the F1-maximizing
threshold on the pooled OOF scores. The capped model caps the largest positive
cluster in each fold-train. P/Invoke and file-size use their raw train values;
the random-split diagnostic uses OOF within its own train part. 0.5 remains the
fixed reference; the in-sample threshold is kept only as an explicitly
overfit sensitivity column.

### Reason

The threshold must not see val/test, and it must not be chosen on the same
in-sample scores the model memorized. Grouping by cluster keeps near-identical
builds together. This makes the operating point comparable across models and
removes the 0/565 headline.

### What would change it

A larger dataset with enough clusters per fold to fit per-fold calibration, or
a user decision to use a different fixed operating point. Nested CV is not
used; 0.5 is the honest fixed-point sensitivity.

### Verified by

`Tools/Models/diagnostics.py` writes `generated_at`, `script_sha256`, `run_id`,
`oof_folds=5` and `threshold_source=train_oof_groupkfold`; tests cover grouped
fold construction and metadata presence. The label-quality audit is separate
and is not human gold.

## 42. Matched-recall operating points for external comparison (2026-11-28)

### Context

Phase 2.1d compared FPRs at each model's own threshold: capability at .559,
the full model at .064, and P/Invoke at a raw count. FPR at different operating
points is not a fair comparison.

### Decision

For matched external comparison, choose each model's threshold on train OOF
scores (or fold-train for LOCO) at a fixed target recall: **95% primary, 90%
sensitivity**. Probability models use their scores; P/Invoke and file size use
their raw values and are never assigned 0.5. Apply the same threshold to test
and the 565-row holdout. The F1-optimal OOF threshold remains a sensitivity
column; 0.5 remains a probability-model reference only. LOCO uses the same
matched target, with 0.5 as a probability-only reference.

### Reason

Holding the target recall fixed makes FPR comparisons meaningful across
models with different score scales. It also exposes distribution shift: a
threshold calibrated to 95% train OOF recall can yield lower held-out recall.

### What would change it

A larger calibration set with enough clusters per fold, a different fixed
operating point, or an explicitly approved deployment threshold. Nested CV is
not used.

### Verified by

`Tools/Models/diagnostics.py` writes matched-recall tables with one run id;
tests cover train-only threshold selection and raw-score thresholds. The
error-analysis JSON reports the actual held-out recall and errors.

## 43. Gold-sheet cleanup and read-only Git provenance (2026-11-28)

- `Data/Gold/review_sheet.md` was a stale, gitignored, generated duplicate of
  the canonical `Data/Gold/review/gold_review_sheet.*`. The user approved the
  cleanup; only that file was deleted. The canonical sheet was retained. No
  sample, DB, label, split, cluster, gate or gold field was changed.
- Git status/diff were read-only reports requested by the user. The
  implementation performed no staging or commit; the user owns the repository.

## 44. Write and network guard for run.py (2026-11-28)

- Plain `Tools/Pipeline/run.py` is **plan-only**; no stage runs without
  `--apply`. `--dry-run` is also plan-only.
- `--allow-network` is required only for **YARAify**, the only voter with an
  outbound HTTP call. The other voters are local.
- `--freeze`/`--verify-only` checks DataSet.db sha256, 341 split JSONs, gate
  FAIL, gold 30/0 and empty locks; it runs zero stages and exits 0/1.
- No data, label, cluster, gate, split or gold field was changed.
# Step 0.2: Clustering

Status: **clustering implemented (2026-11-27); label-evidence follow-up pending.**
All decisions made in the interview are appended here; the implementation summary is at the end.

## Context

Phase 0's checkpoint lacks `cluster_id`. Every later step — vocabulary, splits, models — depends on clusters. The 15-row human review can wait; it does not block the pipeline.

Follow `AGENTS.md` strictly: no commits, surgical changes, simplicity first, goal-driven execution.

## Plan with verifiable checks

### 1. Verify `tlsh` is installable / importable

- **Action:** confirm `py-tlsh` can be imported and used.
- **Check:** compute TLSH on one sample successfully.
- **Safeguard:** log a warning if a file is smaller than 256 bytes (TLSH minimum) so failures are not silent.

### 2. Design `Tools/Clustering/clusterer.py` as a general, file-based tool

- **Constraint:** no DB access. Match the existing carver pattern.
- **Action:** read samples / carved data by SHA-256.
- **Clustering rule:** TLSH distance `<= 100` **AND/OR** shared config keys (`mutex`, `AES key`, `C2 host`).
- **Transitive matches:** use Connected Components (Union-Find), so `A=B`, `B=C` → `A=C` share one cluster.
- **Deterministic IDs:** `cluster_id` = lexicographically smallest SHA-256 among cluster members. Reproducible runs.
- **Singletons:** a sample matching nothing gets `cluster_id = its own sha256`.
- **Graceful degradation:** if config keys are missing/empty, fall back to TLSH-only clustering.
- **Output:** `Data/Clusters/<sha256>.json` containing `cluster_id`, plus a `.done` marker.

### 3. Extend `Tools/Importer/importer.py`

- **Action:** read the new cluster JSONs.
- **Action:** auto-`ALTER` `DataSet.db` to add a `cluster_id TEXT` column if absent.
- **Check 1:** `SELECT COUNT(*) FROM DataSet WHERE cluster_id IS NULL` must return `0`; exactly 180 rows have a non-NULL `cluster_id`.
- **Check 2:** log the number of distinct `cluster_id` values — this is the effective cluster count for reporting.

### 4. Prepare for future split validation

- **Action:** schema must support the invariant that no cluster spans splits.
- **Check (later):** `SELECT cluster_id, COUNT(DISTINCT split) FROM DataSet GROUP BY cluster_id HAVING COUNT(DISTINCT split) > 1;` must return 0 rows.
- Keep this constraint in mind when designing the JSON schema.

## Interview decisions — batch 1 (Q1–Q3)

- **Q1 — matching rule:** connect two samples if **TLSH distance ≤ 100 OR any one config key matches** (`mutex`, AES key, C2 host). Compare after trimming whitespace and lowercasing. Ignore empty or placeholder values (`%...%`, `obfuscated_key_*`). Transitive matches share one cluster via Union-Find.
- **Q2 — small file / TLSH failure:** log a clear warning, skip TLSH for that sample, still allow config-key matching; if nothing matches → singleton with `cluster_id = its own sha256`. User notes most samples are larger than 256 bytes; the safeguard still applies.
- **Q3 — importer/schema:** importer requires `Data/Clusters/.clusterer.done`, adds `cluster_id TEXT` and `split TEXT` (NULL) columns now, and does not compute splits. The later "no cluster spans splits" query works unchanged.

## Interview decisions — batch 2 (Q4–Q8)

- **Q4 — scope:** cluster **all 180 rows**, including `rejected_non_dotnet` and `benign`. Native samples simply have no config keys and fall back to TLSH.
- **Q5 — config source:** read `Data/Labels/<sha256>.json` → `fields.config`; use `mutex`, `key`, `hosts`; any one match after trim + lowercase; ignore empty/placeholder values; hosts compared exactly as stored (including any port).
- **Q6 — TLSH metric:** use plain TLSH distance, ignoring file-size difference. The exact `tlsh` API will be read before coding, not guessed.
- **Q7 — cluster JSON:** standard envelope `{"schema_version":1,"sha256":...,"kind":"cluster","producer":"clusterer","fields":{"cluster_id":...,"tlsh":"...","config_keys":{...}}}`.
- **Q8 — rerun:** each run overwrites all cluster JSONs and writes a fresh `.done`; importer requires that marker and refuses without it.

## Why these decisions

- **Q1 (OR, not AND):** TLSH catches near-identical builds; config keys catch builds that were recompiled or repacked but reuse the same campaign config. Requiring both would miss either case.
- **Q1 (case-fold + trim, ignore placeholders):** MalwareBazaar metadata and parser output vary in case/whitespace; `%...%` and `obfuscated_key_*` values are noise from unconfigured stubs, not real shared keys.
- **Q2 (warn + skip, not crash):** one small or unhashable file must not break a 180-sample run. A singleton still gets a deterministic ID, so coverage stays complete and no sample is silently dropped.
- **Q3 (marker + both columns now):** the `.done` marker follows the carver/labeler pattern and prevents partial imports (the Q72 lesson). Adding `split TEXT` now avoids a later schema migration and makes the "no cluster spans splits" query possible without changing the importer again.
- **Q4 (all samples):** Phase 0's checkpoint says every sample has a `cluster_id`. Excluding native or benign rows would leave NULLs and break Check 1.
- **Q5 (label JSON only):** labels are the authoritative parser output; re-parsing samples for config would duplicate work and violate the "one extraction path" rule. Any one shared key is enough because campaigns commonly reuse a single mutex or C2 host.
- **Q6 (plain distance):** file size is already a separate structural feature; folding it into TLSH distance could split near-identical builds that differ only by padding. Reading the installed API avoids inventing a function name.
- **Q7 (envelope with `tlsh` and `config_keys`):** keeps cluster JSONs consistent with every other tool and makes a run auditable/reproducible without opening a sample again.
- **Q8 (overwrite + required marker):** makes reruns idempotent and stops the importer from consuming stale data from an earlier clustering attempt.
- **Deterministic ID (plan):** the lexicographically smallest member SHA-256 is stable across machines and reruns, unlike a random cluster number or first-seen order.

## Interview decisions — batch 3 (Q9–Q13)

- **Q9 — missing label JSON:** stop with an exact error naming the SHA-256; no silent skip.
- **Q10 — TLSH source:** compute from the **raw sample file bytes**, not carved JSON (`Docs/DESIGN.md` §6).
- **Q11 — `config_keys` contents:** store the **raw values used for matching** (mutex, key, hosts) for audit; labeling metadata only, never model features.
  - User noted they had not seen the config keys. Read-only check of `Data/Labels/*.json`: 180 files, 113 non-null `config` — 51 with `mutex`/`key`/`ports`, 50 with `hosts`, 62 `parse_error`, 67 null. So config-key matching can apply to only about 51 samples; the rest fall back to TLSH.
- **Q12 — `split` ownership:** the clusterer never writes `split`; a later split tool writes its own JSON and only the importer fills the column.
- **Q13 — `tlsh` installation:** the user does not authorize me to make a network install; the implementation installs it. Code checks the import at startup and fails with an exact message if missing.

## Why (batch 3)

- **Q9:** clustering needs authoritative config from labels; a missing label means an unverifiable sample, so failing loudly beats producing a wrong cluster.
- **Q10:** raw-byte TLSH is what the kNN baseline will use later; hashing carved JSON would create a second, incompatible similarity signal.
- **Q11:** raw values make a cluster decision auditable without re-opening a sample; they never enter the feature matrix, so storing them does not violate capability-only rules.
- **Q12:** keeping `split` owned by a future tool prevents the clusterer from accidentally leaking split information into clustering.
- **Q13:** a clear import error is safer than guessing an API or making a network install without authorization.

## Reminder for the implementation

> if you reading this install tlsh

## Interview decisions — batch 4 (Q14–Q18)

- **Q14 — `"None"` placeholder:** treat the literal string `"None"` as a missing/placeholder value; never match on it.
- **Q15 — sample discovery:** build a SHA-256 → path index from `Samples/<Class>/` (same pattern as `labeler.py`), then process only hashes present in `DataSet.db`.
- **Q16 — class boundaries:** cluster across classes; no class filter. Class labels remain in the DB and are not a clustering input.
- **Q17 — cluster count reporting:** print to stdout **and** record the count formally in `Docs/results.md` (created when clustering runs). No other new file in 0.2.
- **Q18 — TLSH error on a normal-sized file:** warn with the exact error and SHA-256, skip TLSH, allow config-key matching, singleton if nothing matches. User note: a stronger similarity method may replace this later; keep the fallback simple for now.

## Why (batch 4)

- **Q14:** the parser writes `"None"` for absent key/salt; matching on it would falsely merge unrelated samples.
- **Q15:** reuses the existing hash-only lookup pattern and guarantees one row per ledger sample, avoiding filename-based lookups.
- **Q16:** similarity is a property of the binary and its config, not of the label; filtering by class could hide cross-family forks that should be grouped.
- **Q17:** stdout gives an immediate check; `Docs/results.md` is the project's planned reporting file, so the effective cluster count belongs there rather than in a new ad-hoc file.
- **Q18:** identical failure policy for small files and corrupt files keeps the rule simple and preserves 180-row coverage.

## Post-0.1 review findings (reported during implementation review, 2026-11-27)

These are **reported findings and recommended fixes**, not decisions. None are implemented here unless stated.

### Applied fix (verified read-only)

- `Tools/Importer/importer.py` `FAMILY_MAP` (lines 20–32) now includes `njrat → NjRAT`, `remcos → Remcos`, `othermalware → OtherMalware`. Reported: synthetic importer test still passes (not independently run by me).

### Logical errors / recommended fixes

1. **HIGH — no path for other-RAT hard negatives.** `label_status` only emits `verified` for AsyncRAT; every other family becomes `review`, and Q58 keeps `review` in `DataSet.db` only. `OtherMalwares.db` stays empty, so Stage 1/2 never see hard negatives. **Recommended fix:** define a promotion status (e.g. human-approved `verified_other`) that turns a reviewed row into a training row, and implement that transition in `labeler.py` / `importer.py`. Everything downstream depends on this. **Resolved by design (2026-11-27):** `verified_other` + independent-voter aggregator in `Docs/DECISIONS.md` §36 and `Docs/DESIGN.md` §4. Importer change still pending.
2. Benign rows have `obf_lvl=unknown` because the parser is skipped for benign. Internally consistent; per-obfuscation reporting cannot distinguish plain vs obfuscated benign. Acceptable, just document.
3. `detect_obfuscator` covers only 2 of 8 repos (ConfuserEx, LoGiC.NET), `[TEST]`; obfuscation split reporting is currently meaningless.
4. Tests live in `a temporary path`, not in the repo; carvers have no automated tests. Recommended: move/add tests to the repo so a fresh clone can reproduce them.
5. `is_dotnet` is duplicated in `Tools/Labeling/labeler.py` and `Tools/_carver_common.py`; they agree today but could drift. Recommended: one source.
6. A class directory that exists with zero samples would make the importer fail on a missing `.done`. Unlikely today, but note the assumption.
7. Downloader strict tag filtering drops samples with extra tags (e.g. `upx`). Intentional, but abstain/coverage reporting must account for the reduced coverage.

### Strategic risks

- Pipeline stops at Phase 0.1; 0.2, 0.3, vocabulary, splits, models, abstention gate and Stage 2 are not started. `tlsh` not installed, so clustering cannot run yet.
- Severe class imbalance: 48 AsyncRAT vs 10 benign, no hard negatives.
- `OtherMalwares.db` is empty by design after Q58, yet `Data/OtherMalwares/` still receives carved JSONs. Document or clean up this "carved but not imported" split.
- `FAMILY_MAP` was the only crash-level bug found; the rest of the importer/labeler logic matches the docs.

### Verified / not tested (as reported)

- Verified by the implementation: `test_mb.py` 12/12, `test_labeler.py` PASS, `test_importer.py` PASS; carvers produce 134 / 5 / 10 JSONs per tool; DB state 180 / 48 / 10 / no `OtherMalwares.db`.
- Not tested: live MalwareBazaar calls (authorized but not run), clustering/splits/models/abstention (not implemented), carver automated tests (none).
- **Recommended next step:** resolve the hard-negative promotion question (#1) before any model work.

## Status

- 0.2 clustering is implemented: 180 samples → 45 clusters, 14 multi-member, 0 mixed-family, 0 NULL `cluster_id`.
- Batches 5 (mixed-cluster/non-.NET), 6 (Q21–Q25) and Q26–Q30 are answered below.
- Post-0.1 findings are resolved by design where noted; the label-evidence follow-up is in `Docs/DECISIONS.md` §36 and the implementation summary is at the end of this file.

## Interview questions — batch 5 (pending, 10 questions)

Context: one cluster of 63 members mixes 47 `verified` AsyncRAT + 7 XWorm + 9 `unverified`; non-.NET rows carry `rejected_non_dotnet`. All questions below have the recommended default **yes**.

### Mixed-cluster questions

1. **Find the cause first** — report whether those 63 were joined by TLSH ≤100 or by a shared config key.
2. **Family guard** — never union two samples when both have a known parser family and the families differ.
3. **Unverified bridge** — an `unverified` sample may attach to one known-family group but must not bridge two known families.
4. **Empirical check** — run the clusterer at 100, 50 and 25; report cluster count, largest cluster, family purity.
5. **Acceptance rule** — accept a threshold only if no cluster contains more than one known family; report singleton count.

### Non-.NET questions

6. **Partition boundary** — never union a .NET sample with a non-.NET sample, even if TLSH is close.
7. **Non-.NET clustering** — TLSH-only among themselves; config matching does not apply.
8. **Singleton handling** — a non-.NET sample with no TLSH match gets `cluster_id = its own sha256`.
9. **Importer check** — all 180 rows must have non-NULL `cluster_id`.
10. **Split time** — filter out `rejected_non_dotnet` rows before `GroupShuffleSplit`.

Answers will be recorded here before any 0.2 code is written.

---

## Interview results (2026-11-27)

### Q1 — TLSH threshold validation
- **Decision:** Validate empirically first. Done.
- **Result:** TLSH computed for all 180 samples. Distance distribution shows a gap between 99 and 100 (208 vs 224 pairs). Threshold 100 produces 43 clusters, 13 multi-member, 2 mixed-family. Threshold 50 produces 87 clusters, 16 multi-member, 0 mixed-family, largest 56.
- **Action:** Keep 100 as default. Add family-consistency guard. Test 50 available for future comparison.

### Q2 — Config-key matching
- **Decision:** Any shared key (mutex OR key OR hosts). Config keys are a secondary signal; all 17 config-sharing pairs already have TLSH <= 58, so config adds no new clusters beyond TLSH at threshold 100.
- **Rule:** Cluster if (TLSH <= 100) OR (share any config key). In practice, config only confirms existing TLSH clusters.

### Q3 — TLSH input
- **Decision:** Raw file bytes. TLSH designed for binary similarity.

### Q4 — Large cluster (63 members, mixed families)
- **Decision:** Keep threshold 100. Add family-consistency guard (log warning on mixed-family clusters). Test 50 empirically before changing global threshold. No automatic splitting.

### Q5 — Non-.NET samples
- **Decision:** Include in clustering, same directory (`Data/Clusters/<sha>.json`), tagged. Family-consistency guard reports mixed-family clusters including non-.NET members.

### Q6 — Family-consistency guard
- **Decision:** Log warning only. Clusterer writes cluster_id as planned. A separate validation step reports mixed-family clusters. No automatic splitting.

### Q7 — Non-.NET part
- **Decision:** Same directory, tagged. All samples in `Data/Clusters/<sha>.json`. The "separate part" is a log/report section, not a separate directory.

### Q8 — Architecture
- **Decision:** File-based, no DB access. Matches carver pattern. Reads samples by SHA-256. Writes `Data/Clusters/<sha>.json` + `.done` marker. Importer reads cluster JSONs.

### Summary of clustering rules
1. Compute TLSH hash on raw file bytes for each sample.
2. Two samples are in the same cluster if TLSH distance <= 100 OR they share any config key (mutex, key, or host).
3. Transitive closure via Union-Find (connected components).
4. `cluster_id` = lexicographically smallest SHA-256 among cluster members.
5. Singletons get `cluster_id = their own sha256`.
6. Graceful degradation: if config keys missing/empty, TLSH-only clustering.
7. Family-consistency guard: log warning if a cluster contains mixed families.
8. Non-.NET samples included, same directory, tagged.
9. Output: `Data/Clusters/<sha256>.json` with `cluster_id` field + `.done` marker.
10. Importer auto-ALTERs `DataSet.db` to add `cluster_id TEXT` column.

### Empirical threshold comparison
| Threshold | Clusters | Multi-member | In multi | Mixed-family | Largest |
|-----------|----------|--------------|----------|--------------|---------|
| 25 | 112 | 12 | 80 | 0 | 46 |
| 50 | 87 | 16 | 109 | 0 | 56 |
| 75 | 63 | 17 | 134 | 0 | 56 |
| 100 | 43 | 13 | 150 | 2 | 63 |

### Next steps
1. Install `tlsh` (cached wheel available: `python_tlsh-4.5.0`).
2. Implement `Tools/Clustering/clusterer.py`.
3. Extend `Tools/Importer/importer.py` to read cluster JSONs and add `cluster_id` column.
4. Verify: 180 rows with non-NULL cluster_id, log distinct cluster count.

---

## Interview decisions — batch 6 (Q21–Q25, yes to all)

These five were labelled Q11–Q15 when asked in chat, but Q11–Q18 already existed in earlier batches, so they are renumbered Q21–Q25 here. They are also separate from the "Interview results Q1–Q8" numbering above.

- **Q21 — family guard:** log a warning only. No suffix IDs (`<sha>__Family`); `cluster_id` stays the lexicographically smallest member SHA-256. The union-time guard is the prevention, the warning is the safety net.
- **Q22 — mixed cluster found:** continue the run, log the exact warning with member hashes, and report it in `Docs/results.md`. Do not fail the pipeline and do not auto-split the cluster.
- **Q23 — non-.NET storage:** all samples use `Data/Clusters/<sha256>.json`; `fields.is_dotnet` is the tag; one shared `.clusterer.done` marker. No `dotnet/` or `non_dotnet/` subfolders.
- **Q24 — importer read:** glob `Data/Clusters/*.json` and require exactly 180 cluster JSONs.
- **Q25 — reporting:** `Docs/results.md` has a non-.NET section with cluster count and singletons. No extra folders or files.

### Why

- **Q21/Q22:** suffixes would break the deterministic ID rule and make IDs depend on family labels, but clusters are for split leakage, not family labels. A warning plus a results entry keeps the rule intact while making violations visible.
- **Q23/Q24:** one JSON path per SHA-256 and one marker match the carver/labeler pattern; separate directories would need two globs, two markers and a more complex importer without adding safety.
- **Q25:** "separate part" means a report section, not a filesystem split — keeps the data layout simple and reproducible.

## Review decisions — Q26–Q30 (yes to all)

- **Q26 — guard fix:** in the family guard, treat `lbl_sts=verified` as family `AsyncRAT`, not as an empty family. Reason: `verified` rows carry no `sug_fam`, so the current guard lets XWorm join them.
- **Q27 — rerun:** after the guard fix, rerun clusterer + importer and report cluster count, largest cluster, and mixed-family warnings.
- **Q28 — cluster JSON:** add `is_dotnet` into `fields` of every cluster JSON (Q23 compliance).
- **Q29 — importer strictness:** make `Data/Clusters/` mandatory — require `.done` and exactly 180 JSONs; no silent skip (Q24 compliance).
- **Q30 — docs:** update the "Implementation complete" section after the rerun with real numbers.

### Why

- **Q26/Q27:** the 63-member cluster (47 verified + 7 XWorm + 9 unverified) survived because `verified` has no `sug_fam`; the guard must use `lbl_sts` too. Otherwise cluster IDs remain valid but the mixed-family warning is blind to the actual problem.
- **Q28:** `is_dotnet` is the non-.NET partition tag required by Q23; without it the JSON is not self-describing.
- **Q29:** a silent skip would leave `cluster_id` NULL and break Phase 0's checkpoint; strict failure matches every other importer check.
- **Q30:** the current doc claims one mixed warning on a singleton, which the DB does not support; it must reflect the post-fix run.

---

## Implementation complete (2026-11-27, post Q26–Q30)

### Tools/Clustering/clusterer.py
- File-based, no DB access. Reads samples by SHA-256 from `Samples/`.
- Computes TLSH hash on raw file bytes (min 256 bytes; warns if smaller).
- Reads config from `Data/Labels/<sha>.json`.
- Clusters if TLSH distance <= 100 OR shared config key (mutex, key, or host).
- Partition guards: never union .NET with non-.NET; never union samples with differing known families; bridge guard prevents merging components with differing families.
- Transitive closure via Union-Find (connected components).
- `cluster_id` = lexicographically smallest SHA-256 among members.
- Singletons get `cluster_id = their own sha256`.
- Family-consistency guard (Q26): treats `lbl_sts=verified` as family `AsyncRAT` in **both** the union-time guard and the post-run warning; family strings are lowercased before comparison. Logs a warning on mixed-family clusters.
- Cluster JSON fields (Q28): `cluster_id`, `is_dotnet`, `tlsh`, `config_keys`.
- Writes `Data/Clusters/<sha256>.json` + `Data/Clusters/.done`.

### Tools/Importer/importer.py (extended, Q29)
- Reads cluster JSONs from `Data/Clusters/` (mandatory: requires `.done` and exactly 180 JSONs).
- Auto-ALTERs `DataSet.db` to add `cluster_id TEXT` and `split TEXT` columns.
- Sets `cluster_id` on each dataset row.
- Verified: 180 rows, 0 NULL, 45 distinct clusters.

### Run results
- 180 samples clustered into 45 clusters (14 multi-member), **0 mixed-family** after the Q26 union-guard fix.
- The earlier `053fa0de7562` 63-member AsyncRAT + xworm cluster split into a 56-member AsyncRAT component and a 7-member xworm component. All 7 moved samples are `lbl_sts=review`, `sug_fam=xworm`.
- Full pipeline (labeler → clusterer → 5 carvers → importer) completes successfully.
- All synthetic tests pass (labeler, importer, downloader 12/12, live paths 6/6).

### Fresh-run bug fix (2026-11-27)

- The fresh run reproduced the mixed-family warning. Cause: the union-time guard built `families` from `sug_fam` only, so `lbl_sts=verified` rows looked family-less and could join an xworm component. The post-run warning used `family_of()` (which maps `verified` → AsyncRAT), so it reported the mix only after the merge.
- Fix: the union guard now uses the same mapping (`verified` → `asyncrat`) and lowercases family strings. Rerun: 45 clusters, 14 multi-member, 0 mixed-family.
- Fresh-run data-loss check: `samples.db` hash unchanged; 180 label JSONs byte-identical; all 15 carved directories byte-identical; `DataSet.db` 180 rows, 0 NULL `cluster_id`; `AsyncRAT.db` 48 rows; `Benign.db` 10 rows; no missing or extra samples.

### Label-evidence follow-up (2026-11-27)

- The HIGH hard-negative finding is resolved and tested on real data: independent-voter aggregator + `verified_other` routing (`Docs/DECISIONS.md` §36-38, `Docs/DESIGN.md` §4). Result: 9 XWorm `verified_other` rows.
- `OtherMalwares.db` has 9 rows; blank gold candidates are not excluded until `gold_status` is filled. `review` still stays in `DataSet.db` only. The one remaining review is a real Elastic DcRat vs rat-king VenomRAT conflict.
- Pipeline order is now `labeler -> voters -> aggregator -> clusterer -> carvers -> importer`. The clusterer reads the final label through `Tools/_label_common.load_final_label`, so `verified_other` families stay partitioned.
- After the P2.1 benign expansion: 380 rows, 210 benign, 94 clusters, 2,660 evidence rows; malware labels unchanged (58 `verified`, 9 `verified_other`, 1 `review`).
- Two proposed voters are excluded to avoid label leakage: PE/.NET metadata (Layer A features) and TLSH-to-reference (kNN feature). Config/default-value checks, YARA strings, MB metadata and DIE are safe.
- The MalwareBazaar voter is implemented and run; the live ledger has no `signature` column and empty `api_tags`, so its evidence is weak-only until a backfill.

## 45. Path B approved — frozen-data D/F (2026-11-29)

Path B approved by the user on 2026-11-29: keep the frozen 1,824-row
dataset; no new data; gate FAIL remains a measured result; D/F is
diagnostic.

- Scope stays frozen: no new downloads, labels, clusters, splits or gate
  changes; no gold fill/merge; no D2; no network or installs.
- D1-D8 and F1-F3 read only `Data/Features`, `Data/Splits`, the four DBs
  and the frozen model artifacts. Outputs: `Data/Features/diagnostics_v2.json`
  and `Docs/figures/pathb_*`.
- The frozen `diagnostics_results.json`, `phase4_results.json` and
  `baseline_results.json` were copied to `Data/Audit/backup_phase16/` before
  any new output was written; they were not modified.
- Everything produced here is diagnostic; the gate stays FAIL.
