# EVTX-to-Sigma Auto-Generation & Validation Pipeline

## Project Identity

**Name:** (working title) `sigmagen` — EVTX-driven Sigma rule auto-generation and validation pipeline
**Portfolio slot:** Third DFIR/detection-engineering project — replaces the earlier Volatility3/YARA memory-forensics approach (blocked on labeled memory-image sourcing; pivoted to EVTX logs, which have mature, pre-labeled public corpora).
**Target audience for this project:** SOC/DFIR and Detection Engineering internship interviewers. This is a detection-engineering-flavored portfolio piece, not a research project — every phase should produce something explainable in an interview, including its limitations.
**Reuses from other portfolio projects:** ATT&CK-mapping logic from the IOC enrichment tool (Phase 5).

## Core Concept

Given a corpus of Windows Event Log (EVTX) samples individually labeled with MITRE ATT&CK technique IDs, and a separate corpus of benign/idle EVTX logs, automatically:
1. Extract the fields that discriminate malicious activity from benign activity for each technique.
2. Generate syntactically valid Sigma detection rules from those discriminating fields.
3. Validate each generated rule against both corpora to measure true-positive and false-positive rates.
4. Report results as an ATT&CK coverage heatmap with an explicit list of gaps.

**The novelty is Phase 2 (signal extraction) and Phase 3 (rule generation).** Phases 1, 4, and 5 lean on existing, maintained tools by design — this keeps project risk concentrated in the part that's actually new, not in reimplementing a Sigma engine or an EVTX parser.

## Non-Goals (v1)

- No live log ingestion / real-time detection — batch processing of static EVTX files only.
- No ML/statistical classifier for signal extraction — field-match/rule-based logic only, so output maps cleanly to Sigma's structure and stays explainable.
- No custom Sigma rule *execution* engine — Zircolite is used for matching (see Phase 4 rationale).
- No Sysmon config deployment automation — Phase 6 (if reached) only produces recommendations, not live config changes.

## Data Sources (locked in Phase 0 — do not proceed past Phase 0 until both are confirmed usable)

| Corpus | Source | Role |
|---|---|---|
| Labeled malicious | `sbousseaden/EVTX-ATTACK-SAMPLES` (GitHub) | Ground truth, pre-mapped to ATT&CK technique IDs |
| Labeled benign | Self-captured idle-VM Sysmon/Security logs, or `OTRF/Security-Datasets` (Mordor project) benign scenarios | Negative class for FPR measurement |

## Success Metrics (defined up front — do not set these ad hoc after seeing results)

- **False Positive Rate (FPR) acceptance threshold: < 5%** per rule against the benign corpus. Rules exceeding this are flagged/discarded in Phase 4, not silently kept.
- **True Positive Rate (TPR) target: > 70%** per technique family (some techniques will legitimately be harder to fingerprint from logs alone — report actual numbers, don't hide misses).
- **Coverage target:** working, validated rules for at least 15-20 distinct ATT&CK techniques by end of Phase 5.
- **Every generated rule must pass `pySigma` schema validation** before being counted as "generated" — malformed YAML doesn't count toward coverage numbers.

---

## Phase 0 — Data Foundation

**Goal:** Confirm both corpora are actually usable before writing any pipeline code.

**Tasks:**
- [ ] Clone `EVTX-ATTACK-SAMPLES`; build a manifest (filename → tactic → technique ID) from its documented mapping.
- [ ] Source benign baseline (self-capture idle VM logs over ~24h of normal use, and/or pull relevant benign scenarios from `Security-Datasets`).
- [ ] Manually inspect 5-10 files from each corpus — confirm they parse, and that fields needed downstream (process, parent process, command line, event ID, timestamp) are actually present.
- [ ] Write a short data-quality note: sample counts per technique, any techniques with too few samples to be usable, any corpus gaps.

**Exit criteria:** manifest complete, both corpora spot-checked and confirmed parseable, data-quality note written. Do not start Phase 1 until this is done — this phase exists specifically because the prior project's data problem was discovered too late.

---

## Phase 1 — EVTX Parsing & Normalization

**Goal:** Turn raw `.evtx` files into structured, uniform records.

**Tasks:**
- [ ] Build EVTX → JSON parser (`python-evtx` or `evtx` Rust crate with Python bindings).
- [ ] Define one normalized schema across event types (Sysmon 1/3/7/11/13, Security 4688/4624/4698/4699 at minimum): `timestamp, event_id, process, parent_process, command_line, user, target, raw_fields`.
- [ ] CLI: `sigmagen parse <file.evtx> --out records.json`

**Exit criteria:** every file in the Phase 0 manifest parses without error into the normalized schema; spot-check output against 3-4 files by hand.

**Reasoning:** this is the equivalent of the extraction stage that silently corrupted downstream work in the previous project's design. Errors introduced here propagate invisibly through every later phase — treat it as boring, load-bearing infrastructure, not a phase to rush.

---

## Phase 2 — Technique Signature Extraction

**Goal:** For each labeled malicious sample, extract fields that discriminate it from benign activity of the same event type.

**Tasks:**
- [ ] For each technique-labeled file, compare its normalized records against benign records of the *same event_id* (don't cross-compare unrelated event types).
- [ ] Extract candidate discriminating signals: rare parent-child process pairs, command-line pattern flags (length, encoding, suspicious substrings), field values absent from the benign set, event-ID sequences within a time window (e.g. 4698→4699 scheduled task pattern).
- [ ] Output one "candidate signal set" per technique, in a format that maps directly to Sigma's `selection`/`condition` structure.

**Exit criteria:** candidate signal sets produced for every technique with sufficient samples (per Phase 0's data-quality note); each set includes the specific field/value pairs and a plain-language justification for why they discriminate.

**Reasoning:** this is the actual novel contribution of the project — deliberately rule-based rather than ML-based, both because Sigma is field-match logic and because a rule-based output is far more defensible in an interview ("here's the field I flagged and why") than a black-box classifier's output.

---

## Phase 3 — Sigma Rule Auto-Generation

**Goal:** Convert Phase 2 signal sets into syntactically valid Sigma rules.

**Tasks:**
- [ ] Template engine: signal set → Sigma YAML (`title`, `logsource`, `detection.selection`, `detection.condition`, `tags: [attack.txxxx]`).
- [ ] Validate every generated rule with `pySigma` before accepting it into the output set.
- [ ] CLI: `sigmagen generate --signals <phase2_output> --out rules/`

**Exit criteria:** one `.yml` file per processable technique, 100% passing `pySigma` validation (invalid rules are a Phase 3 bug, not a Phase 4 concern).

**Reasoning:** kept decoupled from Phase 2 so a Sigma spec quirk or format change doesn't force revisiting the signal-extraction logic — each half is independently testable.

---

## Phase 4 — Validation Harness

**Goal:** Prove generated rules actually work, with numbers.

**Tasks:**
- [ ] Run every generated rule against both corpora using **Zircolite** (do not hand-roll a Sigma condition evaluator — AND/OR/NOT/wildcard/field-modifier logic is its own project and orthogonal to this one's actual contribution).
- [ ] Malicious corpus → record hit/miss per rule (TPR).
- [ ] Benign corpus → record false hits per rule (FPR).
- [ ] Produce a scorecard: `technique_id, rule_file, TPR, FPR, verdict (accept/flag/discard)` based on the thresholds defined above.

**Exit criteria:** scorecard complete for every generated rule; rules exceeding the 5% FPR threshold explicitly marked discarded, not silently included in Phase 5 output.

**Reasoning:** this is the "and validate" half that makes the project a pipeline instead of a generator — and offloading execution to a maintained tool keeps project risk where it belongs (rule generation), not in reimplementing a correct rule-matching engine under time pressure.

---

## Phase 5 — ATT&CK Coverage Mapping & Reporting

**Goal:** Turn the validated scorecard into the portfolio-facing deliverable.

**Tasks:**
- [ ] Aggregate accepted rules into an ATT&CK Navigator-compatible JSON heatmap.
- [ ] Reuse the ATT&CK-mapping code from the IOC enrichment tool rather than rewriting it.
- [ ] Write a summary report: techniques covered, average TPR/FPR, explicit list of techniques the pipeline could *not* generate an acceptable rule for, and why (insufficient samples, fields too similar to benign, etc).

**Exit criteria:** heatmap renders, summary report written including the gap list. The gap list is a required deliverable, not optional polish — being able to name your system's limits is worth more in an interview than pretending it has none.

---

## Phase 6 — Stretch (cut first if time is short)

**Goal:** Translate Phase 5's coverage gaps into concrete Sysmon logging-config recommendations (which event IDs/filters would need enabling to close them).

Explicitly optional. Phases 0-5 alone constitute a complete, defensible project.

---

## Tech Stack

- **Language:** Python 3.11+
- **EVTX parsing:** `python-evtx` (or `evtx` Rust crate via `pyo3` bindings if performance matters)
- **Sigma generation/validation:** `pySigma`
- **Rule execution/matching:** Zircolite (external tool, invoked as subprocess or library)
- **Output format:** YAML (rules), JSON (manifest, scorecard, ATT&CK heatmap)

## Repo Structure

```
sigmagen/
├── README.md
├── DESIGN.md
├── data/
│   ├── malicious/          # EVTX-ATTACK-SAMPLES clone
│   ├── benign/              # self-captured + Security-Datasets
│   └── manifest.json        # Phase 0 output
├── src/
│   ├── parse.py              # Phase 1
│   ├── extract_signals.py    # Phase 2
│   ├── generate_rules.py     # Phase 3
│   ├── validate.py           # Phase 4 (Zircolite wrapper)
│   └── report.py             # Phase 5
├── rules/                    # generated Sigma YAML
├── reports/                  # scorecards, heatmap, gap list
└── tests/
```

## Development Notes

- Work phase by phase, in order. Do not start a phase's implementation until the previous phase's exit criteria are met.
- Phase 0 is a hard gate — if the data-quality note surfaces insufficient samples for most techniques, stop and flag it before writing any parsing code.
- Keep Phase 2 and Phase 3 decoupled as separate modules with a clear intermediate format between them (a serializable "signal set"), even though they'll usually run back-to-back.
- Don't build a custom Sigma matcher under any circumstances — always shell out to or import Zircolite for Phase 4.
- Every phase should leave behind a concrete artifact (manifest, normalized records, signal sets, rule files, scorecard, report) — not just code, so progress is demonstrable at each checkpoint.
