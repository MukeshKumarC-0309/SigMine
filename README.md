# SigmaForge

**EVTX-driven Sigma rule auto-generation & validation pipeline.**

SigmaForge takes a corpus of Windows Event Log (`.evtx`) samples labeled with
MITRE ATT&CK tactics, learns the fields that separate malicious activity from a
benign baseline, **auto-generates syntactically valid Sigma rules**, and then
**validates every rule against real logs** with [Zircolite](https://github.com/wagga40/Zircolite)
— reporting true-/false-positive numbers and an ATT&CK coverage heatmap.

The design goal throughout is *deterministic, explainable detection*: every
generated rule traces back to a specific field and a plain-language reason, and
every metric is reported honestly, including the pipeline's limits.

---

## Pipeline

```
 .evtx corpus
      │
  [1] parse.py            EVTX → normalized JSON records (uniform schema)
      │
  [2] extract_signals.py  compare malicious vs. benign of the same event_id →
      │                    candidate "signal sets" (discriminating fields + why)
      │
  [3] generate_rules.py   signal set → Sigma YAML, 100% pySigma-validated
      │
  [4] validate.py         run every rule over both corpora with Zircolite →
      │                    per-rule TPR / FPR scorecard (accept / flag / discard)
      │
  [5] report.py           ATT&CK coverage heatmap + summary report + gap list
```

Each stage leaves a concrete artifact (`parsed/`, `signals/`, `rules/`,
`reports/`) so progress is demonstrable at every checkpoint. See
[`DESIGN.md`](DESIGN.md) for the full specification, phase exit criteria, and
success metrics.

## Results (current run)

| Metric | Value |
|---|---|
| EVTX samples parsed | 278 (0 errors) |
| Sigma rules generated | 146 — **100% pySigma-valid** |
| Verdicts | 141 accept · 5 flag · 0 discard |
| Self-detection TPR (Zircolite) | **96.6%** across 7 ATT&CK tactics |

The rendered coverage heatmap is [`reports/coverage_heatmap.html`](reports/coverage_heatmap.html)
and the narrative write-up (with the full gap list) is
[`reports/summary_report.md`](reports/summary_report.md).

## Honest limitations

Naming the system's limits is part of the deliverable, not an afterthought:

- **False-Positive Rate is not yet meaningful.** Discriminators are selected as
  values *absent from* the benign baseline, and FPR is currently measured
  against that **same** file — so FPR ≈ 0 by construction. A real FPR needs an
  independent benign Sysmon capture (planned).
- **Coverage is at tactic granularity.** The corpus lacks reliable per-file
  technique IDs, so rules are mapped to ATT&CK *tactics*, not techniques.
- **Scope is Sysmon Event ID 1 (process creation)** — the richest, best-covered
  event type. Security-log-only and Kerberos-dependent techniques are out of
  scope for v1.

The full eight-item gap list lives in the summary report.

## Setup

```bash
python -m venv venv
venv/Scripts/activate            # Windows;  source venv/bin/activate on POSIX
pip install -r requirements.txt
```

Phase 4 uses **Zircolite** in its own virtual environment (its Rust `evtx`
binding conflicts with `python-evtx`):

```bash
git clone https://github.com/wagga40/Zircolite.git tools/Zircolite
python -m venv tools/Zircolite/.venv
tools/Zircolite/.venv/Scripts/pip install -r tools/Zircolite/requirements.txt
```

The EVTX corpora are **not redistributed** in this repo (see *Data sources*).
Place the malicious corpus under `data/malicious/` and a benign Sysmon capture
under `data/benign/`.

## Usage

```bash
python src/parse.py           data/malicious/EVTX-ATTACK-SAMPLES --out parsed/malicious
python src/parse.py           data/benign/benign_sysmon.evtx     --out parsed/benign_sysmon.json
python src/extract_signals.py --malicious parsed/malicious --benign parsed/benign_sysmon.json --out signals
python src/generate_rules.py  --signals signals --out rules
python src/validate.py        # runs Zircolite over both corpora → reports/scorecard.*
python src/report.py          # ATT&CK coverage + summary report
```

## Repository layout

```
src/        pipeline stages (parse, extract_signals, generate_rules, validate, report)
rules/      generated Sigma YAML (one per processable sample)
signals/    Phase 2 candidate signal sets (intermediate contract with Phase 3)
reports/    scorecard, ATT&CK Navigator layer, coverage heatmap, summary report
DESIGN.md   full specification, phases, metrics, non-goals
manifest.csv  Phase 0 catalog (filename → tactic)
```

`data/`, `tools/`, `parsed/`, and the venvs are git-ignored (large, third-party,
or regenerable).

## Data sources & credits

- **Malicious corpus:** [`sbousseaden/EVTX-ATTACK-SAMPLES`](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) — labeled EVTX attack samples.
- **Benign scenarios:** self-captured idle-VM Sysmon logs and [`OTRF/Security-Datasets`](https://github.com/OTRF/Security-Datasets).
- **Rule matching:** [Zircolite](https://github.com/wagga40/Zircolite).
- **Rule modeling/validation:** [pySigma](https://github.com/SigmaHQ/pySigma) and the [Sigma](https://github.com/SigmaHQ/sigma) specification.

Please observe the upstream projects' licenses when using their data or tools.
