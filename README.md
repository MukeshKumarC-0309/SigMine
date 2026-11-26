# SigmaForge

Generates Sigma rules automatically from labeled EVTX attack samples and validates them with Zircolite, rather than relying on hand-written rules.

Each rule is derived from one Windows Event Log (`.evtx`) attack sample by
comparing its Sysmon process-creation events against a benign baseline. Every
selection in a rule traces back to a specific field and a plain-language
reason. Rules are then run with [Zircolite](https://github.com/wagga40/Zircolite)
over attack samples they were **not** derived from, to measure held-out
detection.

> Not to be confused with other projects of the same name: this one does not
> help you hand-author or convert Sigma rules; it generates them from labeled
> logs and scores them.

---

## Scope

- **Sysmon Event ID 1 (process creation) only.** 148 of the 278 corpus files
  contain EID 1; the other 130 cannot be detected by these rules by design.
- **Tactic-level coverage only.** The corpus is organized by ATT&CK tactic
  folder and lacks reliable per-file technique IDs, so coverage is reported per
  tactic, not per technique.
- Batch processing of static EVTX files; rule-based (no ML) signal extraction.

## Results

Corpus: 278 EVTX samples (0 parse errors) → 146 rules. All generated rules pass
pySigma syntax validation (this does not measure detection quality).

| Metric | Value | Caveat |
|---|---|---|
| **Held-out TPR** (test files with ≥1 Sysmon EID-1) | **88.1% ± 3.1%** (min 83.9%, max 91.2%) over 5 seeds | Rules are derived from 80% of the files and run on the unseen 20%; a test file counts as detected if *any* train-derived rule matches it. A median rule matches at least 23% of test files, so this reflects rule breadth as much as generalization, and no FPR backs it (next rows). |
| Held-out TPR (all test files) | 49.6% ± 4.8% (min 44.4%, max 57.4%) | Includes test files with no Sysmon EID-1, which these rules cannot detect. |
| Self-detection (train, circular) | 96.6% | Each rule scored on the very sample it was derived from. Shows the generator and matcher agree; not a generalization measure. |
| False-positive rate | **not measured (baseline-derived)** | The only benign data is the baseline the discriminators were chosen against, so FPR on it is ~0 by construction and is not reported. |
| Verdicts | 141 accept · 5 flag · 0 discard | The 5% FPR discard gate is **untested, not passed**: without a measured FPR no rule can be discarded. |

Held-out TPR by tactic folder (pooled over seeds): Execution 94%, Lateral
Movement 94%, Privilege Escalation 91%, Defense Evasion 81%, Credential Access
73%, Persistence 64%. Per-seed numbers are in
[`reports/heldout/heldout_report.md`](reports/heldout/heldout_report.md); the
tactic coverage page is [`reports/coverage_heatmap.html`](reports/coverage_heatmap.html)
and the full gap list is in [`reports/summary_report.md`](reports/summary_report.md).

## Limitations

- **No real false-positive rate yet.** It needs an independent benign Sysmon
  capture (`--benign-independent DIR`, see below). Until then, treat every rule
  as untested for noise.
- **Rules are broad.** The benign baseline is a single ~35-minute capture (114
  process-creation events), so common binaries such as `cmd.exe` or
  `powershell.exe` can count as "never seen in benign" and end up as
  discriminators. This inflates held-out TPR and would show up as false
  positives on real hosts.
- **Small test sets.** Each seed tests on 28–34 in-scope files, so a single
  file moves the rate by ~3 points; read the spread, not just the mean.
- **5 flagged rules** have discriminators identical to sibling rules; Zircolite
  runs identical queries once and credits one rule id, so the events are
  detected but not under the flagged rule's own id.

## Pipeline

```
 .evtx corpus
      │
  [1] parse.py            EVTX → normalized JSON records (uniform schema)
      │
  [2] extract_signals.py  compare malicious vs. benign of the same event_id →
      │                    candidate "signal sets" (discriminating fields + why)
      │
  [3] generate_rules.py   signal set → Sigma YAML, checked with pySigma (syntax)
      │
  [4] validate.py         run every rule with Zircolite → per-rule scorecard
      │
  [5] report.py           tactic coverage, ATT&CK Navigator layer, gap list

  heldout.py              split.py (train/test by file) → [2][3] on train only
                          → Zircolite on test only, repeated over seeds
```

See [`DESIGN.md`](DESIGN.md) for the original specification and phase exit
criteria.

## Reproducing results

### 1. Environment

Tested with Python 3.14.2 on Windows 11 (pySigma 1.5.0, python-evtx 0.8.1).

```bash
python -m venv venv
venv/Scripts/activate            # Windows;  source venv/bin/activate on POSIX
pip install -r requirements.txt
```

Zircolite runs in its **own** virtual environment, because its Rust `evtx`
binding conflicts with `python-evtx`. Results above used commit `93d483c`
(v3.8.1):

```bash
git clone https://github.com/wagga40/Zircolite.git tools/Zircolite
git -C tools/Zircolite checkout 93d483c09ece603416e57decda5977371ec91fc7
python -m venv tools/Zircolite/.venv
tools/Zircolite/.venv/Scripts/pip install -r tools/Zircolite/requirements.txt
```

### 2. Data (not redistributed)

**Malicious corpus:** [`sbousseaden/EVTX-ATTACK-SAMPLES`](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
commit `4ceed2f` (2023-01-24), 278 `.evtx` files.

```bash
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git data/malicious/EVTX-ATTACK-SAMPLES
git -C data/malicious/EVTX-ATTACK-SAMPLES checkout 4ceed2f4706daf601c212a8f91c113dd85349a2c
python build_manifest.py         # -> manifest.csv (file -> tactic folder)
```

**Benign baseline:** one self-captured Sysmon log from an idle Windows VM,
exported as `data/benign/benign_sysmon.evtx`: about 35 minutes
(2026-09-13 05:23–05:57 UTC), 552 events, 114 of them EID 1. SHA-256
`66b8417075e76d1ca1690baff2e8a6f04bf331413b58dac994eab40d3f0054d9`. It is not
published, so to reproduce, capture your own idle-host Sysmon log; exact
numbers will differ with a different baseline.

**Windows Defender** quarantines some parsed attack-sample JSON. Exclude the
repository folder first (admin PowerShell):
`Add-MpPreference -ExclusionPath '<path to this repo>'`.

### 3. Run

```bash
python src/parse.py           data/malicious/EVTX-ATTACK-SAMPLES --out parsed/malicious
python src/parse.py           data/benign/benign_sysmon.evtx     --out parsed/benign_sysmon.json
python src/extract_signals.py --malicious parsed/malicious --benign parsed/benign_sysmon.json --out signals
python src/generate_rules.py  --signals signals --out rules
python src/validate.py        # Zircolite over the malicious corpus -> reports/scorecard.*
python src/heldout.py --seeds 0 1 2 3 4 --test-ratio 0.2   # -> reports/heldout/
python src/report.py          # tactic coverage + summary report
python -m unittest discover -s tests -v                    # leakage + FPR-reporting tests
```

Held-out results above use **seeds 0, 1, 2, 3, 4** and an **80/20** split by
file, stratified by tactic folder; byte-identical samples (the corpus has one
duplicate) are kept on the same side. The exact splits are committed in
`reports/heldout/splits/`.

To measure a real false-positive rate, pass a directory of benign Sysmon EVTX
that was **not** used to build the baseline. Files identical to the baseline or
to any malicious sample are refused:

```bash
python src/validate.py --benign-independent data/benign_independent
python src/heldout.py  --benign-independent data/benign_independent
```

## Repository layout

```
src/            pipeline stages, split.py (train/test) and heldout.py (multi-seed evaluation)
tests/          leakage tests for the split, FPR-reporting tests
rules/          generated Sigma YAML (one per processable sample, full corpus)
signals/        Phase 2 candidate signal sets (intermediate contract with Phase 3)
reports/        scorecard, held-out results, Navigator layer, coverage page, summary
DESIGN.md       original specification, phases, metrics, non-goals
manifest.csv    corpus catalog (file -> tactic folder)
```

`data/`, `tools/`, `parsed/`, and the virtual environments are git-ignored.

## Credits

- **Malicious corpus:** [`sbousseaden/EVTX-ATTACK-SAMPLES`](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).
- **Rule matching:** [Zircolite](https://github.com/wagga40/Zircolite).
- **Rule modeling/validation:** [pySigma](https://github.com/SigmaHQ/pySigma) and the [Sigma](https://github.com/SigmaHQ/sigma) specification.

Please observe the upstream projects' licenses when using their data or tools.
