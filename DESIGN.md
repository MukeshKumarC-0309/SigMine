# SigMine design

SigMine takes recorded Windows attacks, finds what sets them apart from a normal
machine, and writes those differences as Sigma rules. This document covers the
scope, the design of each stage, the targets set at the start, and how the
result compares with them.

## Background

The first idea was to generate YARA rules from memory images with Volatility3.
Labeled memory images were too hard to find, so the project moved to Windows
event logs, where a labeled public collection already exists.

## Scope

In scope:

- Batch processing of saved `.evtx` files.
- Rules built from Sysmon Event ID 1 (process creation).
- Coverage reported per ATT&CK tactic.

Out of scope:

- Live log collection or real-time detection.
- Machine learning. Sigma rules are field matches, and an analyst should be able
  to check which field was used and why.
- A custom Sigma matching engine. Zircolite does the matching.
- Deploying Sysmon configurations.

## Data

| Set | Source | Used for |
|---|---|---|
| Attack samples | `sbousseaden/EVTX-ATTACK-SAMPLES`, 278 files sorted by tactic folder | Deriving and testing rules |
| Benign baseline | One Sysmon capture from an idle Windows VM, about 35 minutes | Deciding what counts as normal |

The baseline is used to choose the signals, so it cannot also be used to measure
false positives. That needs a second, independent capture.

## Stages

Each stage writes its output to disk, so it can be inspected and rerun on its own.

### 1. Parsing (`parse.py`)

Converts every `.evtx` file to JSON records with the same fields: `timestamp`,
`event_id`, `process`, `parent_process`, `command_line`, `user`, `target` and
`raw_fields`. Sysmon and Security events name the same things differently, and
this is where those names are unified. Damaged records are skipped and counted,
because a silent parsing error would affect every later stage.

### 2. Signal extraction (`extract_signals.py`)

Compares each attack sample with baseline events of the same event ID and keeps:

- parent and child process pairs never seen in the baseline
- programs never seen in the baseline
- suspicious command-line patterns that never match in the baseline

Every signal is stored with a plain-language reason.

### 3. Rule generation (`generate_rules.py`)

Turns each set of signals into one Sigma rule and checks it with pySigma. This is
separate from extraction, so a change in the Sigma format does not touch the
comparison logic.

### 4. Validation (`validate.py`)

Runs all rules over the attack samples with Zircolite and gives each rule a
verdict:

- **discard:** the measured false-positive rate is 5% or higher
- **accept:** the rule detects its own source sample
- **flag:** anything else

Without an independent benign set the false-positive rate is reported as not
measured, and no rule can be discarded.

### 5. Reporting (`report.py`)

Summarizes the scorecard per tactic, writes an ATT&CK Navigator layer, and lists
the known gaps.

### Held-out evaluation (`split.py`, `heldout.py`)

A rule that finds the sample it was built from proves little. The held-out test
builds rules from 80% of the files and scores them on the other 20%, over five
seeds. Identical files are kept on the same side of the split.

## Targets and results

| Target set at the start | Result |
|---|---|
| Every rule passes pySigma validation | Met: 146 of 146 |
| Detection rate above 70% per technique family | Measured per tactic folder, because technique IDs are missing. Main tactics range from 64% (Persistence) to 94% on held-out files, 88.1% ± 3.1% overall |
| False-positive rate below 5% per rule | Not measured: no independent benign capture yet |
| 15-20 distinct ATT&CK techniques | Not met: the samples have no reliable technique IDs, so coverage is per tactic |
| About 24 hours of benign activity | Not met: the baseline is about 35 minutes, which makes the rules broad |

## Not built yet

- Signals from sequences of events, such as a scheduled task created and then
  deleted (4698 followed by 4699).
- Rules from event types other than process creation.
- Technique-level mapping, reusing code from my IOC enrichment tool.
- Sysmon configuration advice based on the coverage gaps.
