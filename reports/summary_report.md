# sigmine — Coverage & Validation Report

_Generated 2026-12-02 from `reports/scorecard.json`._

## Overview

- Rules generated & validated: **146** (one per malicious Sysmon EID-1 sample)
- Accepted: **141**  |  Flagged: **5**  |  Discarded: **0** (FPR untested — discard gate not applied)
- Held-out TPR: **88.1% ± 3.1%** (min 83.9%, max 91.2%) over seeds [0, 1, 2, 3, 4], rules derived from train files only. Caveat: a median rule matches at least 23% of test files, so this reflects rule breadth as much as generalization — see `reports/heldout/heldout_report.md`
- Self-detection (train, circular): 96.6% — each rule scored on the sample it was derived from
- ATT&CK tactics with ≥1 accepted rule: **7** of 7 mapped tactics present

## Coverage by tactic

| Tactic | ATT&CK ID | Rules | Accept | Flag | Self-detection (train, circular) | Mean FPR |
|---|---|--:|--:|--:|--:|--:|
| AutomatedTestingTools | — | 2 | 2 | 0 | 100% | not measured (baseline-derived) |
| Command and Control | TA0011 | 1 | 1 | 0 | 100% | not measured (baseline-derived) |
| Credential Access | TA0006 | 9 | 9 | 0 | 100% | not measured (baseline-derived) |
| Defense Evasion | TA0005 | 17 | 17 | 0 | 100% | not measured (baseline-derived) |
| Execution | TA0002 | 30 | 29 | 1 | 97% | not measured (baseline-derived) |
| Lateral Movement | TA0008 | 19 | 19 | 0 | 100% | not measured (baseline-derived) |
| Malware | — | 5 | 5 | 0 | 100% | not measured (baseline-derived) |
| Other | — | 1 | 1 | 0 | 100% | not measured (baseline-derived) |
| Persistence | TA0003 | 9 | 9 | 0 | 100% | not measured (baseline-derived) |
| Privilege Escalation | TA0004 | 52 | 48 | 4 | 92% | not measured (baseline-derived) |
| emotet | — | 1 | 1 | 0 | 100% | not measured (baseline-derived) |

## Metrics — read with the caveats below

- **self-detection (train, circular) 96.6%**: a rule detecting its own source sample under Zircolite. Circular by construction (scored on the data it was derived from); the held-out TPR above is the generalization measure.
- **FPR: not measured (baseline-derived).** The only benign data is the baseline the discriminators were chosen against, so any FPR on it is ~0 by construction and is not reported. See gap #2.

## Gap list (required deliverable)

1. **Technique-ID mapping absent.** The manifest carries tactic (folder) but no per-file technique ID (only 3/278 filenames embed a T####, none in the process-creation rule set). Coverage is therefore reported at tactic granularity, and the DESIGN.md '15–20 distinct techniques' metric cannot be claimed until technique IDs are backfilled from the upstream EVTX-ATTACK-SAMPLES documentation.
2. **False-Positive Rate: not measured (baseline-derived).** Signals are selected as values absent from `benign_sysmon.evtx`, so FPR on that file is ~0 by construction and is not reported. A real FPR needs an INDEPENDENT benign Sysmon EID-1 capture (`validate.py --benign-independent DIR`); none is currently available (the benign Security log is 4624/4672 only; the Security-Datasets clone holds attack scenarios, not idle baselines). Until then the <5% discard gate is untested, not passed.
3. **130 malicious files have no Sysmon EID-1 (process creation)** and are outside the v1 scope, which targets process-creation. Techniques visible only in other event types (4688, 4698/4699, 5140/5145, registry-only, network-only) are not yet covered.
4. **Kerberos-dependent techniques (Security 4768/4769) are structurally out of scope** for a standalone VM with no domain controller and are excluded from coverage claims entirely, by design.
5. **5 rules are 'flagged' (self-detection not uniquely attributed).** Their discriminators are generic (e.g. `\cmd.exe`, common parent→child pairs) and produce detection SQL identical to sibling rules; Zircolite dedups identical queries and credits the hit to one representative rule id. The events are detected — just not under the rule's own id. Signal: low-confidence generic signals don't earn unique attribution.
6. **Benign baseline is small (114 Sysmon EID-1 records).** Novel-image / novel-parent-child discriminators are sensitive to this; some are 'novel' only because the idle-VM capture is narrow, not because they are inherently malicious. A broader benign capture would tighten this.
7. **Environment: Windows Defender quarantines parsed attack-sample artifacts** unless the repository folder is AV-excluded (see README). Batch steps skip-and-report so a quarantine never silently drops data.
8. **Deferred reuse.** The IOC-enrichment tool's ATT&CK-mapping code is a planned reuse at the technique-backfill milestone (technique-level mapping), not for the current tactic-level emitter.
