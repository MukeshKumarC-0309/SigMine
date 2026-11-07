# Held-out evaluation

_Generated 2026-11-07. Seeds [0, 1, 2, 3, 4], test ratio 0.2, split by file (byte-identical files grouped), stratified by tactic folder._

| Metric | Value | Caveat |
|---|---|---|
| Held-out TPR (in-scope test files) | **88.1%** ± 3.1% (min 83.9%, max 91.2%) | Test file counts as detected if ANY train-derived rule matches it. A median rule matches at least 23% of test files, so this reflects rule breadth as much as generalization. No meaningful FPR accompanies it. |
| Held-out TPR (all test files) | 49.6% ± 4.8% (min 44.4%, max 57.4%) | Includes test files with no Sysmon EID-1, which v1 rules cannot detect by design. |
| self-detection (train, circular) | 96.6% | Each rule scored on the sample it was derived from; not a generalization measure. |
| FPR | not measured (baseline-derived) | No independent benign capture; FPR on the Phase 2 baseline is ~0 by construction and is not reported. |

## Per seed

| Seed | Train | Test | In-scope test | Rules (train) | Detected | Held-out TPR | Median test files / rule |
|--:|--:|--:|--:|--:|--:|--:|--:|
| 0 | 224 | 54 | 29 | 117 | 26 | 89.7% | 10 |
| 1 | 223 | 55 | 34 | 112 | 31 | 91.2% | 17 |
| 2 | 224 | 54 | 31 | 115 | 26 | 83.9% | 16 |
| 3 | 224 | 54 | 30 | 118 | 27 | 90.0% | 7 |
| 4 | 223 | 55 | 28 | 118 | 24 | 85.7% | 12.5 |

## Held-out TPR by tactic folder (pooled over seeds)

| Folder | In-scope test files | Detected | TPR |
|---|--:|--:|--:|
| AutomatedTestingTools | 4 | 4 | 100% |
| Credential Access | 11 | 8 | 73% |
| Defense Evasion | 16 | 13 | 81% |
| Execution | 32 | 30 | 94% |
| Lateral Movement | 17 | 16 | 94% |
| Malware | 5 | 5 | 100% |
| Persistence | 11 | 7 | 64% |
| Privilege Escalation | 56 | 51 | 91% |

_Rule-breadth figures are lower bounds: Zircolite runs identical detection queries once and credits the match to one rule id._
