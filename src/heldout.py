"""Held-out evaluation — train on some EVTX files, score on files never seen.

The standard pipeline reports self-detection: each rule is scored on the very
sample it was derived from, which is circular. This driver measures held-out
TPR instead, repeated over several seeds:

  for each seed:
    1. split.py          file-level, stratified, duplicate-grouped 80/20 split
    2. extract_signals   on the TRAIN files only (test files are never read)
    3. generate_rules    from those train signal sets (logic unchanged)
    4. Zircolite         runs the train-derived rules over the TEST files only
    5. held-out TPR      = in-scope test files matched by >=1 train-derived rule
                           / in-scope test files
       (in-scope = the file has >=1 Sysmon EID-1 record, the v1 rule scope;
        the rate over ALL test files is reported alongside)

Also reported per seed: the median number of test files a single rule matches.
A high held-out TPR from rules that each match a large share of the corpus says
more about rule breadth than about generalization; the two numbers belong
together.

Outputs (reports/heldout/): heldout_summary.json, heldout_by_seed.csv,
heldout_report.md, splits/split_seed<N>.json.

CLI:
    python src/heldout.py --seeds 0 1 2 3 4 --test-ratio 0.2
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import json
import os
import shutil
import statistics
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import extract_signals  # noqa: E402
import generate_rules  # noqa: E402
import split as splitmod  # noqa: E402
import validate  # noqa: E402

SELF_LABEL = "self-detection (train, circular)"


def _parse_index(parsed_dir: str) -> dict[str, dict[str, Any]]:
    """Source EVTX path -> Phase 1 parse summary entry."""
    with open(os.path.join(parsed_dir, "parse_summary.json"), encoding="utf-8") as fh:
        files = json.load(fh)["files"]
    return {splitmod.norm_path(f["path"]): f for f in files}


def _stage_test_evtx(test: list[dict[str, str]], dest: str) -> None:
    """Copy test EVTX into an isolated dir so Zircolite sees ONLY test files."""
    if os.path.exists(dest):
        shutil.rmtree(dest)
    for f in test:
        sub = os.path.join(dest, f["folder"] or "_root")
        os.makedirs(sub, exist_ok=True)
        shutil.copy2(f["path"], os.path.join(sub, f["filename"]))


def _spread(values: list[float]) -> dict[str, float]:
    return {
        "mean": round(statistics.mean(values), 4),
        "std": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def run_seed(files: list[dict[str, str]], seed: int, test_ratio: float, *,
             parsed_dir: str, benign_parsed: str, manifest: str,
             out_dir: str, work_dir: str,
             benign_independent: str | None = None,
             fpr_excluded: list[str] | None = None) -> dict[str, Any]:
    split = splitmod.make_split(files, seed, test_ratio)
    splitmod.check_disjoint(split)
    split_file = splitmod.write_split(split, os.path.join(out_dir, "splits"))

    pidx = _parse_index(parsed_dir)
    test_names = {os.path.basename(pidx[f["path"]]["out"]) for f in split["test"]}
    train_names = extract_signals.train_parsed_names(split_file, parsed_dir)
    if train_names & test_names:  # defence in depth; split.check_disjoint covers it
        raise AssertionError(f"train/test parsed overlap: {train_names & test_names}")

    seed_work = os.path.join(work_dir, f"seed{seed}")
    sig_dir = os.path.join(seed_work, "signals")
    rules_dir = os.path.join(seed_work, "rules")
    for d in (sig_dir, rules_dir):
        if os.path.exists(d):
            shutil.rmtree(d)

    ext = extract_signals.run(parsed_dir, benign_parsed, sig_dir, manifest,
                              include=train_names)
    test_filenames = {f["filename"] for f in split["test"]}
    leaked = {s["sample"] for s in ext["samples"]} & test_filenames
    if leaked:  # verified on the extractor's own output, not just its input
        raise AssertionError(f"seed {seed}: test files reached extraction: {leaked}")
    gen = generate_rules.run(sig_dir, rules_dir)
    if gen["validation_failures"]:
        raise SystemExit(f"seed {seed}: {gen['validation_failures']} invalid rules")

    test_dir = os.path.join(seed_work, "test_evtx")
    _stage_test_evtx(split["test"], test_dir)
    det = validate.run_zircolite(test_dir, rules_dir,
                                 os.path.join(seed_work, "test_detections.json"),
                                 os.path.join(seed_work, "zircolite"))
    idx = validate.index_detections(det)
    matched: set[str] = set().union(*(v["files"] for v in idx.values())) if idx else set()

    # Score each distinct sample once: byte-identical copies are one sample.
    distinct: dict[str, dict[str, str]] = {}
    for f in split["test"]:  # prefer the copy filed under a real tactic folder
        if f["folder"] != splitmod._ROOT_FOLDER or f["sha256"] not in distinct:
            distinct[f["sha256"]] = f
    test_files = list(distinct.values())
    in_scope = [f for f in test_files
                if int(pidx[f["path"]]["by_event_id"].get("1", 0)) > 0]
    hit_all = [f for f in test_files if f["filename"] in matched]
    hit_scope = [f for f in in_scope if f["filename"] in matched]

    test_basenames = {f["filename"] for f in test_files}
    per_rule = [len(idx.get(r["rule_id"], {"files": set()})["files"] & test_basenames)
                for r in gen["rules"]]

    fpr_ruleset: Any = validate.FPR_NOT_MEASURED
    fpr_mean_rule: Any = validate.FPR_NOT_MEASURED
    if benign_independent:
        fpr = validate.measure_fpr(rules_dir, benign_independent,
                                   os.path.join(seed_work, "zircolite_benign"),
                                   excluded=fpr_excluded or [])
        fpr_ruleset = fpr["ruleset_FPR"]
        per = [len(fpr["per_rule"].get(r["rule_id"], {"event_keys": set()})["event_keys"])
               / fpr["eid1_total"] for r in gen["rules"]]
        fpr_mean_rule = round(statistics.mean(per), 4) if per else 0.0

    by_tactic: dict[str, dict[str, int]] = {}
    for f in in_scope:
        d = by_tactic.setdefault(f["folder"], {"in_scope": 0, "detected": 0})
        d["in_scope"] += 1
        d["detected"] += f["filename"] in matched

    return {
        "seed": seed,
        "split_file": split_file.replace("\\", "/"),
        "train_files": len(split["train"]),
        "test_files": len(split["test"]),
        "test_distinct": len(test_files),
        "test_in_scope": len(in_scope),
        "train_signal_sets_usable": ext["usable_signal_sets"],
        "rules_from_train": gen["rules_generated"],
        "test_detected_in_scope": len(hit_scope),
        "test_detected_all": len(hit_all),
        "heldout_TPR_in_scope": round(len(hit_scope) / len(in_scope), 4) if in_scope else 0.0,
        "heldout_TPR_all_test": round(len(hit_all) / len(test_files), 4) if test_files else 0.0,
        "median_test_files_matched_per_rule": statistics.median(per_rule) if per_rule else 0,
        "median_share_of_test_files_per_rule": (
            round(statistics.median(per_rule) / len(test_files), 4)
            if per_rule and test_files else 0.0),
        "FPR_ruleset": fpr_ruleset,
        "FPR_mean_per_rule": fpr_mean_rule,
        "missed_in_scope": sorted(f["path"] for f in in_scope if f["filename"] not in matched),
        "by_tactic": dict(sorted(by_tactic.items())),
    }


def _self_detection(scorecard_path: str) -> float | None:
    if not os.path.exists(scorecard_path):
        return None
    with open(scorecard_path, encoding="utf-8") as fh:
        return json.load(fh)["summary"]["self_TPR_overall"]


def _report_md(summary: dict[str, Any]) -> str:
    a, seeds = summary["aggregate"], summary["seeds"]
    t, s = a["heldout_TPR_in_scope"], a["heldout_TPR_all_test"]
    m = a["median_share_of_test_files_per_rule"]
    self_tpr = summary["self_detection_train_circular"]
    L = [
        "# Held-out evaluation",
        "",
        f"_Generated {summary['generated']}. Seeds {summary['seeds_used']}, "
        f"test ratio {summary['test_ratio']}, split by file (byte-identical files "
        "grouped), stratified by tactic folder._",
        "",
        "| Metric | Value | Caveat |",
        "|---|---|---|",
        f"| Held-out TPR (in-scope test files) | **{t['mean']:.1%}** "
        f"± {t['std']:.1%} (min {t['min']:.1%}, max {t['max']:.1%}) | "
        "Test file counts as detected if ANY train-derived rule matches it. "
        f"A median rule matches at least {m['mean']:.0%} of test files, so this "
        "reflects rule breadth as much as generalization. No meaningful FPR "
        "accompanies it. |",
        f"| Held-out TPR (all test files) | {s['mean']:.1%} ± {s['std']:.1%} "
        f"(min {s['min']:.1%}, max {s['max']:.1%}) | Includes test files with no "
        "Sysmon EID-1, which v1 rules cannot detect by design. |",
    ]
    if self_tpr is not None:
        L.append(f"| {SELF_LABEL} | {self_tpr:.1%} | Each rule scored on the sample "
                 "it was derived from; not a generalization measure. |")
    f = a.get("FPR_ruleset")
    if isinstance(f, dict):
        L.append(f"| FPR (whole train ruleset) | {f['mean']:.2%} ± {f['std']:.2%} "
                 f"(min {f['min']:.2%}, max {f['max']:.2%}) | Measured on "
                 f"{summary['fpr_source']}, not on the Phase 2 baseline. |")
    else:
        L.append(f"| FPR | {validate.FPR_NOT_MEASURED} | No independent benign "
                 "capture; FPR on the Phase 2 baseline is ~0 by construction and "
                 "is not reported. |")
    L += [
        "",
        "## Per seed",
        "",
        "| Seed | Train | Test | In-scope test | Rules (train) | Detected | "
        "Held-out TPR | Median test files / rule |",
        "|--:|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for r in seeds:
        L.append(f"| {r['seed']} | {r['train_files']} | {r['test_files']} | "
                 f"{r['test_in_scope']} | {r['rules_from_train']} | "
                 f"{r['test_detected_in_scope']} | {r['heldout_TPR_in_scope']:.1%} | "
                 f"{r['median_test_files_matched_per_rule']:g} |")
    L += ["", "## Held-out TPR by tactic folder (pooled over seeds)", "",
          "| Folder | In-scope test files | Detected | TPR |", "|---|--:|--:|--:|"]
    for folder, d in summary["by_tactic_pooled"].items():
        L.append(f"| {folder} | {d['in_scope']} | {d['detected']} | "
                 f"{d['detected'] / d['in_scope']:.0%} |")
    L += ["", "_Rule-breadth figures are lower bounds: Zircolite runs identical "
          "detection queries once and credits the match to one rule id._", ""]
    return "\n".join(L)


def run(manifest: str, parsed_dir: str, benign_parsed: str, seeds: list[int],
        test_ratio: float, out_dir: str, work_dir: str,
        full_scorecard: str, benign_independent: str | None = None,
        fpr_excluded: list[str] | None = None) -> dict[str, Any]:
    files = splitmod.load_corpus(manifest)
    results = []
    for seed in seeds:
        print(f"[*] seed {seed}: split -> extract(train) -> generate -> Zircolite(test)")
        r = run_seed(files, seed, test_ratio, parsed_dir=parsed_dir,
                     benign_parsed=benign_parsed, manifest=manifest,
                     out_dir=out_dir, work_dir=work_dir,
                     benign_independent=benign_independent,
                     fpr_excluded=fpr_excluded)
        print(f"    test {r['test_in_scope']} in-scope, detected "
              f"{r['test_detected_in_scope']} -> {r['heldout_TPR_in_scope']:.1%}")
        results.append(r)

    pooled: dict[str, dict[str, int]] = {}
    for r in results:
        for folder, d in r["by_tactic"].items():
            p = pooled.setdefault(folder, {"in_scope": 0, "detected": 0})
            p["in_scope"] += d["in_scope"]
            p["detected"] += d["detected"]

    summary = {
        "generated": _dt.date.today().isoformat(),
        "seeds_used": seeds,
        "test_ratio": test_ratio,
        "definition": ("held-out TPR = in-scope test files matched by >=1 rule "
                       "derived from train files only / in-scope test files; "
                       "in-scope = >=1 Sysmon EID-1 record"),
        "self_detection_train_circular": _self_detection(full_scorecard),
        "fpr_source": (f"independent benign set {benign_independent}"
                       if benign_independent else None),
        "aggregate": {
            k: _spread([r[k] for r in results])
            for k in ("heldout_TPR_in_scope", "heldout_TPR_all_test",
                      "median_share_of_test_files_per_rule", "rules_from_train",
                      "test_in_scope")
        },
        "by_tactic_pooled": dict(sorted(pooled.items())),
        "seeds": results,
    }
    agg = summary["aggregate"]
    for k in ("FPR_ruleset", "FPR_mean_per_rule"):
        agg[k] = (_spread([r[k] for r in results]) if benign_independent
                  else validate.FPR_NOT_MEASURED)

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "heldout_summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)
    cols = [k for k in results[0] if k not in ("missed_in_scope", "by_tactic")]
    with open(os.path.join(out_dir, "heldout_by_seed.csv"), "w", encoding="utf-8",
              newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(results)
    with open(os.path.join(out_dir, "heldout_report.md"), "w", encoding="utf-8") as fh:
        fh.write(_report_md(summary))
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sigmine heldout",
        description="Multi-seed held-out evaluation (train on some files, test on others).",
    )
    ap.add_argument("--manifest", default="manifest.csv")
    ap.add_argument("--parsed-malicious", default="parsed/malicious")
    ap.add_argument("--benign-parsed", default="parsed/benign_sysmon.json",
                    help="benign baseline used for signal extraction (Phase 2)")
    ap.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2, 3, 4])
    ap.add_argument("--test-ratio", type=float, default=0.2)
    ap.add_argument("--out", default="reports/heldout")
    ap.add_argument("--work", default="reports/zircolite_work/heldout",
                    help="git-ignored scratch for per-seed signals/rules/test copies")
    ap.add_argument("--full-scorecard", default="reports/scorecard.json",
                    help=f"standard-run scorecard, for the {SELF_LABEL} figure")
    ap.add_argument("--benign-independent", default=None, metavar="DIR",
                    help="benign Sysmon EVTX NOT used for the baseline; FPR is "
                         "measured only on this (else reported as not measured)")
    ap.add_argument("--baseline", default="data/benign/benign_sysmon.evtx",
                    help="Phase 2 baseline EVTX, refused as an independent set")
    ap.add_argument("--malicious", default="data/malicious/EVTX-ATTACK-SAMPLES",
                    help="malicious corpus, refused as an independent set")
    args = ap.parse_args(argv)

    s = run(args.manifest, args.parsed_malicious, args.benign_parsed, args.seeds,
            args.test_ratio, args.out, args.work, args.full_scorecard,
            args.benign_independent, [args.baseline, args.malicious])
    t = s["aggregate"]["heldout_TPR_in_scope"]
    print(f"\nheld-out TPR (in-scope): mean {t['mean']:.1%}  std {t['std']:.1%}  "
          f"min {t['min']:.1%}  max {t['max']:.1%}  over seeds {s['seeds_used']}")
    if s["self_detection_train_circular"] is not None:
        print(f"{SELF_LABEL}: {s['self_detection_train_circular']:.1%}")
    f = s["aggregate"]["FPR_ruleset"]
    print("FPR (ruleset): " + (f"mean {f['mean']:.2%}  std {f['std']:.2%}"
                               if isinstance(f, dict) else str(f)))
    print(f"report: {os.path.join(args.out, 'heldout_report.md')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
