"""Phase 4 — Validation Harness (Zircolite wrapper).

Prove the generated rules actually work, with numbers. Rule *matching* is
delegated entirely to Zircolite (a maintained Sigma-over-EVTX engine) — this
project never hand-rolls a Sigma condition evaluator, per DESIGN.md.

Zircolite lives in its own virtualenv (tools/Zircolite/.venv) because its Rust
`evtx` binding collides on a case-insensitive filesystem with the pipeline's
`python-evtx` (module `Evtx`). It is therefore invoked as a subprocess.

Method:
  * One Zircolite run over the whole malicious corpus and one over the benign
    corpus. Each detection carries its matched events, and every match retains
    `OriginalLogfile`, so a single run per corpus yields per-rule, per-source
    attribution.
  * TPR signal per rule  = did the rule detect its OWN source sample
    ("self-detection (train, circular)": the rule is scored on the data it was
    derived from), plus how many distinct malicious files it hit. The
    generalization measure is held-out TPR, computed by src/heldout.py.
  * FPR per rule         = benign EID-1 events matched / total benign EID-1
    events (rules target process_creation == Sysmon EID 1).
  * Verdict (thresholds from DESIGN.md):
        FPR >= 5%                 -> discard
        FPR < 5% and self-detected-> accept
        FPR < 5% and not detected -> flag

Outputs reports/scorecard.json and reports/scorecard.csv.

CLI:
    python src/validate.py --rules rules --malicious data/malicious/EVTX-ATTACK-SAMPLES \\
        --benign data/benign/benign_sysmon.evtx --out reports/
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from typing import Any

FPR_THRESHOLD = 0.05  # DESIGN.md acceptance threshold

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ZIRCOLITE = os.path.join(_REPO, "tools", "Zircolite", "zircolite.py")
_ZIRCOLITE_PY = os.path.join(_REPO, "tools", "Zircolite", ".venv", "Scripts", "python.exe")


def _zircolite_python() -> str:
    """Interpreter for Zircolite's isolated venv (falls back to POSIX layout)."""
    if os.path.exists(_ZIRCOLITE_PY):
        return _ZIRCOLITE_PY
    posix = os.path.join(_REPO, "tools", "Zircolite", ".venv", "bin", "python")
    if os.path.exists(posix):
        return posix
    raise SystemExit(
        "Zircolite venv not found. Create tools/Zircolite/.venv and install "
        "tools/Zircolite/requirements.txt into it."
    )


def run_zircolite(events_path: str, rules_dir: str, out_json: str,
                  work_dir: str) -> list[dict[str, Any]]:
    """Run Zircolite once over `events_path` with the Sigma rules in `rules_dir`."""
    os.makedirs(work_dir, exist_ok=True)
    out_json = os.path.abspath(out_json)
    cmd = [
        _zircolite_python(), _ZIRCOLITE,
        "-e", os.path.abspath(events_path),
        "-r", os.path.abspath(rules_dir),
        "-p", "sysmon",           # native-Sigma pipeline for process_creation
        "-o", out_json,
    ]
    # Run inside a scratch cwd so Zircolite's log / temp db don't litter the repo.
    # Zircolite prints a UTF-8 rich console (box-drawing chars); decode with
    # replacement so capturing it never crashes under Windows' cp1252 default.
    proc = subprocess.run(cmd, cwd=work_dir, capture_output=True,
                          encoding="utf-8", errors="replace")
    if not os.path.exists(out_json):
        raise SystemExit(
            f"Zircolite produced no output for {events_path}.\n"
            f"exit={proc.returncode}\nstderr tail:\n{proc.stderr[-1500:]}"
        )
    with open(out_json, encoding="utf-8") as fh:
        return json.load(fh)


def index_detections(detections: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index a Zircolite run by rule id -> {files: set, events: int}."""
    idx: dict[str, dict[str, Any]] = {}
    for det in detections:
        rid = det.get("id")
        files = {
            m.get("OriginalLogfile")
            for m in det.get("matches", [])
            if m.get("OriginalLogfile")
        }
        events = int(det.get("count", len(det.get("matches", []))))
        cur = idx.setdefault(rid, {"files": set(), "events": 0})
        cur["files"] |= files
        cur["events"] += events
    return idx


def _benign_eid1_total(benign_parsed: str) -> int:
    """Total benign EID-1 events = the FPR denominator."""
    if benign_parsed and os.path.exists(benign_parsed):
        with open(benign_parsed, encoding="utf-8") as fh:
            recs = json.load(fh)
        return sum(1 for r in recs if r.get("event_id") == 1) or 1
    return 1


def build_scorecard(rules_meta: list[dict[str, Any]],
                    mal_idx: dict[str, dict[str, Any]],
                    ben_idx: dict[str, dict[str, Any]],
                    benign_total: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for r in rules_meta:
        rid = r["rule_id"]
        sample = r["sample"]
        mal = mal_idx.get(rid, {"files": set(), "events": 0})
        ben = ben_idx.get(rid, {"files": set(), "events": 0})

        self_detected = sample in mal["files"]
        malicious_files_hit = len(mal["files"])
        benign_events = ben["events"]
        fpr = round(benign_events / benign_total, 4)

        if fpr >= FPR_THRESHOLD:
            verdict = "discard"
        elif self_detected:
            verdict = "accept"
        else:
            verdict = "flag"

        rows.append({
            "technique_id": r.get("technique"),
            "tactic": r.get("tactic"),
            "rule_file": os.path.basename(r["out"]),
            "sample": sample,
            "self_detected": self_detected,
            "malicious_files_hit": malicious_files_hit,
            "benign_events_matched": benign_events,
            "benign_eid1_total": benign_total,
            "TPR_self": 1 if self_detected else 0,
            "FPR": fpr,
            "verdict": verdict,
        })
    return rows


def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    accepted = [r for r in rows if r["verdict"] == "accept"]
    flagged = [r for r in rows if r["verdict"] == "flag"]
    discarded = [r for r in rows if r["verdict"] == "discard"]
    self_tp = sum(r["TPR_self"] for r in rows)

    by_tactic: dict[str, dict[str, Any]] = {}
    for r in rows:
        t = r["tactic"] or "unknown"
        d = by_tactic.setdefault(t, {"rules": 0, "self_detected": 0,
                                     "accepted": 0, "fpr_sum": 0.0})
        d["rules"] += 1
        d["self_detected"] += r["TPR_self"]
        d["accepted"] += 1 if r["verdict"] == "accept" else 0
        d["fpr_sum"] += r["FPR"]
    for t, d in by_tactic.items():
        d["self_TPR"] = round(d["self_detected"] / d["rules"], 3)
        d["mean_FPR"] = round(d["fpr_sum"] / d["rules"], 4)
        del d["fpr_sum"]

    return {
        "rules_total": n,
        "accepted": len(accepted),
        "flagged": len(flagged),
        "discarded": len(discarded),
        "self_TPR_overall": round(self_tp / n, 3) if n else 0,
        "mean_FPR_overall": round(sum(r["FPR"] for r in rows) / n, 4) if n else 0,
        "fpr_threshold": FPR_THRESHOLD,
        "by_tactic": dict(sorted(by_tactic.items())),
    }


def run(rules_dir: str, malicious: str, benign: str, out_dir: str,
        generate_summary: str, benign_parsed: str) -> dict[str, Any]:
    with open(generate_summary, encoding="utf-8") as fh:
        rules_meta = json.load(fh)["rules"]

    os.makedirs(out_dir, exist_ok=True)
    work = os.path.join(out_dir, "zircolite_work")

    print("[*] Running Zircolite over malicious corpus ...")
    mal_det = run_zircolite(malicious, rules_dir,
                            os.path.join(work, "malicious_detections.json"), work)
    print("[*] Running Zircolite over benign corpus ...")
    ben_det = run_zircolite(benign, rules_dir,
                            os.path.join(work, "benign_detections.json"), work)

    mal_idx = index_detections(mal_det)
    ben_idx = index_detections(ben_det)
    benign_total = _benign_eid1_total(benign_parsed)

    rows = build_scorecard(rules_meta, mal_idx, ben_idx, benign_total)
    agg = _aggregate(rows)

    scorecard = {"summary": agg, "rules": rows}
    json_path = os.path.join(out_dir, "scorecard.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(scorecard, fh, ensure_ascii=False, indent=2)

    csv_path = os.path.join(out_dir, "scorecard.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else [])
        w.writeheader()
        w.writerows(rows)

    agg["scorecard_json"] = json_path
    agg["scorecard_csv"] = csv_path
    return agg


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sigmagen validate",
        description="Validate generated Sigma rules with Zircolite (Phase 4).",
    )
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--malicious", default="data/malicious/EVTX-ATTACK-SAMPLES")
    ap.add_argument("--benign", default="data/benign/benign_sysmon.evtx")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--generate-summary", default="rules/generate_summary.json")
    ap.add_argument("--benign-parsed", default="parsed/benign_sysmon.json",
                    help="Phase 1 parsed benign JSON (for the FPR denominator)")
    args = ap.parse_args(argv)

    a = run(args.rules, args.malicious, args.benign, args.out,
            args.generate_summary, args.benign_parsed)
    print(f"\nrules validated:   {a['rules_total']}")
    print(f"  accepted:        {a['accepted']}")
    print(f"  flagged:         {a['flagged']}")
    print(f"  discarded:       {a['discarded']}  (FPR >= {a['fpr_threshold']:.0%})")
    print(f"self-detection (train, circular): {a['self_TPR_overall']:.1%}"
          "  [held-out TPR: run src/heldout.py]")
    print(f"mean FPR overall:  {a['mean_FPR_overall']:.2%}")
    print(f"scorecard:         {a['scorecard_csv']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
