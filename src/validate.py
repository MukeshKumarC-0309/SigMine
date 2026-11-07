"""Phase 4 — Validation Harness (Zircolite wrapper).

Prove the generated rules actually work, with numbers. Rule *matching* is
delegated entirely to Zircolite (a maintained Sigma-over-EVTX engine) — this
project never hand-rolls a Sigma condition evaluator, per DESIGN.md.

Zircolite lives in its own virtualenv (tools/Zircolite/.venv) because its Rust
`evtx` binding collides on a case-insensitive filesystem with the pipeline's
`python-evtx` (module `Evtx`). It is therefore invoked as a subprocess.

Method:
  * One Zircolite run over the whole malicious corpus. Each detection carries
    its matched events, and every match retains `OriginalLogfile`, so a single
    run yields per-rule, per-source attribution.
  * TPR signal per rule  = did the rule detect its OWN source sample
    ("self-detection (train, circular)": the rule is scored on the data it was
    derived from), plus how many distinct malicious files it hit. The
    generalization measure is held-out TPR, computed by src/heldout.py.
  * FPR per rule         = distinct benign EID-1 events matched / total benign
    EID-1 events, measured ONLY on an independent benign capture passed with
    --benign-independent (a directory of benign Sysmon EVTX that was NOT used to
    build the Phase 2 baseline). The baseline itself is never used for FPR:
    discriminators are chosen as values absent from it, so its FPR is ~0 by
    construction. Without an independent set, FPR is reported as
    "not measured (baseline-derived)".
  * Verdict (thresholds from DESIGN.md):
        FPR measured and >= 5%          -> discard
        self-detected (FPR < 5% or untested) -> accept
        otherwise                        -> flag
    When FPR is not measured no rule can be discarded, and every verdict
    carries fpr_measured = false ("FPR untested").

Outputs reports/scorecard.json and reports/scorecard.csv.

CLI:
    python src/validate.py --rules rules --malicious data/malicious/EVTX-ATTACK-SAMPLES \\
        [--benign-independent data/benign_independent] --out reports/
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
from typing import Any

FPR_THRESHOLD = 0.05  # DESIGN.md acceptance threshold
FPR_NOT_MEASURED = "not measured (baseline-derived)"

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
    """Index a Zircolite run by rule id -> {files, events, event_keys}.

    `event_keys` = distinct (file, EventRecordID) pairs, so an event matched by
    several selections or rules is counted once.
    """
    idx: dict[str, dict[str, Any]] = {}
    for det in detections:
        rid = det.get("id")
        cur = idx.setdefault(rid, {"files": set(), "events": 0, "event_keys": set()})
        for m in det.get("matches", []):
            f = m.get("OriginalLogfile")
            if f:
                cur["files"].add(f)
            rec = m.get("EventRecordID")
            cur["event_keys"].add((f, rec if rec is not None else ("row", m.get("row_id"))))
        cur["events"] += int(det.get("count", len(det.get("matches", []))))
    return idx


# --- Independent benign set ---------------------------------------------------

def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def evtx_files(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root] if root.lower().endswith(".evtx") else []
    return sorted(os.path.join(d, f) for d, _, fs in os.walk(root)
                  for f in fs if f.lower().endswith(".evtx"))


def check_independent(benign_dir: str, excluded: list[str]) -> list[str]:
    """Refuse an 'independent' benign set that shares any file with `excluded`.

    `excluded` = the Phase 2 baseline and the malicious corpus (files or dirs).
    Compared by content hash, so a renamed copy is still caught.
    """
    files = evtx_files(benign_dir)
    if not files:
        raise SystemExit(f"no .evtx files under independent benign set {benign_dir!r}")
    banned: dict[str, str] = {}
    for root in excluded:
        if root and os.path.exists(root):
            for p in evtx_files(root):
                banned[_sha256(p)] = p
    clashes = [(p, banned[h]) for p in files if (h := _sha256(p)) in banned]
    if clashes:
        raise SystemExit(
            "independent benign set is not independent - identical to:\n" +
            "\n".join(f"  {a}  ==  {b}" for a, b in clashes[:10]))
    return files


def count_eid1(files: list[str]) -> int:
    """FPR denominator: Sysmon EID-1 events in the independent benign set."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import parse  # noqa: E402  (pipeline module; python-evtx lives in this venv)
    total = 0
    for p in files:
        records, _ = parse.parse_file(p)
        total += sum(1 for r in records if r.get("event_id") == 1)
    return total


def measure_fpr(rules_dir: str, benign_dir: str, work_dir: str,
                excluded: list[str]) -> dict[str, Any]:
    """Run the rules over an independent benign set; return per-rule + ruleset FPR."""
    files = check_independent(benign_dir, excluded)
    total = count_eid1(files)
    if total == 0:
        raise SystemExit(f"independent benign set {benign_dir!r} has no Sysmon EID-1 "
                         "events; process-creation rules cannot be scored on it")
    det = run_zircolite(benign_dir, rules_dir,
                        os.path.join(work_dir, "independent_benign_detections.json"),
                        work_dir)
    idx = index_detections(det)
    all_keys: set = set().union(*(v["event_keys"] for v in idx.values())) if idx else set()
    return {
        "source": benign_dir,
        "files": len(files),
        "eid1_total": total,
        "per_rule": idx,
        "ruleset_events_matched": len(all_keys),
        "ruleset_FPR": round(len(all_keys) / total, 4),
    }


# --- Scorecard ------------------------------------------------------------------

def build_scorecard(rules_meta: list[dict[str, Any]],
                    mal_idx: dict[str, dict[str, Any]],
                    fpr: dict[str, Any] | None) -> list[dict[str, Any]]:
    """One row per rule. `fpr` is measure_fpr()'s result, or None (not measured)."""
    rows: list[dict[str, Any]] = []
    for r in rules_meta:
        rid = r["rule_id"]
        sample = r["sample"]
        mal = mal_idx.get(rid, {"files": set(), "events": 0})
        self_detected = sample in mal["files"]

        if fpr is not None:
            hits = len(fpr["per_rule"].get(rid, {"event_keys": set()})["event_keys"])
            rate: float | None = round(hits / fpr["eid1_total"], 4)
            benign_total: int | None = fpr["eid1_total"]
        else:
            hits, rate, benign_total = None, None, None

        if rate is not None and rate >= FPR_THRESHOLD:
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
            "malicious_files_hit": len(mal["files"]),
            "benign_events_matched": hits,
            "benign_eid1_total": benign_total,
            "TPR_self": 1 if self_detected else 0,
            "FPR": rate if rate is not None else FPR_NOT_MEASURED,
            "fpr_measured": rate is not None,
            "verdict": verdict,
        })
    return rows


def _aggregate(rows: list[dict[str, Any]], fpr: dict[str, Any] | None) -> dict[str, Any]:
    n = len(rows)
    measured = fpr is not None
    self_tp = sum(r["TPR_self"] for r in rows)

    by_tactic: dict[str, dict[str, Any]] = {}
    for r in rows:
        t = r["tactic"] or "unknown"
        d = by_tactic.setdefault(t, {"rules": 0, "self_detected": 0,
                                     "accepted": 0, "fpr_sum": 0.0})
        d["rules"] += 1
        d["self_detected"] += r["TPR_self"]
        d["accepted"] += 1 if r["verdict"] == "accept" else 0
        d["fpr_sum"] += r["FPR"] if measured else 0.0
    for t, d in by_tactic.items():
        d["self_TPR"] = round(d["self_detected"] / d["rules"], 3)
        d["mean_FPR"] = (round(d["fpr_sum"] / d["rules"], 4) if measured
                         else FPR_NOT_MEASURED)
        del d["fpr_sum"]

    return {
        "rules_total": n,
        "accepted": sum(r["verdict"] == "accept" for r in rows),
        "flagged": sum(r["verdict"] == "flag" for r in rows),
        "discarded": sum(r["verdict"] == "discard" for r in rows),
        "self_TPR_label": "self-detection (train, circular)",
        "self_TPR_overall": round(self_tp / n, 3) if n else 0,
        "fpr_measured": measured,
        "fpr_source": (f"independent benign set: {fpr['source']} "
                       f"({fpr['files']} files, {fpr['eid1_total']} EID-1 events)"
                       if measured else None),
        "mean_FPR_overall": (round(sum(r["FPR"] for r in rows) / n, 4)
                             if measured and n else FPR_NOT_MEASURED),
        "ruleset_FPR": fpr["ruleset_FPR"] if measured else FPR_NOT_MEASURED,
        "fpr_threshold": FPR_THRESHOLD,
        "by_tactic": dict(sorted(by_tactic.items())),
    }


def run(rules_dir: str, malicious: str, out_dir: str, generate_summary: str,
        benign_independent: str | None = None,
        baseline: str | None = None) -> dict[str, Any]:
    with open(generate_summary, encoding="utf-8") as fh:
        rules_meta = json.load(fh)["rules"]

    os.makedirs(out_dir, exist_ok=True)
    work = os.path.join(out_dir, "zircolite_work")

    print("[*] Running Zircolite over malicious corpus ...")
    mal_det = run_zircolite(malicious, rules_dir,
                            os.path.join(work, "malicious_detections.json"), work)
    fpr = None
    if benign_independent:
        print("[*] Running Zircolite over independent benign set ...")
        fpr = measure_fpr(rules_dir, benign_independent, work,
                          excluded=[baseline or "", malicious])

    rows = build_scorecard(rules_meta, index_detections(mal_det), fpr)
    agg = _aggregate(rows, fpr)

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
    ap.add_argument("--out", default="reports")
    ap.add_argument("--generate-summary", default="rules/generate_summary.json")
    ap.add_argument("--benign-independent", default=None, metavar="DIR",
                    help="directory of benign Sysmon EVTX NOT used to build the "
                         "Phase 2 baseline; FPR is measured only on this")
    ap.add_argument("--baseline", default="data/benign/benign_sysmon.evtx",
                    help="the Phase 2 baseline, refused as an independent set")
    args = ap.parse_args(argv)

    a = run(args.rules, args.malicious, args.out, args.generate_summary,
            args.benign_independent, args.baseline)
    untested = "" if a["fpr_measured"] else "  (FPR untested)"
    print(f"\nrules validated:   {a['rules_total']}")
    print(f"  accepted:        {a['accepted']}{untested}")
    print(f"  flagged:         {a['flagged']}{untested}")
    print(f"  discarded:       {a['discarded']}  (FPR >= {a['fpr_threshold']:.0%}"
          f"{'' if a['fpr_measured'] else '; gate not applied: FPR not measured'})")
    print(f"self-detection (train, circular): {a['self_TPR_overall']:.1%}"
          "  [held-out TPR: run src/heldout.py]")
    if a["fpr_measured"]:
        print(f"mean per-rule FPR: {a['mean_FPR_overall']:.2%}   "
              f"ruleset FPR: {a['ruleset_FPR']:.2%}   [{a['fpr_source']}]")
    else:
        print(f"FPR:               {FPR_NOT_MEASURED}")
    print(f"scorecard:         {a['scorecard_csv']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
