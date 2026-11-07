"""Phase 5 — ATT&CK Coverage Mapping & Reporting.

Turn the Phase 4 scorecard into the portfolio-facing deliverables:

  * reports/coverage_by_tactic.json   aggregated coverage per ATT&CK tactic
  * reports/attack_navigator_layer.json  MITRE ATT&CK Navigator-compatible layer
  * reports/summary_report.md          narrative report INCLUDING the gap list

Mapping is deliberately self-contained and at TACTIC granularity, because the
corpus manifest carries tactic (folder) but no reliable per-file technique ID
(only 3/278 filenames embed a T#### and none survive into the process-creation
rule set). Reusing the IOC-tool's ATT&CK technique-mapping code is deferred to
the technique-ID backfill milestone, where technique-level mapping is what that
code actually provides — forcing it in against tactic-only data would add a
cross-project dependency for a dozen-line emitter.

The gap list is a required deliverable, not optional polish: naming the
system's limits is the point.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
from typing import Any

# ATT&CK Enterprise tactic -> tactic ID. Folders that are not real tactics
# (test tooling, malware-family buckets) map to None and are reported as
# unmapped rather than given a wrong ATT&CK id.
_TACTIC_ID: dict[str, str | None] = {
    "Command and Control": "TA0011",
    "Credential Access": "TA0006",
    "Defense Evasion": "TA0005",
    "Discovery": "TA0007",
    "Execution": "TA0002",
    "Lateral Movement": "TA0008",
    "Persistence": "TA0003",
    "Privilege Escalation": "TA0004",
    # non-ATT&CK buckets present in the corpus:
    "AutomatedTestingTools": None,
    "Malware": None,
    "emotet": None,
    "Other": None,
}


FPR_NOT_MEASURED = "not measured (baseline-derived)"


def _fmt_fpr(v: Any) -> str:
    return f"{v:.2%}" if isinstance(v, (int, float)) else FPR_NOT_MEASURED


def _aggregate_by_tactic(rows: list[dict[str, Any]]) -> dict[str, Any]:
    measured = all(r.get("fpr_measured") for r in rows) if rows else False
    out: dict[str, Any] = {}
    for r in rows:
        t = r.get("tactic") or "unknown"
        d = out.setdefault(t, {
            "attack_tactic_id": _TACTIC_ID.get(t),
            "is_attack_tactic": _TACTIC_ID.get(t) is not None,
            "rules_total": 0, "accepted": 0, "flagged": 0, "discarded": 0,
            "self_detected": 0, "fpr_sum": 0.0,
        })
        d["rules_total"] += 1
        d["accepted"] += r["verdict"] == "accept"
        d["flagged"] += r["verdict"] == "flag"
        d["discarded"] += r["verdict"] == "discard"
        d["self_detected"] += r["TPR_self"]
        d["fpr_sum"] += r["FPR"] if measured else 0.0
    for t, d in out.items():
        n = d["rules_total"]
        d["self_TPR"] = round(d["self_detected"] / n, 3) if n else 0
        d["mean_FPR"] = (round(d["fpr_sum"] / n, 4) if n else 0) if measured \
            else FPR_NOT_MEASURED
        del d["fpr_sum"], d["self_detected"]
    return dict(sorted(out.items()))


def _navigator_layer(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A schema-valid ATT&CK Navigator (v4.5) layer.

    Navigator colors *techniques*; since no accepted rule carries a technique
    id, the techniques array is populated only from any T#### tags present
    (currently none). The layer is still valid and renders — its description
    states the technique-mapping gap honestly.
    """
    techniques = []
    for r in rows:
        tid = r.get("technique_id")
        if tid and r["verdict"] == "accept":
            techniques.append({
                "techniqueID": tid.upper(),
                "score": 1,
                "comment": f"Accepted rule: {r['rule_file']}",
                "enabled": True,
            })
    return {
        "name": "sigmagen — EVTX-derived Sigma coverage",
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Auto-generated coverage from EVTX-derived Sigma rules. NOTE: "
            "coverage is validated at TACTIC granularity; per-technique cells "
            "are sparse because the corpus lacks reliable technique IDs "
            "(see the summary report gap list). Tactic-level coverage is in "
            "coverage_by_tactic.json."
        ),
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#66b1ff", "#0d4a8f"],
                     "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": "accepted rule maps here", "color": "#66b1ff"}],
    }


SELF_LABEL = "self-detection (train, circular)"


def _heldout_line(heldout: dict[str, Any] | None) -> str:
    if not heldout:
        return ("- Held-out TPR: **not computed** — run `src/heldout.py` "
                "(the self-detection figure below is not a generalization measure)")
    t = heldout["aggregate"]["heldout_TPR_in_scope"]
    m = heldout["aggregate"]["median_share_of_test_files_per_rule"]
    return (f"- Held-out TPR: **{t['mean']:.1%} ± {t['std']:.1%}** "
            f"(min {t['min']:.1%}, max {t['max']:.1%}) over seeds "
            f"{heldout['seeds_used']}, rules derived from train files only. "
            f"Caveat: a median rule matches at least {m['mean']:.0%} of test "
            "files, so this reflects rule breadth as much as generalization — "
            "see `reports/heldout/heldout_report.md`")


def _report_md(agg: dict[str, Any], summary: dict[str, Any],
               rows: list[dict[str, Any]], gaps: list[str],
               heldout: dict[str, Any] | None = None) -> str:
    total = summary["rules_total"]
    attack_tactics = [t for t, d in agg.items() if d["is_attack_tactic"]]
    lines: list[str] = []
    lines.append("# sigmagen — Coverage & Validation Report")
    lines.append("")
    lines.append(f"_Generated {_dt.date.today().isoformat()} from "
                 f"`reports/scorecard.json`._")
    lines.append("")
    lines.append("## Overview")
    lines.append("")
    lines.append(f"- Rules generated & validated: **{total}** "
                 "(one per malicious Sysmon EID-1 sample)")
    measured = summary.get("fpr_measured", False)
    untested = "" if measured else " (FPR untested — discard gate not applied)"
    lines.append(f"- Accepted: **{summary['accepted']}**  |  "
                 f"Flagged: **{summary['flagged']}**  |  "
                 f"Discarded: **{summary['discarded']}**{untested}")
    lines.append(_heldout_line(heldout))
    lines.append(f"- {SELF_LABEL[0].upper() + SELF_LABEL[1:]}: "
                 f"{summary['self_TPR_overall']:.1%} — each rule scored on the "
                 "sample it was derived from")
    lines.append(f"- ATT&CK tactics with ≥1 accepted rule: "
                 f"**{sum(1 for t in attack_tactics if agg[t]['accepted'])}** "
                 f"of {len(attack_tactics)} mapped tactics present")
    lines.append("")
    lines.append("## Coverage by tactic")
    lines.append("")
    lines.append("| Tactic | ATT&CK ID | Rules | Accept | Flag | "
                 "Self-detection (train, circular) | Mean FPR |")
    lines.append("|---|---|--:|--:|--:|--:|--:|")
    for t, d in agg.items():
        tid = d["attack_tactic_id"] or "—"
        lines.append(f"| {t} | {tid} | {d['rules_total']} | {d['accepted']} | "
                     f"{d['flagged']} | {d['self_TPR']:.0%} | "
                     f"{_fmt_fpr(d['mean_FPR'])} |")
    lines.append("")
    lines.append("## Metrics — read with the caveats below")
    lines.append("")
    lines.append(f"- **{SELF_LABEL} {summary['self_TPR_overall']:.1%}**: a rule "
                 "detecting its own source sample under Zircolite. Circular by "
                 "construction (scored on the data it was derived from); the "
                 "held-out TPR above is the generalization measure.")
    if measured:
        lines.append(f"- **FPR** (on {summary['fpr_source']}): mean per rule "
                     f"**{_fmt_fpr(summary['mean_FPR_overall'])}**, whole ruleset "
                     f"**{_fmt_fpr(summary['ruleset_FPR'])}**.")
    else:
        lines.append(f"- **FPR: {FPR_NOT_MEASURED}.** The only benign data is the "
                     "baseline the discriminators were chosen against, so any FPR "
                     "on it is ~0 by construction and is not reported. See gap #2.")
    lines.append("")
    lines.append("## Gap list (required deliverable)")
    lines.append("")
    for i, g in enumerate(gaps, 1):
        lines.append(f"{i}. {g}")
    lines.append("")
    return "\n".join(lines)


def _gap_list(summary: dict[str, Any], scope: dict[str, Any]) -> list[str]:
    return [
        "**Technique-ID mapping absent.** The manifest carries tactic (folder) "
        "but no per-file technique ID (only 3/278 filenames embed a T####, none "
        "in the process-creation rule set). Coverage is therefore reported at "
        "tactic granularity, and the DESIGN.md '15–20 distinct techniques' "
        "metric cannot be claimed until technique IDs are backfilled from the "
        "upstream EVTX-ATTACK-SAMPLES documentation.",
        ("**FPR measured on an independent benign set** "
         f"({summary.get('fpr_source')}), not on the baseline used to derive "
         "the signals." if summary.get("fpr_measured") else
         f"**False-Positive Rate: {FPR_NOT_MEASURED}.** Signals are selected as "
         "values absent from `benign_sysmon.evtx`, so FPR on that file is ~0 by "
         "construction and is not reported. A real FPR needs an INDEPENDENT "
         "benign Sysmon EID-1 capture (`validate.py --benign-independent DIR`); "
         "none is currently available (the benign Security log is 4624/4672 "
         "only; the Security-Datasets clone holds attack scenarios, not idle "
         "baselines). Until then the <5% discard gate is untested, not passed."),
        f"**{scope.get('files_without_eid1', '≈130')} malicious files have no "
        "Sysmon EID-1 (process creation)** and are outside the v1 scope, which "
        "targets process-creation. Techniques visible only in other event types "
        "(4688, 4698/4699, 5140/5145, registry-only, network-only) are not yet "
        "covered.",
        "**Kerberos-dependent techniques (Security 4768/4769) are structurally "
        "out of scope** for a standalone VM with no domain controller and are "
        "excluded from coverage claims entirely, by design.",
        f"**{summary['flagged']} rules are 'flagged' (self-detection not uniquely "
        "attributed).** Their discriminators are generic (e.g. `\\cmd.exe`, "
        "common parent→child pairs) and produce detection SQL identical to "
        "sibling rules; Zircolite dedups identical queries and credits the hit "
        "to one representative rule id. The events are detected — just not under "
        "the rule's own id. Signal: low-confidence generic signals don't earn "
        "unique attribution.",
        "**Benign baseline is small (114 Sysmon EID-1 records).** Novel-image / "
        "novel-parent-child discriminators are sensitive to this; some are "
        "'novel' only because the idle-VM capture is narrow, not because they "
        "are inherently malicious. A broader benign capture would tighten this.",
        "**Environment: Windows Defender quarantines parsed attack-sample "
        "artifacts** unless `C:\\SigmaForge` is AV-excluded (already applied). "
        "Batch steps skip-and-report so a quarantine never silently drops data.",
        "**Deferred reuse.** The IOC-enrichment tool's ATT&CK-mapping code is a "
        "planned reuse at the technique-backfill milestone (technique-level "
        "mapping), not for the current tactic-level emitter.",
    ]


def run(scorecard_path: str, out_dir: str,
        signals_summary: str | None,
        heldout_summary: str | None = None) -> dict[str, Any]:
    with open(scorecard_path, encoding="utf-8") as fh:
        sc = json.load(fh)
    summary, rows = sc["summary"], sc["rules"]

    heldout = None
    if heldout_summary and os.path.exists(heldout_summary):
        with open(heldout_summary, encoding="utf-8") as fh:
            heldout = json.load(fh)

    scope: dict[str, Any] = {}
    if signals_summary and os.path.exists(signals_summary):
        with open(signals_summary, encoding="utf-8") as fh:
            ss = json.load(fh)
        scope["files_without_eid1"] = ss.get("malicious_files_without_eid1")

    agg = _aggregate_by_tactic(rows)
    gaps = _gap_list(summary, scope)

    os.makedirs(out_dir, exist_ok=True)
    cov_path = os.path.join(out_dir, "coverage_by_tactic.json")
    with open(cov_path, "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "by_tactic": agg}, fh,
                  ensure_ascii=False, indent=2)

    nav_path = os.path.join(out_dir, "attack_navigator_layer.json")
    with open(nav_path, "w", encoding="utf-8") as fh:
        json.dump(_navigator_layer(rows), fh, ensure_ascii=False, indent=2)

    md_path = os.path.join(out_dir, "summary_report.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(_report_md(agg, summary, rows, gaps, heldout))

    return {
        "coverage_json": cov_path,
        "navigator_layer": nav_path,
        "summary_report": md_path,
        "by_tactic": agg,
        "gaps": gaps,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sigmagen report",
        description="Aggregate the scorecard into ATT&CK coverage + report (Phase 5).",
    )
    ap.add_argument("--scorecard", default="reports/scorecard.json")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--signals-summary", default="signals/signals_summary.json")
    ap.add_argument("--heldout-summary", default="reports/heldout/heldout_summary.json",
                    help="output of src/heldout.py (held-out TPR across seeds)")
    args = ap.parse_args(argv)

    r = run(args.scorecard, args.out, args.signals_summary, args.heldout_summary)
    attack = {t: d for t, d in r["by_tactic"].items() if d["is_attack_tactic"]}
    print(f"ATT&CK tactics covered:  {sum(1 for d in attack.values() if d['accepted'])}"
          f"/{len(attack)}")
    print(f"coverage JSON:           {r['coverage_json']}")
    print(f"navigator layer:         {r['navigator_layer']}")
    print(f"summary report:          {r['summary_report']}")
    print(f"gaps documented:         {len(r['gaps'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
