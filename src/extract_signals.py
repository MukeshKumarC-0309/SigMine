"""Phase 2 — Technique Signature Extraction.

The novel core of the pipeline. For each labeled malicious sample, extract the
fields that discriminate its activity from benign activity of the *same
event_id*, and emit a serializable "signal set" that maps directly onto Sigma's
selection/condition structure (the decoupling contract with Phase 3).

Deliberately rule-based, not ML: every signal carries a plain-language
rationale and the benign/malicious hit counts behind it, so the output is
explainable ("here is the field I flagged and why") rather than a black box.

Scope (v1): Sysmon Event ID 1 (process creation), which has the richest
discriminating fields (Image / ParentImage / CommandLine) and the best benign
coverage. Other Sysmon event IDs (3/11/13/22) plug into the same
per-event-id discriminator registry in a later increment.

Design note — candidate over-generation is intentional. Phase 2 proposes
discriminators; Phase 4 (Zircolite) measures real FPR/TPR and discards the ones
that don't hold up. So we flag the anomalous records and emit the fields that
separate them from benign, letting validation do the filtering.

Input : Phase 1 artifacts (parsed JSON), not raw EVTX -> keeps phases decoupled.
Output: one signal set JSON per malicious sample + a run summary.

CLI:
    python src/extract_signals.py --malicious parsed/malicious \\
        --benign parsed/benign_sysmon.json --out signals/
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
from typing import Any


# --- Command-line indicators -------------------------------------------------
#
# Curated, explainable heuristics for suspicious process command lines. Each is
# (name, kind, pattern): kind "contains" is a case-insensitive substring that
# translates to a Sigma `CommandLine|contains`; kind "re" is a regex that
# translates to `CommandLine|re`. Kept small and defensible on purpose — every
# entry is something you can justify out loud in an interview.
CMDLINE_INDICATORS: list[tuple[str, str, str]] = [
    # PowerShell encoding / obfuscation
    ("powershell_encoded", "contains", "-enc"),
    ("powershell_encodedcommand", "contains", "-encodedcommand"),
    ("frombase64string", "contains", "frombase64string"),
    ("iex_invoke_expression", "contains", "invoke-expression"),
    ("iex_short", "contains", "iex("),
    ("downloadstring", "contains", "downloadstring"),
    ("downloadfile", "contains", "downloadfile"),
    ("net_webclient", "contains", "net.webclient"),
    ("powershell_noprofile", "contains", "-nop"),
    ("powershell_hidden", "contains", "-w hidden"),
    ("powershell_windowstyle_hidden", "contains", "windowstyle hidden"),
    ("execpolicy_bypass", "contains", "-exec bypass"),
    ("executionpolicy_bypass", "contains", "executionpolicy bypass"),
    # LOLBins invoked on the command line
    ("lolbin_rundll32", "contains", "rundll32"),
    ("lolbin_regsvr32", "contains", "regsvr32"),
    ("lolbin_mshta", "contains", "mshta"),
    ("lolbin_certutil", "contains", "certutil"),
    ("lolbin_bitsadmin", "contains", "bitsadmin"),
    ("lolbin_wmic", "contains", "wmic"),
    ("lolbin_msbuild", "contains", "msbuild"),
    ("lolbin_installutil", "contains", "installutil"),
    ("lolbin_cscript", "contains", "cscript"),
    ("lolbin_wscript", "contains", "wscript"),
    # Defense evasion / anti-forensics
    ("clear_eventlog_wevtutil", "contains", "wevtutil cl"),
    ("vss_delete", "contains", "vssadmin delete"),
    ("bcdedit_recovery", "contains", "bcdedit"),
    # Long base64-looking blob embedded in the command line
    ("base64_blob", "re", r"[A-Za-z0-9+/]{40,}={0,2}"),
]

# event_id -> Sigma logsource category (Phase 3 consumes this verbatim).
LOGSOURCE_BY_EID: dict[int, dict[str, str]] = {
    1: {"product": "windows", "category": "process_creation"},
    3: {"product": "windows", "category": "network_connection"},
    11: {"product": "windows", "category": "file_event"},
    12: {"product": "windows", "category": "registry_event"},
    13: {"product": "windows", "category": "registry_set"},
    22: {"product": "windows", "category": "dns_query"},
}

_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _basename(path: str | None) -> str | None:
    if not path:
        return None
    return re.split(r"[\\/]", path.strip())[-1].lower()


def _fired_indicators(command_line: str | None) -> set[str]:
    """Which curated indicators fire on this command line."""
    if not command_line:
        return set()
    cl = command_line.lower()
    fired: set[str] = set()
    for name, kind, pattern in CMDLINE_INDICATORS:
        if kind == "contains":
            if pattern in cl:
                fired.add(name)
        else:  # regex, applied to original case
            if re.search(pattern, command_line):
                fired.add(name)
    return fired


def _load_records(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def build_benign_profile(benign_path: str) -> dict[str, Any]:
    """Summarize the benign corpus into per-event-id discriminator baselines."""
    records = _load_records(benign_path)
    eid1 = [r for r in records if r["event_id"] == 1]

    images: set[str] = set()
    parent_child: set[tuple[str, str]] = set()
    fired_any: set[str] = set()
    for r in eid1:
        img = _basename(r.get("process"))
        par = _basename(r.get("parent_process"))
        if img:
            images.add(img)
        if par and img:
            parent_child.add((par, img))
        fired_any |= _fired_indicators(r.get("command_line"))

    counts: dict[int, int] = {}
    for r in records:
        counts[r["event_id"]] = counts.get(r["event_id"], 0) + 1

    return {
        "source": os.path.basename(benign_path),
        "eid_counts": counts,
        "eid1": {
            "n": len(eid1),
            "images": images,
            "parent_child": parent_child,
            "cmdline_indicators_fired": fired_any,
        },
    }


def _load_tactic_map(manifest_path: str) -> dict[str, str]:
    """filename -> tactic (folder), from the Phase 0 manifest, if available."""
    mapping: dict[str, str] = {}
    if not manifest_path or not os.path.exists(manifest_path):
        return mapping
    with open(manifest_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            fn = row.get("filename")
            if fn:
                mapping[fn] = row.get("folder", "")
    return mapping


def _technique_from_name(filename: str) -> str | None:
    m = _TECHNIQUE_RE.search(filename)
    return m.group(0).upper() if m else None


def extract_signal_set(
    records: list[dict[str, Any]],
    benign: dict[str, Any],
    *,
    sample: str,
    tactic: str | None,
) -> dict[str, Any]:
    """Produce one signal set for one malicious sample (Sysmon EID 1)."""
    eid1 = [r for r in records if r["event_id"] == 1]
    b = benign["eid1"]

    flagged: list[dict[str, Any]] = []
    novel_images: dict[str, int] = {}
    novel_pairs: dict[tuple[str, str], int] = {}
    indicator_hits: dict[str, int] = {}

    for r in eid1:
        img = _basename(r.get("process"))
        par = _basename(r.get("parent_process"))
        fired = _fired_indicators(r.get("command_line"))
        # only indicators that never fire in benign are discriminating
        disc_fired = {f for f in fired if f not in b["cmdline_indicators_fired"]}
        is_novel_img = bool(img and img not in b["images"])
        is_novel_pair = bool(par and img and (par, img) not in b["parent_child"])

        if disc_fired or is_novel_img or is_novel_pair:
            flagged.append(r)
            for f in disc_fired:
                indicator_hits[f] = indicator_hits.get(f, 0) + 1
            if is_novel_img and img:
                novel_images[img] = novel_images.get(img, 0) + 1
            if is_novel_pair and par and img:
                novel_pairs[(par, img)] = novel_pairs.get((par, img), 0) + 1

    selections: list[dict[str, Any]] = []

    # 1) command-line indicator selection (highest confidence)
    if indicator_hits:
        pat_by_name = {n: (k, p) for n, k, p in CMDLINE_INDICATORS}
        contains_vals, re_vals, fired_names = [], [], []
        for name, hits in sorted(indicator_hits.items(), key=lambda kv: -kv[1]):
            kind, pattern = pat_by_name[name]
            fired_names.append(name)
            (re_vals if kind == "re" else contains_vals).append(pattern)
        sel = {
            "name": "selection_cmdline",
            "field": "CommandLine",
            "confidence": "high",
            "malicious_hits": sum(indicator_hits.values()),
            "benign_hits": 0,
            "rationale": (
                "Command line matches suspicious indicator(s) "
                f"{fired_names} that never appear in the {b['n']} benign EID-1 "
                "command lines."
            ),
        }
        if contains_vals:
            sel["modifier"] = "contains"
            sel["values"] = contains_vals
        if re_vals:
            sel["re_values"] = re_vals
        selections.append(sel)

    # 2) novel parent->child process pairs (medium confidence)
    if novel_pairs:
        top = sorted(novel_pairs.items(), key=lambda kv: -kv[1])[:15]
        selections.append({
            "name": "selection_parent_child",
            "confidence": "medium",
            "malicious_hits": sum(novel_pairs.values()),
            "benign_hits": 0,
            "pairs": [
                {"ParentImage_endswith": f"\\{par}", "Image_endswith": f"\\{img}",
                 "count": n}
                for (par, img), n in top
            ],
            "rationale": (
                f"{len(novel_pairs)} parent->child process pair(s) observed here "
                f"but absent from the benign EID-1 baseline ({len(b['parent_child'])} "
                "known-benign pairs)."
            ),
        })

    # 3) novel process images (lower confidence — sensitive to benign coverage)
    if novel_images:
        top = sorted(novel_images.items(), key=lambda kv: -kv[1])[:25]
        selections.append({
            "name": "selection_novel_image",
            "field": "Image",
            "modifier": "endswith",
            "confidence": "low",
            "malicious_hits": sum(novel_images.values()),
            "benign_hits": 0,
            "values": [f"\\{img}" for img, _ in top],
            "rationale": (
                f"{len(novel_images)} process image(s) not seen in the benign "
                f"EID-1 baseline of {len(b['images'])} distinct images. Low "
                "confidence: sensitive to benign-corpus completeness — Phase 4 "
                "measures the real FPR."
            ),
        })

    # condition: any discriminator triggers (maximize TPR; Phase 4 checks FPR)
    sel_names = [s["name"] for s in selections]
    condition = " or ".join(sel_names) if sel_names else None

    return {
        "sample": sample,
        "tactic": tactic,
        "technique": _technique_from_name(sample),
        "event_id": 1,
        "logsource": LOGSOURCE_BY_EID[1],
        "eid1_records": len(eid1),
        "flagged_records": len(flagged),
        "selections": selections,
        "condition": condition,
        "usable": bool(selections),
        "note": None if selections else (
            "No discriminating EID-1 signal found (attack not visible in "
            "process-creation events, or fields indistinguishable from benign)."
        ),
    }


def train_parsed_names(split_json: str, malicious_dir: str) -> set[str]:
    """Parsed-JSON basenames for the TRAIN side of a split file.

    Resolved through Phase 1's parse_summary.json (source EVTX path -> parsed
    output), so the mapping is exact and test files are never opened.
    """
    with open(split_json, encoding="utf-8") as fh:
        train = {f["path"] for f in json.load(fh)["train"]}
    with open(os.path.join(malicious_dir, "parse_summary.json"),
              encoding="utf-8") as fh:
        parsed = json.load(fh)["files"]
    norm = lambda p: os.path.normpath(p).replace("\\", "/")  # noqa: E731
    names = {os.path.basename(f["out"]) for f in parsed
             if norm(f["path"]) in train and f.get("out")}
    missing = train - {norm(f["path"]) for f in parsed}
    if missing:
        raise SystemExit(f"{len(missing)} train files absent from parse_summary: "
                         f"{sorted(missing)[:3]} ...")
    return names


def run(malicious_dir: str, benign_path: str, out_dir: str,
        manifest_path: str, include: set[str] | None = None) -> dict[str, Any]:
    """`include`: if given, only these parsed-JSON basenames are read (held-out
    evaluation feeds the train side here; everything else is never opened)."""
    benign = build_benign_profile(benign_path)
    tactic_map = _load_tactic_map(manifest_path)
    os.makedirs(out_dir, exist_ok=True)

    parsed_files = sorted(
        os.path.join(malicious_dir, f)
        for f in os.listdir(malicious_dir)
        if f.endswith(".json") and f != "parse_summary.json"
        and (include is None or f in include)
    )

    summaries: list[dict[str, Any]] = []
    usable = 0
    no_eid1 = 0
    unreadable: list[dict[str, str]] = []
    for pf in parsed_files:
        try:
            records = _load_records(pf)
        except OSError as exc:
            # Typically an antivirus quarantine of an attack-sample artifact
            # (its command lines trip AV signatures). Skip and report; never
            # let one missing file abort the batch.
            unreadable.append({"file": os.path.basename(pf), "error": str(exc)})
            continue
        if not any(r["event_id"] == 1 for r in records):
            no_eid1 += 1
            continue
        sample = records[0]["source"] if records else os.path.basename(pf)
        tactic = tactic_map.get(sample)
        sigset = extract_signal_set(records, benign, sample=sample, tactic=tactic)
        stem = os.path.splitext(os.path.basename(pf))[0]
        out_file = os.path.join(out_dir, f"{stem}.signals.json")
        with open(out_file, "w", encoding="utf-8") as fh:
            json.dump(sigset, fh, ensure_ascii=False, indent=2)
        if sigset["usable"]:
            usable += 1
        summaries.append({
            "sample": sample,
            "tactic": tactic,
            "technique": sigset["technique"],
            "usable": sigset["usable"],
            "flagged_records": sigset["flagged_records"],
            "selections": [s["name"] for s in sigset["selections"]],
            "out": out_file,
        })

    summary = {
        "benign_source": benign["source"],
        "benign_eid1_records": benign["eid1"]["n"],
        "malicious_files_with_eid1": len(summaries),
        "malicious_files_without_eid1": no_eid1,
        "unreadable_files": len(unreadable),
        "usable_signal_sets": usable,
        "unusable_signal_sets": len(summaries) - usable,
        "unreadable": unreadable,
        "samples": summaries,
    }
    summary_path = os.path.join(out_dir, "signals_summary.json")
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)
    summary["summary_path"] = summary_path
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sigmagen extract-signals",
        description="Extract discriminating signal sets from parsed EVTX (Phase 2).",
    )
    ap.add_argument("--malicious", default="parsed/malicious",
                    help="directory of Phase 1 parsed malicious JSON files")
    ap.add_argument("--benign", default="parsed/benign_sysmon.json",
                    help="Phase 1 parsed benign JSON file")
    ap.add_argument("--out", default="signals",
                    help="output directory for signal sets")
    ap.add_argument("--manifest", default="manifest.csv",
                    help="Phase 0 manifest for filename->tactic mapping")
    ap.add_argument("--include", default=None, metavar="SPLIT_JSON",
                    help="split file from split.py: extract from its TRAIN "
                         "files only (held-out evaluation)")
    args = ap.parse_args(argv)

    include = (train_parsed_names(args.include, args.malicious)
               if args.include else None)
    s = run(args.malicious, args.benign, args.out, args.manifest, include)
    print(f"benign baseline:     {s['benign_source']} "
          f"({s['benign_eid1_records']} EID-1 records)")
    print(f"malicious w/ EID-1:  {s['malicious_files_with_eid1']} "
          f"(skipped, no EID-1: {s['malicious_files_without_eid1']})")
    print(f"usable signal sets:  {s['usable_signal_sets']} "
          f"(unusable: {s['unusable_signal_sets']})")
    if s["unreadable_files"]:
        print(f"unreadable (AV?):    {s['unreadable_files']} "
              f"-> {[u['file'] for u in s['unreadable']]}")
    print(f"summary:             {s['summary_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
