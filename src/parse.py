"""Phase 1 — EVTX Parsing & Normalization.

Turns raw Windows Event Log (.evtx) files into structured, uniform records that
every later phase consumes. This is deliberately boring, load-bearing
infrastructure: errors introduced here propagate invisibly downstream, so the
module favours correctness and traceability over cleverness.

Extraction (EVTX -> XML -> dict) is kept separate from normalization
(dict -> the uniform schema) because normalization is where field-name
differences between event types silently corrupt data.

Normalized record schema (DESIGN.md, Phase 1):

    timestamp       ISO-8601 UTC string, from System/TimeCreated (every event has it)
    event_id        int
    process         str | None
    parent_process  str | None
    command_line    str | None
    user            str | None
    target          str | None   (the object acted upon; event-type specific)
    raw_fields      dict          (verbatim EventData/UserData; nothing dropped)

Plus additive provenance fields (needed by Phase 4/Zircolite logsource and for
traceability, and which do not disturb the 8 schema fields):

    provider        str | None    (e.g. Microsoft-Windows-Sysmon)
    channel         str | None    (e.g. Microsoft-Windows-Sysmon/Operational)
    record_number   int | None
    source          str           (originating .evtx filename)

CLI:
    python src/parse.py <file.evtx> --out records.json
    python src/parse.py <dir>       --out out_dir/        (batch; one JSON per file)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys
from typing import Any

from Evtx.Evtx import Evtx
from xml.etree import ElementTree as ET


# --- Field mapping -----------------------------------------------------------
#
# For each event_id, which raw EventData field fills each normalized slot.
# A slot absent from an entry is left as None. Providers whose event_id is not
# listed fall back to _generic_slots(), which does best-effort mapping from
# common field names. This table is the single place field semantics live.

# process / parent / command_line / user handled largely by provider family;
# `target` is the most event-specific slot, so it gets an explicit table.
_TARGET_FIELD_BY_EID: dict[int, str] = {
    3: "DestinationIp",     # network connect (special-cased to append :port below)
    7: "ImageLoaded",       # image loaded
    8: "TargetImage",       # CreateRemoteThread
    9: "Device",            # RawAccessRead
    10: "TargetImage",      # ProcessAccess
    11: "TargetFilename",   # file create
    12: "TargetObject",     # registry key create/delete
    13: "TargetObject",     # registry value set
    14: "TargetObject",     # registry rename
    15: "TargetFilename",   # file create stream hash
    17: "PipeName",         # pipe created
    18: "PipeName",         # pipe connected
    22: "QueryName",        # DNS query
    23: "TargetFilename",   # file delete
    4624: "TargetUserName",  # logon
    4625: "TargetUserName",  # failed logon
}

_SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
_SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"


class RecordError(Exception):
    """A single record could not be normalized (structurally malformed)."""


def _localname(tag: str) -> str:
    """Strip the XML namespace from a tag, e.g. '{ns}System' -> 'System'."""
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find(el: ET.Element | None, name: str) -> ET.Element | None:
    """Namespace-agnostic single-child lookup by local name."""
    if el is None:
        return None
    for child in el:
        if _localname(child.tag) == name:
            return child
    return None


def _event_data(root: ET.Element) -> dict[str, str]:
    """Collect every EventData/UserData <Data> into {name: value}.

    Handles unnamed positional <Data> elements (some providers emit them) by
    keying them ParamN, and merges UserData subtrees (e.g. PowerShell events)
    so no field is lost. Values are the element text ('' when empty).
    """
    out: dict[str, str] = {}
    for container_name in ("EventData", "UserData"):
        container = _find(root, container_name)
        if container is None:
            continue
        # UserData wraps its fields in a provider-specific element; descend one
        # level if the direct children aren't <Data>.
        data_parents = [container]
        if container_name == "UserData":
            data_parents = list(container) or [container]
        idx = 0
        for parent in data_parents:
            children = list(parent)
            has_data = any(_localname(c.tag) == "Data" for c in children)
            if not has_data and container_name == "UserData":
                # Fields are the direct children themselves (named elements).
                for c in children:
                    key = _localname(c.tag)
                    out[key] = (c.text or "").strip()
                continue
            for c in children:
                if _localname(c.tag) != "Data":
                    continue
                name = c.get("Name")
                if not name:
                    idx += 1
                    name = f"Param{idx}"
                out[name] = (c.text or "").strip()
    return out


def _norm_timestamp(system_time: str | None) -> str | None:
    """Normalize System/TimeCreated @SystemTime to ISO-8601 UTC with 'Z'.

    python-evtx renders SystemTime like '2020-05-13 00:28:16.122540+00:00'.
    Returns the input unchanged if it cannot be parsed, so a format surprise is
    visible rather than silently dropped.
    """
    if not system_time:
        return None
    raw = system_time.strip()
    try:
        dt = _dt.datetime.fromisoformat(raw)
    except ValueError:
        try:
            dt = _dt.datetime.strptime(raw, "%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            return raw
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    dt = dt.astimezone(_dt.timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _compose_user(data: dict[str, str], domain_key: str, user_key: str) -> str | None:
    """Compose 'DOMAIN\\user' from separate Security-log fields."""
    user = data.get(user_key)
    if not user or user == "-":
        return None
    domain = data.get(domain_key)
    if domain and domain not in ("-",):
        return f"{domain}\\{user}"
    return user


def _slots_for(event_id: int, provider: str, data: dict[str, str]) -> dict[str, Any]:
    """Map raw EventData into the process/parent/command_line/user/target slots."""
    process = parent = command_line = user = target = None

    is_sysmon = provider == _SYSMON_PROVIDER
    is_security = provider == _SECURITY_PROVIDER

    if is_sysmon:
        process = data.get("Image") or None
        user = data.get("User") or None
        if event_id == 1:  # process creation
            parent = data.get("ParentImage") or None
            command_line = data.get("CommandLine") or None
    elif is_security:
        if event_id == 4688:  # process creation
            process = data.get("NewProcessName") or None
            parent = data.get("ParentProcessName") or None
            command_line = data.get("CommandLine") or None
            user = _compose_user(data, "SubjectDomainName", "SubjectUserName")
        elif event_id in (4624, 4625):  # logon / failed logon
            process = data.get("ProcessName") or None
            user = _compose_user(data, "TargetDomainName", "TargetUserName")
        else:
            process = data.get("ProcessName") or data.get("NewProcessName") or None
            user = _compose_user(data, "SubjectDomainName", "SubjectUserName")
    else:
        # Generic best-effort for other providers.
        process = data.get("Image") or data.get("ProcessName") or None
        command_line = data.get("CommandLine") or None
        user = data.get("User") or None

    # target: the object acted upon (event-type specific).
    tfield = _TARGET_FIELD_BY_EID.get(event_id)
    if tfield:
        tval = data.get(tfield)
        if tval and tval != "-":
            if event_id == 3:  # append destination port for network connects
                port = data.get("DestinationPort")
                target = f"{tval}:{port}" if port else tval
            else:
                target = tval

    return {
        "process": process,
        "parent_process": parent,
        "command_line": command_line,
        "user": user,
        "target": target,
    }


def normalize_record(xml_str: str, source: str) -> dict[str, Any]:
    """Turn one EVTX record's XML into a normalized dict.

    Raises RecordError if the record lacks the System/EventID structure needed
    to interpret it — the caller counts and skips these rather than aborting.
    """
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as exc:
        raise RecordError(f"XML parse error: {exc}") from exc

    system = _find(root, "System")
    if system is None:
        raise RecordError("missing <System> element")

    eid_el = _find(system, "EventID")
    if eid_el is None or eid_el.text is None:
        raise RecordError("missing EventID")
    try:
        event_id = int(eid_el.text.strip())
    except ValueError as exc:
        raise RecordError(f"non-integer EventID {eid_el.text!r}") from exc

    provider_el = _find(system, "Provider")
    provider = provider_el.get("Name") if provider_el is not None else None
    channel_el = _find(system, "Channel")
    channel = channel_el.text if channel_el is not None else None

    tc_el = _find(system, "TimeCreated")
    system_time = tc_el.get("SystemTime") if tc_el is not None else None
    timestamp = _norm_timestamp(system_time)

    rec_el = _find(system, "EventRecordID")
    try:
        record_number = int(rec_el.text) if rec_el is not None and rec_el.text else None
    except ValueError:
        record_number = None

    data = _event_data(root)
    slots = _slots_for(event_id, provider or "", data)

    return {
        "timestamp": timestamp,
        "event_id": event_id,
        "process": slots["process"],
        "parent_process": slots["parent_process"],
        "command_line": slots["command_line"],
        "user": slots["user"],
        "target": slots["target"],
        "raw_fields": data,
        # additive provenance (not part of the 8 schema fields)
        "provider": provider,
        "channel": channel,
        "record_number": record_number,
        "source": source,
    }


def parse_file(path: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse a single .evtx file into normalized records.

    Never lets one malformed record abort the file: bad records are counted and
    the first few reasons retained. Returns (records, stats).
    """
    source = os.path.basename(path)
    records: list[dict[str, Any]] = []
    total = skipped = 0
    errors: list[str] = []
    by_event: dict[int, int] = {}

    with Evtx(path) as log:
        for rec in log.records():
            total += 1
            try:
                xml_str = rec.xml()
                norm = normalize_record(xml_str, source)
            except Exception as exc:  # noqa: BLE001 - isolate per bad record, keep going
                skipped += 1
                if len(errors) < 10:
                    errors.append(f"record {total}: {type(exc).__name__}: {exc}")
                continue
            records.append(norm)
            by_event[norm["event_id"]] = by_event.get(norm["event_id"], 0) + 1

    stats = {
        "file": source,
        "path": path,
        "records_total": total,
        "records_ok": len(records),
        "records_skipped": skipped,
        "by_event_id": dict(sorted(by_event.items())),
        "errors": errors,
    }
    return records, stats


def _iter_evtx(input_path: str) -> list[str]:
    """Return the list of .evtx paths for a file or directory input."""
    if os.path.isfile(input_path):
        return [input_path]
    found: list[str] = []
    for root, _dirs, files in os.walk(input_path):
        for f in files:
            if f.lower().endswith(".evtx"):
                found.append(os.path.join(root, f))
    return sorted(found)


def parse_path(input_path: str, out: str) -> dict[str, Any]:
    """Parse a file or directory of .evtx into JSON, writing a run summary.

    File input  -> `out` is a .json file (a list of records).
    Dir input   -> `out` is a directory; one <stem>.json per file plus
                   parse_summary.json. Never lets one bad file abort the batch.
    """
    paths = _iter_evtx(input_path)
    if not paths:
        raise SystemExit(f"no .evtx files found at {input_path!r}")

    single = os.path.isfile(input_path)
    file_summaries: list[dict[str, Any]] = []

    if single:
        records, stats = parse_file(paths[0])
        _write_json(out, records)
        stats["out"] = out
        file_summaries.append(stats)
    else:
        os.makedirs(out, exist_ok=True)
        for p in paths:
            try:
                records, stats = parse_file(p)
            except Exception as exc:  # noqa: BLE001 - isolate per file
                file_summaries.append({
                    "file": os.path.basename(p),
                    "path": p,
                    "fatal_error": f"{type(exc).__name__}: {exc}",
                })
                continue
            stem = os.path.splitext(os.path.basename(p))[0]
            out_file = _unique_out(out, stem)
            _write_json(out_file, records)
            stats["out"] = out_file
            file_summaries.append(stats)

    summary = _summarize(input_path, file_summaries)
    if single:
        summary_path = os.path.splitext(out)[0] + ".parse_summary.json"
    else:
        summary_path = os.path.join(out, "parse_summary.json")
    _write_json(summary_path, summary)
    summary["summary_path"] = summary_path
    return summary


def _unique_out(out_dir: str, stem: str) -> str:
    """Avoid clobbering when two source files share a basename."""
    candidate = os.path.join(out_dir, f"{stem}.json")
    n = 1
    while os.path.exists(candidate):
        candidate = os.path.join(out_dir, f"{stem}.{n}.json")
        n += 1
    return candidate


def _write_json(path: str, obj: Any) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)


def _summarize(input_path: str, file_summaries: list[dict[str, Any]]) -> dict[str, Any]:
    files_failed = [s for s in file_summaries if "fatal_error" in s]
    files_ok = [s for s in file_summaries if "fatal_error" not in s]
    total_records = sum(s.get("records_ok", 0) for s in files_ok)
    total_skipped = sum(s.get("records_skipped", 0) for s in files_ok)
    agg_by_event: dict[int, int] = {}
    for s in files_ok:
        for eid, n in s.get("by_event_id", {}).items():
            agg_by_event[int(eid)] = agg_by_event.get(int(eid), 0) + n
    return {
        "input": input_path,
        "files_total": len(file_summaries),
        "files_parsed": len(files_ok),
        "files_failed": len(files_failed),
        "records_ok": total_records,
        "records_skipped": total_skipped,
        "records_by_event_id": dict(sorted(agg_by_event.items())),
        "failed_files": files_failed,
        "files": file_summaries,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sigmagen parse",
        description="Parse EVTX file(s) into normalized JSON records (Phase 1).",
    )
    ap.add_argument("input", help="path to a .evtx file or a directory of them")
    ap.add_argument("--out", required=True,
                    help="output .json file (single input) or directory (dir input)")
    args = ap.parse_args(argv)

    summary = parse_path(args.input, args.out)

    print(f"input:          {summary['input']}")
    print(f"files parsed:   {summary['files_parsed']}/{summary['files_total']}"
          f"  (failed: {summary['files_failed']})")
    print(f"records ok:     {summary['records_ok']}  (skipped: {summary['records_skipped']})")
    print(f"by event id:    {summary['records_by_event_id']}")
    print(f"summary:        {summary['summary_path']}")
    if summary["files_failed"]:
        print("\nFAILED FILES:", file=sys.stderr)
        for f in summary["failed_files"]:
            print(f"  {f['path']}: {f['fatal_error']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
