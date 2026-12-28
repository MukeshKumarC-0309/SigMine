from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys
from typing import Any

from Evtx.Evtx import Evtx
from xml.etree import ElementTree as ET


_TARGET_FIELD_BY_EID: dict[int, str] = {
    3: "DestinationIp",
    7: "ImageLoaded",
    8: "TargetImage",
    9: "Device",
    10: "TargetImage",
    11: "TargetFilename",
    12: "TargetObject",
    13: "TargetObject",
    14: "TargetObject",
    15: "TargetFilename",
    17: "PipeName",
    18: "PipeName",
    22: "QueryName",
    23: "TargetFilename",
    4624: "TargetUserName",
    4625: "TargetUserName",
}

_SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
_SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"


class RecordError(Exception):
    pass


def _localname(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find(el: ET.Element | None, name: str) -> ET.Element | None:
    if el is None:
        return None
    for child in el:
        if _localname(child.tag) == name:
            return child
    return None


def _event_data(root: ET.Element) -> dict[str, str]:
    out: dict[str, str] = {}
    for container_name in ("EventData", "UserData"):
        container = _find(root, container_name)
        if container is None:
            continue
        data_parents = [container]
        if container_name == "UserData":
            data_parents = list(container) or [container]
        idx = 0
        for parent in data_parents:
            children = list(parent)
            has_data = any(_localname(c.tag) == "Data" for c in children)
            if not has_data and container_name == "UserData":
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
    user = data.get(user_key)
    if not user or user == "-":
        return None
    domain = data.get(domain_key)
    if domain and domain not in ("-",):
        return f"{domain}\\{user}"
    return user


def _slots_for(event_id: int, provider: str, data: dict[str, str]) -> dict[str, Any]:
    process = parent = command_line = user = target = None

    is_sysmon = provider == _SYSMON_PROVIDER
    is_security = provider == _SECURITY_PROVIDER

    if is_sysmon:
        process = data.get("Image") or None
        user = data.get("User") or None
        if event_id == 1:
            parent = data.get("ParentImage") or None
            command_line = data.get("CommandLine") or None
    elif is_security:
        if event_id == 4688:
            process = data.get("NewProcessName") or None
            parent = data.get("ParentProcessName") or None
            command_line = data.get("CommandLine") or None
            user = _compose_user(data, "SubjectDomainName", "SubjectUserName")
        elif event_id in (4624, 4625):
            process = data.get("ProcessName") or None
            user = _compose_user(data, "TargetDomainName", "TargetUserName")
        else:
            process = data.get("ProcessName") or data.get("NewProcessName") or None
            user = _compose_user(data, "SubjectDomainName", "SubjectUserName")
    else:
        process = data.get("Image") or data.get("ProcessName") or None
        command_line = data.get("CommandLine") or None
        user = data.get("User") or None

    tfield = _TARGET_FIELD_BY_EID.get(event_id)
    if tfield:
        tval = data.get(tfield)
        if tval and tval != "-":
            if event_id == 3:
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
        "provider": provider,
        "channel": channel,
        "record_number": record_number,
        "source": source,
    }


def parse_file(path: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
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
            except Exception as exc:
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
    if os.path.isfile(input_path):
        return [input_path]
    found: list[str] = []
    for root, _dirs, files in os.walk(input_path):
        for f in files:
            if f.lower().endswith(".evtx"):
                found.append(os.path.join(root, f))
    return sorted(found)


def parse_path(input_path: str, out: str) -> dict[str, Any]:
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
            except Exception as exc:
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
        prog="sigmine parse",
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
