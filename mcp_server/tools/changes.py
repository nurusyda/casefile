"""
list_persistence — list everything that was created or set to start, by code.

An investigation that only searches for names it already suspects misses the
rest.  This reads the event logs, the registry hives and the extracted task
files and lists every service, scheduled task, WMI subscription, start-up entry,
new account, group change and remote PowerShell command that does more than
read.  It makes no judgement about which are bad.
"""
from __future__ import annotations

import csv
import json
import re
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional

from mcp_server.tools._shared import (
    PathConfinementError,
    _enforce_case_root,
    audit_log,
)
from mcp_server.tools.event_logs import parse_event_logs
from mcp_server.tools.registry import parse_registry

TOOL_NAME = "PersistenceChanges"
PERSISTENCE_EVENT_IDS = [106, 4103, 4697, 4698, 4720, 4728, 4732, 5861, 7045]
COLUMNS = ["time_utc", "kind", "name", "account", "runs", "count",
           "last_time_utc", "source", "source_file"]
_MAX_RETURNED = 300
_MAX_TASK_BYTES = 1024 * 1024
_HIVES = ("SYSTEM", "SOFTWARE")
# Event IDs are only unique per provider: other components also write 106.
_PROVIDERS = {
    "106": "Microsoft-Windows-TaskScheduler",
    "4103": "Microsoft-Windows-PowerShell",
    "4697": "Microsoft-Windows-Security-Auditing",
    "4698": "Microsoft-Windows-Security-Auditing",
    "4720": "Microsoft-Windows-Security-Auditing",
    "4728": "Microsoft-Windows-Security-Auditing",
    "4732": "Microsoft-Windows-Security-Auditing",
    "5861": "Microsoft-Windows-WMI-Activity",
    "7045": "Service Control Manager",
}


def _read_csv(path: Path) -> list[dict[str, str]]:
    csv.field_size_limit(10**9)
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        return list(csv.DictReader(line.replace("\x00", "") for line in fh))


def _strip(value: Optional[str], prefix: str) -> str:
    value = (value or "").strip()
    return value[len(prefix):].strip() if value.startswith(prefix) else value


# Remote PowerShell is mostly reading and session set-up. These are not listed.
_READING_VERBS = {"compare", "convertfrom", "convertto", "foreach", "format", "get", "group",
                  "join", "measure", "out", "select", "sort", "split", "test", "where", "write"}
_SESSION_SETUP = {"add-member", "exit-pssession", "export-modulemember", "import-localizeddata",
                  "new-alias", "receive-job", "resolve-path", "set-alias", "set-strictmode",
                  "start-sleep", "wait-job"}
def _is_reading(command: str) -> bool:
    name = command.lower()
    return name in _SESSION_SETUP or name.split("-")[0] in _READING_VERBS


def _ps_parameters(payload: str, command: str) -> str:
    """'FilePath=...; ArgumentList=...' from a 4103 record, or '' if unreadable.

    Only the command's own parameters: a record also lists Out-Default and such.
    """
    try:
        data = json.loads(payload)["EventData"]["Data"]
        text = next(d["#text"] for d in data if d.get("@Name") == "Payload")
        pairs = re.findall(
            rf'ParameterBinding\({re.escape(command)}\): name="([^"]*)"; value="(.*?)"'
            r'(?=\s*,?\s*(?:ParameterBinding|CommandInvocation|NonTerminatingError|'
            r'TerminatingError|$))', text, re.DOTALL)
        return "; ".join(f"{name}={value}" for name, value in pairs)
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
        return ""


def _item(time_utc: str, kind: str, name: str, account: str = "", runs: str = "",
          source: str = "", source_file: str = "") -> dict[str, str]:
    return {"time_utc": (time_utc or "").strip(), "kind": kind, "name": name.strip(),
            "account": account.strip(), "runs": runs.strip()[:500],
            "source": source, "source_file": source_file}


def _from_events(rows: list[dict[str, str]], source_file: str) -> tuple[list[dict[str, str]], int]:
    """Items from the event rows, and how many remote reading commands were skipped."""
    items, skipped = [], 0
    for r in rows:
        eid = (r.get("EventId") or "").strip()
        if (r.get("Provider") or "").strip() != _PROVIDERS.get(eid):
            continue
        p1, p2, p3 = (r.get(f"PayloadData{i}") or "" for i in (1, 2, 3))
        user, exe = r.get("UserName") or "", r.get("ExecutableInfo") or ""
        if eid == "4103":
            # wsmprovhost hosts a session opened from another computer.
            command = _strip(p1, "Command Name:")
            if "wsmprovhost.exe" not in p2.lower() or not command:
                continue
            if _is_reading(command):
                skipped += 1
                continue
            found = ("remote PowerShell command", command, user,
                     _ps_parameters(r.get("Payload") or "", command))
        elif eid == "106":
            found = ("scheduled task created", _strip(p1, "Task:"), user, exe)
        elif eid == "4698":
            found = ("scheduled task created", _strip(p1, "Task:"), user, exe or p2)
        elif eid == "7045":
            found = ("service installed", _strip(p1, "Name:"), _strip(p3, "Account:"), exe)
        elif eid == "4697":
            found = ("service installed", _strip(p1, "ServiceName:"), user,
                     _strip(p2, "ServiceFileName:") or exe)
        elif eid == "5861":
            found = ("WMI subscription", _strip(p1, "Ess:"), user, p2)
        elif eid == "4720":
            found = ("account created", _strip(p1, "Target:"), user, "")
        else:  # 4728, 4732
            cells = [r.get(f"PayloadData{i}") or "" for i in range(2, 5)]
            member = "; ".join(c for c in cells if c.startswith("Member") and not c.endswith(" -"))
            found = ("account added to group", _strip(p1, "Target:"), user, member)
        kind, name, account, runs = found
        items.append(_item(r.get("TimeCreated", ""), kind, name, account, runs,
                           f"event {eid}", source_file))
    return items, skipped


def _from_registry(out_dir: Path) -> list[dict[str, str]]:
    items = []
    for path in sorted(out_dir.rglob("*.csv")):
        rows = _read_csv(path)
        if not rows:
            continue
        columns = rows[0].keys()
        if path.name.endswith("TaskCache.csv"):
            items += [_item(r.get("CreatedOn", ""), "scheduled task (registry)", r.get("Path") or "",
                            r.get("Author") or "", "", "TaskCache", str(path)) for r in rows]
        elif "Category" in columns and "ValueData" in columns:
            for r in rows:
                if (r.get("Category") or "") != "Autoruns" or "TaskCache" in (r.get("Description") or ""):
                    continue
                items.append(_item(r.get("LastWriteTimestamp", ""), "start-up entry",
                                   r.get("ValueName") or "", "", r.get("ValueData") or "",
                                   f"registry key time, {r.get('KeyPath', '')}", str(path)))
    return items


def _from_task_files(tasks_dir: Path) -> tuple[list[dict[str, str]], list[str]]:
    items, unread = [], []
    for path in sorted(tasks_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        name = "\\" + "\\".join(path.relative_to(tasks_dir).parts)
        try:
            _enforce_case_root(path)
            if path.stat().st_size > _MAX_TASK_BYTES:
                raise ValueError("too large")
            data = path.read_bytes()
            text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
            # Evidence is untrusted: a task file never needs a DTD or entities.
            if "<!DOCTYPE" in text or "<!ENTITY" in text:
                raise ValueError("declares a DTD")
            root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text))
        except (OSError, ValueError, ET.ParseError) as exc:
            unread.append(f"task file {name}: {exc}")
            continue
        found: dict[str, list[str]] = {}
        for el in root.iter():
            if el.text and el.text.strip():
                found.setdefault(el.tag.rsplit("}", 1)[-1], []).append(el.text.strip())
        commands = [" ".join(filter(None, pair)) for pair in zip(
            found.get("Command", []), found.get("Arguments", []) + [""] * len(found.get("Command", [])))]
        account = (found.get("Author") or found.get("UserId") or [""])[0]
        created = (found.get("Date") or [""])[0].replace("T", " ").rstrip("Z")
        items.append(_item(created, "scheduled task (file)", name, account,
                           "; ".join(commands), "task file", str(path)))
    return items, unread


def _merge(items: list[dict[str, str]]) -> list[dict[str, Any]]:
    """One row per thing, with how often and from when to when."""
    merged: dict[tuple[str, ...], dict[str, Any]] = {}
    for item in sorted(items, key=lambda i: i["time_utc"]):
        # Per-user services are one service with a random suffix per logon.
        key = (item["kind"], re.sub(r"_[0-9a-f]{4,8}$", "", item["name"].lower()), item["runs"].lower(),
               item["account"].lower() if item["kind"] == "remote PowerShell command" else "")
        if key in merged:
            merged[key]["count"] += 1
            merged[key]["last_time_utc"] = item["time_utc"]
        else:
            merged[key] = {**item, "count": 1, "last_time_utc": item["time_utc"]}
    return sorted(merged.values(), key=lambda i: (i["time_utc"], i["kind"], i["name"]))


def _in_window(item: dict, since: Optional[str], until: Optional[str]) -> bool:
    """True when the item falls in the window, or has no time to judge by."""
    when = item["time_utc"]
    if not when:
        return True
    if since and item["last_time_utc"] < since:
        return False
    return not (until and when[:len(until)] > until)


def list_persistence(
    analysis_dir: str,
    output_dir: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
) -> dict[str, Any]:
    """List every service, scheduled task, WMI subscription, start-up entry,
    new account, group change and remote PowerShell command that does more than
    read, without judging any of them.

    Judge every item returned. Do not only look for names you already suspect.

    analysis_dir: the case's analysis folder (holds evtx/, the SYSTEM and
    SOFTWARE hives, and Tasks/). output_dir: where the CSV is written.
    since, until: optional "YYYY-MM-DD" or "YYYY-MM-DD HH:MM:SS" limits, UTC.

    To cite an item, quote cells from one row of the CSV with tool
    "PersistenceChanges" and this call's invocation_id.
    """
    invocation_id = str(uuid.uuid4())
    t_start = time.monotonic()
    source_dir = Path(analysis_dir).resolve()
    out_dir = Path(output_dir).resolve() if output_dir else source_dir / "changes_out"
    cmd = f"list_persistence(analysis_dir={analysis_dir!r}, since={since!r}, until={until!r})"

    def _log(returncode: int, count: int, error: str = "", **extra: Any) -> None:
        audit_log(tool=TOOL_NAME, invocation_id=invocation_id, cmd=cmd, returncode=returncode,
                  stdout_lines=count, stderr_excerpt=error, parsed_record_count=count,
                  duration_ms=int((time.monotonic() - t_start) * 1000), extra=extra or None)

    try:
        _enforce_case_root(source_dir)
        _enforce_case_root(out_dir)
        if not source_dir.is_dir():
            raise ValueError(f"analysis folder not found: {analysis_dir}")
    except (PathConfinementError, ValueError) as exc:
        _log(1, 0, str(exc))
        return {"invocation_id": invocation_id, "tool": TOOL_NAME, "error": str(exc),
                "total": 0, "items": [], "not_checked": [], "csv_file": None}

    run_dir = out_dir / invocation_id
    items: list[dict[str, str]] = []
    not_checked: list[str] = []

    evtx_dir = source_dir / "evtx"
    if evtx_dir.is_dir() and any(evtx_dir.glob("*.evtx")):
        result = parse_event_logs(str(evtx_dir), event_ids=PERSISTENCE_EVENT_IDS,
                                  output_dir=str(run_dir / "evtx"), include_all=True)
        if result.get("error"):
            not_checked.append(f"event logs: {result['error']}")
        else:
            skipped = 0
            for path in sorted((run_dir / "evtx").rglob("*.csv")):
                found, reading = _from_events(_read_csv(path), str(path))
                items += found
                skipped += reading
            if skipped:
                not_checked.append(f"{skipped} remote PowerShell records that only read data or "
                                   "set up a session are left out")
    else:
        not_checked.append("event logs: no .evtx files in the evtx folder")

    if any((source_dir / hive).is_file() for hive in _HIVES):
        result = parse_registry(str(source_dir), output_dir=str(run_dir / "registry"), include_all=True)
        if result.get("error"):
            not_checked.append(f"registry: {result['error']}")
        else:
            items += _from_registry(run_dir / "registry")
    else:
        not_checked.append("registry: no SYSTEM or SOFTWARE hive")

    tasks_dir = source_dir / "Tasks"
    if tasks_dir.is_dir():
        found, unread = _from_task_files(tasks_dir)
        items += found
        not_checked += unread[:20]
    else:
        not_checked.append("task files were not extracted, so what scheduled tasks run is unknown")

    merged = _merge([i for i in items if i["name"] or i["runs"]])
    listed = [i for i in merged if _in_window(i, since, until)]
    # Windows' own tasks number in the hundreds. Keep those inside a window the
    # caller asked for; a task hidden among them by an attacker shows up there.
    builtin = [i for i in listed if i["name"].lower().startswith("\\microsoft\\")
               and i["kind"] != "scheduled task created"]
    if not since:
        listed = [i for i in listed if i not in builtin]
        if builtin:
            not_checked.append(f"{len(builtin)} built-in \\Microsoft\\ task entries are left out; "
                               "give since= to include those in the period")
    not_checked.append("PowerShell run on the computer itself and script blocks (4104) "
                       "are not listed")
    not_checked.append("WMI repository, drivers loaded without a service event, and "
                       "start-up folders are not read")

    csv_file: Optional[Path] = out_dir / f"changes_{invocation_id}.csv"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        with csv_file.open("w", newline="", encoding="utf-8", errors="replace") as fh:
            writer = csv.DictWriter(fh, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(listed)
    except OSError as exc:
        not_checked.append(f"the CSV could not be written: {exc}")
        csv_file = None
    _log(0, len(listed), **({"csv_files": [str(csv_file)]} if csv_file else {}))

    return {
        "invocation_id": invocation_id,
        "tool": TOOL_NAME,
        "error": None,
        "total": len(listed),
        "items": listed[:_MAX_RETURNED],
        "items_capped": len(listed) > _MAX_RETURNED,
        "not_checked": not_checked,
        "csv_file": str(csv_file) if csv_file else None,
    }
