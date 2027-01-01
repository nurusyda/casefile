"""
list_persistence — list everything that was created or set to start, by code.

An investigation that only searches for names it already suspects misses the
rest.  This reads the event logs (including Sysmon), the registry hives, the
task files, the start-up folders and the WMI database and lists every service,
scheduled task, WMI subscription, start-up entry, new account, group change,
persistence command and remote PowerShell command that does more than read.
It also runs the Sigma rules (Hayabusa) and lists their serious warnings, and
what this computer did to other computers (outbound.py).
The list itself makes no judgement about which entries are bad.
"""
from __future__ import annotations

import csv
import html
import json
import re
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from mcp_server.tools._shared import (
    PathConfinementError,
    _enforce_case_root,
    audit_log,
)
from mcp_server.tools import reuse
from mcp_server.tools.movement import Commands, list_movement
from mcp_server.tools.event_logs import parse_event_logs
from mcp_server.tools.hayabusa import parse_hayabusa
from mcp_server.tools.outbound import EVENT_IDS as OUTBOUND_EVENT_IDS
from mcp_server.tools.outbound import Outbound
from mcp_server.tools.outbound import payload as _payload
from mcp_server.tools.registry import parse_registry

TOOL_NAME = "PersistenceChanges"
# 1, 11, 13 and 19-21 are Sysmon's numbers.
PERSISTENCE_EVENT_IDS = [1, 11, 13, 19, 20, 21, 106, 4103, 4688, 4697, 4698, 4720,
                         4728, 4732, 5861, 7045]
COLUMNS = ["time_utc", "kind", "name", "address", "account", "runs", "count",
           "last_time_utc", "source", "source_file"]
_MAX_RETURNED = 300
_MAX_TASK_BYTES = 1024 * 1024
_MAX_WMI_BYTES = 300 * 1024 * 1024
_HIVES = ("SYSTEM", "SOFTWARE")
# Event IDs are only unique per provider: other components also write 106.
_SYSMON = "Microsoft-Windows-Sysmon"
_PROVIDERS = {
    **{eid: _SYSMON for eid in ("1", "11", "13", "19", "20", "21")},
    "4688": "Microsoft-Windows-Security-Auditing",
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


def _read_csv(path: Path) -> Iterator[dict[str, str]]:
    csv.field_size_limit(10**9)
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        yield from csv.DictReader(line.replace("\x00", "") for line in fh)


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


# Registry places that make something start, as Sysinternals Autoruns lists them.
_AUTORUN_KEYS = re.compile("|".join((
    r"\\CurrentVersion\\(Run|RunOnce|RunOnceEx|RunServices|Policies\\Explorer\\Run)\\[^\\]+$",
    r"\\Services\\[^\\]+\\(ImagePath|(Parameters\\)?ServiceDll)$",
    r"\\Winlogon\\(Shell|Userinit|Notify\\.+)$",
    r"\\(Image File Execution Options|SilentProcessExit)\\[^\\]+\\(Debugger|GlobalFlag|MonitorProcess)$",
    r"\\Session Manager\\BootExecute$",
    r"\\AppInit_DLLs$",
    r"\\AppCertDlls\\",
    r"\\(User )?Shell Folders\\(Common )?Startup$",
    r"\\Environment\\UserInitMprLogonScript$",
    r"\\Control\\Lsa\\(Security|Authentication|Notification) Packages$",
    r"^HKU\\.*Classes\\CLSID\\.+\\(InprocServer32|LocalServer32)(\\\(Default\))?$",
)), re.IGNORECASE)

# Command lines that create something which stays.
_PERSISTENCE_COMMAND = re.compile("|".join((
    r"\bschtasks(\.exe)?\b.*\s/create\b",
    r"\bsc(\.exe)?\"?\s+(\\\\\S+\s+)?(create|config)\s",
    r"\bnet1?(\.exe)?\"?\s+(user|localgroup|group)\b.*\s/add\b",
    r"\breg(\.exe)?\"?\s+add\b.*\\(Run|RunOnce|Winlogon|Image File Execution Options|Services)\b",
    r"\bwmic\b.*\bprocess\s+call\s+create\b",
    r"\bbitsadmin\b.*/setnotifycmdline\b",
    r"\b(New-Service|Register-ScheduledTask|Register-WmiEvent)\b",
    r"\bmofcomp(\.exe)?\b",
)), re.IGNORECASE)

_STARTUP_DIR = "\\start menu\\programs\\startup\\"


def _detailed(eid: str, row: dict[str, str]) -> Optional[tuple[str, str, str, str]]:
    """(kind, name, account, runs) from a Sysmon or process-creation event."""
    d = _payload(row)
    user = d.get("User") or d.get("SubjectUserName") or row.get("UserName") or ""
    if eid in ("1", "4688"):
        command = d.get("CommandLine", "")
        if not _PERSISTENCE_COMMAND.search(command):
            return None
        program = d.get("Image") or d.get("NewProcessName") or command.split()[0]
        return "command that sets something to stay", program.rsplit("\\", 1)[-1], user, command
    if eid == "11":
        target = d.get("TargetFilename", "")
        if _STARTUP_DIR not in target.lower() or target.lower().endswith("desktop.ini"):
            return None
        return "start-up folder file", target, user, d.get("Image", "")
    if eid == "13":
        target = d.get("TargetObject", "")
        if not _AUTORUN_KEYS.search(target):
            return None
        return "autorun registry value", target, user, d.get("Details", "")
    runs = d.get("Query") or d.get("Destination") or d.get("Consumer") or ""
    name = d.get("Name") or d.get("Filter") or d.get("Consumer") or "unnamed"
    return "WMI subscription", _wmi_text(name), user, _wmi_text(runs)


def _wmi_text(value: str) -> str:
    """Sysmon quotes WMI values, and names a binding's ends by their full path."""
    named = re.search(r'\.Name=\\?"([^"\\]+)', value)
    return (named.group(1) if named else value.strip().strip('"')).strip()


def _task_command(xml_text: str) -> str:
    """What a task runs, from the XML inside event 4698."""
    text = html.unescape(xml_text)
    found = [re.search(rf"<{tag}>(.*?)</{tag}>", text, re.DOTALL) for tag in ("Command", "Arguments")]
    return " ".join(m.group(1).strip() for m in found if m)


def _item(time_utc: str, kind: str, name: str, account: str = "", runs: str = "",
          source: str = "", source_file: str = "") -> dict[str, str]:
    return {"time_utc": (time_utc or "").strip(), "kind": kind, "name": name.strip(),
            "account": account.strip(), "runs": runs.strip()[:500],
            "source": source, "source_file": source_file}


def _from_events(rows: Iterable[dict[str, str]], source_file: str) -> tuple[list[dict[str, str]], int]:
    """Items from the event rows, and how many remote reading commands were skipped."""
    items, skipped = [], 0
    for r in rows:
        eid = (r.get("EventId") or "").strip()
        if (r.get("Provider") or "").strip() != _PROVIDERS.get(eid):
            continue
        p1, p2, p3 = (r.get(f"PayloadData{i}") or "" for i in (1, 2, 3))
        user, exe = r.get("UserName") or "", r.get("ExecutableInfo") or ""
        if _PROVIDERS[eid] == _SYSMON or eid == "4688":
            detail = _detailed(eid, r)
            if not detail:
                continue
            found = detail
        elif eid == "4103":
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
            name = _strip(_strip(p1, "TaskName:"), "Task:")
            command = _task_command(_payload(r).get("TaskContent", ""))
            found = ("scheduled task created", name, user, command or exe or p2)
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
        rows = list(_read_csv(path))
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


def _from_task_files(tasks_dir: Path) -> tuple[list[dict[str, str]], list[str], int]:
    items, unread, errors = [], [], 0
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
            errors += isinstance(exc, OSError)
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
    return items, unread, errors


def _from_startup(startup_dir: Path) -> list[dict[str, str]]:
    items = []
    for path in sorted(startup_dir.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.name.lower() == "desktop.ini":
            continue
        when = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        items.append(_item(when.strftime("%Y-%m-%d %H:%M:%S"), "start-up folder file",
                           "\\".join(path.relative_to(startup_dir).parts), "", "",
                           "start-up folder, file modified time", str(path)))
    return items


_WMI_CONSUMER = re.compile(rb'(\w*EventConsumer)\.Name="([^"\x00\r\n]{1,200})"')
_WMI_FILTER = re.compile(rb'__EventFilter\.Name="([^"\x00\r\n]{1,200})"')


def _from_wmi(path: Path) -> list[dict[str, str]]:
    """Names of bound consumers and filters found as text in OBJECTS.DATA.

    A text search, so it has no times and can include deleted entries.
    """
    _enforce_case_root(path)
    if path.stat().st_size > _MAX_WMI_BYTES:
        raise ValueError("too large")
    data = path.read_bytes()
    found = {(m.group(2), m.group(1)) for m in _WMI_CONSUMER.finditer(data)}
    found |= {(m.group(1), b"__EventFilter") for m in _WMI_FILTER.finditer(data)}
    return [_item("", "WMI subscription (database)", name.decode("utf-8", "replace"), "",
                  cls.decode("ascii", "replace"), "WMI database text", str(path))
            for name, cls in sorted(found)]


def _rule_warnings(evtx_dir: Path, out_csv: Path) -> tuple[list[dict[str, Any]], int, int]:
    """One row per serious Sigma rule, how many medium warnings there were, and
    the scanner's exit code."""
    scan = parse_hayabusa(str(evtx_dir), output_path=str(out_csv), min_level="medium")
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    medium = 0
    for r in _read_csv(out_csv):
        level = (r.get("Level") or "").strip().lower()
        medium += level in ("med", "medium")
        if level not in ("high", "crit", "critical"):
            continue
        word = "critical" if level.startswith("crit") else "high"
        when = (r.get("Timestamp") or "").split(" +")[0].strip()
        key = (word, (r.get("RuleTitle") or "").strip())
        row = groups.get(key)
        if row is None:
            groups[key] = {**_item(when, f"rule warning ({word})", key[1], "",
                                   r.get("Details") or "", "Sigma rule", str(out_csv)),
                           "count": 1, "last_time_utc": when}
        else:
            row["count"] += 1
            row["time_utc"] = min(row["time_utc"], when)
            row["last_time_utc"] = max(row["last_time_utc"], when)
    return sorted(groups.values(), key=lambda i: i["time_utc"]), medium, scan.get("exit_code", 0)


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
    new account, group change, persistence command and remote PowerShell command
    that does more than read, plus the serious Sigma rule warnings, plus
    "outbound": every other computer this one logged on to or sent commands to,
    plus "file_activity": large archives, many files gathered in one folder,
    documents and programs deleted and made again, wiped files, upload pages,
    typed web addresses, network drives and commands that send a file.

    Judge every item, every rule warning, every outbound computer and every
    file_activity entry returned.
    Do not only look for names you already suspect.

    analysis_dir: the case's analysis folder (holds evtx/, the SYSTEM and
    SOFTWARE hives, Tasks/, Startup/ and OBJECTS.DATA). output_dir: where the CSV is written.
    since, until: optional "YYYY-MM-DD" or "YYYY-MM-DD HH:MM:SS" limits, UTC.

    To cite an item, quote cells from one row of the CSV with tool
    "PersistenceChanges" and this call's invocation_id.

    A finished list is reused, and marked "reused", when the evidence, the code
    and the settings are all the same. A list with a failed part is built again.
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
                "total": 0, "items": [], "outbound": [], "not_checked": [], "csv_file": None}

    wanted = reuse.key(source_dir, since, until)
    if wanted and (earlier := reuse.find(wanted)):
        entry, result = earlier
        _log(0, result["total"], csv_files=[result["csv_file"]], reused_from=entry["invocation_id"])
        result.pop("invocation_id", None)
        return {"invocation_id": invocation_id,
                "reused": {"from_call": entry["invocation_id"], "built_utc": entry["ts"][:19]},
                **result}

    run_dir = out_dir / invocation_id
    failed = False  # a part that did not run: this list must not be reused
    items: list[dict[str, str]] = []
    warnings: list[dict[str, Any]] = []
    outbound = Outbound()
    commands = Commands()
    not_checked: list[str] = []

    evtx_dir = source_dir / "evtx"
    if evtx_dir.is_dir() and any(evtx_dir.glob("*.evtx")):
        event_ids = sorted(set(PERSISTENCE_EVENT_IDS + OUTBOUND_EVENT_IDS))
        result = parse_event_logs(str(evtx_dir), event_ids=event_ids,
                                  output_dir=str(run_dir / "evtx"), include_all=False)  # read from the CSVs
        failed = bool(result.get("error") or result.get("failed_files"))
        if result.get("error"):
            not_checked.append(f"event logs: {result['error']}")
        else:
            if result.get("failed_files"):
                not_checked.append(f"event logs: {len(result['failed_files'])} file(s) could not be "
                                   f"read: {'; '.join(result['failed_files'][:5])}")
            skipped = 0
            sysmon = False

            def _seen(rows, source_file):
                nonlocal sysmon
                for row in rows:
                    sysmon = sysmon or (row.get("Provider") or "") == _SYSMON
                    outbound.add(row, source_file)
                    commands.add(row, source_file)
                    yield row

            for path in sorted((run_dir / "evtx").rglob("*.csv")):
                found, reading = _from_events(_seen(_read_csv(path), str(path)), str(path))
                items += found
                skipped += reading
            if skipped:
                not_checked.append(f"{skipped} remote PowerShell records that only read data or "
                                   "set up a session are left out")
            if not sysmon:
                not_checked.append("no Sysmon events were found, so registry and file writes "
                                   "by programs are not recorded in these logs")
        try:
            warnings, medium, code = _rule_warnings(evtx_dir, run_dir / "hayabusa.csv")
            if code:
                failed = True
                not_checked.append(f"the rule scan ended with error code {code}; "
                                   "its warnings may be incomplete")
            if medium:
                not_checked.append(f"{medium} medium-level rule warnings are not listed here; "
                                   f"they are in {run_dir / 'hayabusa.csv'}")
        except Exception as exc:  # the scanner is optional; the list must still be made
            failed = True
            not_checked.append(f"Sigma rules were not run: {exc}")
    else:
        not_checked.append("event logs: no .evtx files in the evtx folder")

    if any((source_dir / hive).is_file() for hive in _HIVES):
        result = parse_registry(str(source_dir), output_dir=str(run_dir / "registry"), include_all=True)
        if result.get("error"):
            failed = True
            not_checked.append(f"registry: {result['error']}")
        else:
            items += _from_registry(run_dir / "registry")
    else:
        not_checked.append("registry: no SYSTEM or SOFTWARE hive")

    tasks_dir = source_dir / "Tasks"
    if tasks_dir.is_dir():
        found, unread, errors = _from_task_files(tasks_dir)
        failed = failed or bool(errors)
        items += found
        not_checked += unread[:20]
    else:
        not_checked.append("task files were not extracted, so what scheduled tasks run is unknown")

    startup_dir = source_dir / "Startup"
    if startup_dir.is_dir():
        items += _from_startup(startup_dir)
    else:
        not_checked.append("start-up folders were not extracted")

    wmi = source_dir / "OBJECTS.DATA"
    if wmi.is_file():
        try:
            items += _from_wmi(wmi)
        except (OSError, ValueError) as exc:
            failed = failed or isinstance(exc, OSError)  # too large stays too large
            not_checked.append(f"WMI database: {exc}")
    else:
        not_checked.append("the WMI database (OBJECTS.DATA) was not extracted")

    activity, unseen, activity_failed = list_movement(source_dir, run_dir, commands)
    failed = failed or activity_failed
    not_checked += unseen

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
    not_checked.append("drivers loaded without a service event are not listed")
    warnings = [w for w in warnings if _in_window(w, since, until)]
    others = [o for o in outbound.rows() if _in_window(o, since, until)]
    activity = [a for a in activity if _in_window(a, since, until)]
    not_checked.append("outbound: only what event logs record is listed. A file copy with the "
                       "logged-on account, or a connection seen only in memory or a firewall, is not")

    csv_file: Optional[Path] = out_dir / f"changes_{invocation_id}.csv"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        with csv_file.open("w", newline="", encoding="utf-8", errors="replace") as fh:
            writer = csv.DictWriter(fh, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(listed + warnings + others + activity)
    except OSError as exc:
        not_checked.append(f"the CSV could not be written: {exc}")
        csv_file = None

    answer = {
        "invocation_id": invocation_id,
        "tool": TOOL_NAME,
        "error": None,
        "total": len(listed),
        "outbound": [{k: v for k, v in o.items() if k != "source_file"}
                     for o in others[:_MAX_RETURNED]],
        "outbound_capped": len(others) > _MAX_RETURNED,
        "file_activity": [{k: v for k, v in a.items() if k != "source_file"}
                          for a in activity[:_MAX_RETURNED]],
        "file_activity_capped": len(activity) > _MAX_RETURNED,
        # File paths are long and only the CSV needs them: a reply that is too
        # big reaches the AI as a file, which it may only skim.
        "items": [{k: v for k, v in i.items() if k != "source_file"} for i in listed[:_MAX_RETURNED]],
        "items_capped": len(listed) > _MAX_RETURNED,
        "rule_warnings": [{k: v for k, v in w.items() if k != "source_file"}
                          for w in warnings[:_MAX_RETURNED]],
        "not_checked": not_checked,
        "csv_file": str(csv_file) if csv_file else None,
    }

    note: dict[str, Any] = {"csv_files": [str(csv_file)]} if csv_file else {}
    if wanted and csv_file and not failed:
        result_file = out_dir / f"changes_{invocation_id}.json"
        try:
            result_file.write_text(json.dumps(answer), encoding="utf-8")
            note.update(reuse_key=wanted, result_file=str(result_file),
                        saved={str(p): reuse.file_hash(p) for p in (csv_file, result_file)})
        except OSError:
            pass  # the list is still good; it will only be built again
    _log(0, len(listed), **note)
    return answer
