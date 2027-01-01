"""
movement.py -- data that was gathered, packed, sent or destroyed, listed by code.

Read from the file change journal, the file table, users' registry hives, browser
cache file names, and commands in event logs and PowerShell text. The rules are
general: no file, folder, web site or computer is named here. The list makes no
judgement: backups, installers and ordinary copying are in it too.
"""
from __future__ import annotations

import csv
import re
import shlex
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from mcp_server.tools import outbound, usn
from mcp_server.tools._shared import run_tool
from mcp_server.tools.registry import RECMD_BIN

KIND = "files: "
_LARGE_BYTES = 50 * 1024 * 1024
_GATHER_FILES = 50          # data files made under one folder ...
_GATHER_MINUTES = 30        # ... within this long
_REMADE_MINUTES = 60

_ARCHIVES = {"zip", "zipx", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "z01"}
_DOCUMENTS = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "odt"}
_PROGRAMS = {"exe", "dll", "ps1", "bat", "vbs"}
_DATA = _ARCHIVES | _DOCUMENTS | {
    "csv", "msg", "pst", "ost", "eml", "jpg", "jpeg", "png", "tif", "tiff", "dwg", "vsd",
    "db", "dit", "mdb", "accdb", "sql", "bak", "kdbx", "edb"}
# Windows and installed programs write thousands of files of their own.
_SYSTEM = re.compile(
    r"\\(winsxs|servicing|softwaredistribution|assembly|installer|driverstore|\$extend)(\\|$)"
    r"|^\.?\\?(windows\\(system32|syswow64|microsoft\.net)|program files[^\\]*)(\\|$)"
    r"|\\programdata\\(microsoft|package cache)(\\|$)"
    r"|\\appdata\\(local|roaming|locallow)\\(microsoft|packages|google|mozilla)(\\|$)"
    r"|\\(inetcache|temporary internet files|cache|code cache)(\\|$)", re.IGNORECASE)
_BROWSER_CACHE = re.compile(r"\\(inetcache|temporary internet files|cache)(\\|$)", re.IGNORECASE)
_USER = re.compile(r"\\users\\([^\\]+)", re.IGNORECASE)
_UPLOAD_COMMAND = re.compile(
    r"\.Upload(?:File|String|Data|Values)(?:Async|TaskAsync)?\("
    r"|\bInvoke-(?:WebRequest|RestMethod)\b[^|;\r\n]*?\s-InFile\b"
    r"|\bcurl(?:\.exe)?\b[^\r\n|]*?\s(?:-T|-F|--upload-file)\s"
    r"|(?<![\w-])(?:pscp|scp|sftp|psftp|ncftpput|winscp)(?:\.exe|\.com)?[ \t]+\S"
    r"|\bftp(?:\.exe)?\b[^\r\n]*?\s-s:"
    r"|\bbitsadmin\b[^\r\n]*?/upload|-TransferType[ \t]+Upload"
    r"|\brclone(?:\.exe)?\b[^\r\n]*?\b(?:copy|sync|move)\b"
    r"|\bSend-MailMessage\b[^\r\n]*?-Attachments", re.IGNORECASE)

_HIVE_BATCH = """Description: places files can be sent to
Author: casefile
Version: 1
Id: 5b0e2f7a-3c1d-4b9e-9f2a-7d6c1a8e4b10
Keys:
    -
        Description: TypedURLs
        HiveType: NTUSER
        Category: Web
        KeyPath: Software\\Microsoft\\Internet Explorer\\TypedURLs
        Recursive: false
    -
        Description: Network drives
        HiveType: NTUSER
        Category: Network
        KeyPath: Network
        Recursive: true
    -
        Description: Connected shares
        HiveType: NTUSER
        Category: Network
        KeyPath: Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2
        Recursive: true
"""


def _item(time_utc: str, kind: str, name: str, account: str = "", runs: str = "",
          source: str = "", source_file: str = "", count: int = 1, last: str = "") -> dict[str, Any]:
    return {"time_utc": time_utc[:19], "kind": KIND + kind, "name": name[:300],
            "account": account, "runs": runs[:500], "source": source, "source_file": source_file,
            "count": count, "last_time_utc": (last or time_utc)[:19]}


def _csv_rows(path: Path) -> Iterable[dict[str, str]]:
    csv.field_size_limit(10**9)
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        yield from csv.DictReader(line.replace("\x00", "") for line in fh)


def _extension(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _key(row: dict[str, str]) -> tuple[int, int]:
    return int(row.get("EntryNumber") or 0), int(row.get("SequenceNumber") or 0)


def _minutes_apart(first: str, second: str) -> float:
    def when(text: str) -> datetime:
        return datetime.fromisoformat(text[:19])
    return (when(second) - when(first)) / timedelta(minutes=1)


def _sizes(mft_csv: Path, wanted: set[tuple[int, int]]) -> dict[tuple[int, int], int]:
    """Sizes the file table still holds. A deleted record's number is one higher."""
    found: dict[tuple[int, int], int] = {}
    numbers = {entry for entry, _ in wanted}
    for row in _csv_rows(mft_csv):
        if row.get("IsAds") == "True" or int(row.get("EntryNumber") or 0) not in numbers:
            continue
        entry, sequence = _key(row)
        key = (entry, sequence if row.get("InUse") == "True" else sequence - 1)
        if key in wanted:
            found[key] = int(row.get("FileSize") or 0)
    return found


def _old_archives(mft_csv: Path, since: str) -> list[dict[str, Any]]:
    """Large archives made before the journal begins, from the file table alone."""
    items = []
    for row in _csv_rows(mft_csv):
        if (_extension(row.get("FileName") or "") not in _ARCHIVES or row.get("IsAds") == "True"
                or int(row.get("FileSize") or 0) < _LARGE_BYTES):
            continue
        path = f"{row.get('ParentPath') or ''}\\{row['FileName']}"
        made = (row.get("Created0x30") or row.get("Created0x10") or "").strip()
        if _SYSTEM.search(path) or (since and made >= since):
            continue
        state = "" if row.get("InUse") == "True" else ", since deleted"
        items.append(_item(made, "large archive", path, runs=f"{row['FileSize']} bytes{state}",
                           source="file table", source_file=str(mft_csv)))
    return items


def _gathered(created: list[tuple[str, str, str]], journal: str) -> list[dict[str, Any]]:
    """Folders under which many data files were made in a short time.

    created: (time, folder, extension), in journal order.
    """
    under: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for when, folder, extension in created:
        parts = folder.split("\\")
        for depth in range(3, len(parts) + 1):  # ".", "Users" are too wide to mean anything
            under["\\".join(parts[:depth])].append((when, extension))

    busiest: dict[str, tuple[int, int, int]] = {}  # folder -> (count, from, to)
    for folder, files in under.items():
        if len(files) < _GATHER_FILES:
            continue
        files.sort()
        start = 0
        for end, (when, _) in enumerate(files):
            while _minutes_apart(files[start][0], when) > _GATHER_MINUTES:
                start += 1
            count = end - start + 1
            if count >= _GATHER_FILES and count > busiest.get(folder, (0, 0, 0))[0]:
                busiest[folder] = (count, start, end)

    # A folder that only holds one busy folder is not the place things were put.
    for folder in sorted(busiest, key=len):
        inner = [busiest[c][0] for c in busiest
                 if c.startswith(folder + "\\") and c.count("\\") == folder.count("\\") + 1]
        if inner and max(inner) >= 0.9 * busiest[folder][0]:
            del busiest[folder]

    items, reported = [], []
    for folder in sorted(busiest, key=lambda f: (f.count("\\"), f)):
        if any(folder.startswith(outer + "\\") for outer in reported):
            continue
        reported.append(folder)
        count, start, end = busiest[folder]
        files = under[folder]
        types: dict[str, int] = defaultdict(int)
        for _, extension in files[start:end + 1]:
            types[extension] += 1
        common = sorted(types.items(), key=lambda t: -t[1])[:6]
        items.append(_item(files[start][0], "many files gathered in one folder", folder,
                           runs=", ".join(f"{n} {e}" for e, n in common),
                           source="file change journal", source_file=journal,
                           count=count, last=files[end][0]))
    return items


def from_journal(journal: Path, mft_csv: Path | None) -> list[dict[str, Any]]:
    """Archives, gathered folders, files made again, wipes and upload pages."""
    name_of = str(journal)
    first = ""
    created: list[tuple[str, str, str]] = []
    seen: set[tuple[int, int]] = set()
    archives: dict[tuple[int, int], list[str]] = {}  # -> [path, first, last]
    deleted: dict[str, tuple[str, tuple[int, int]]] = {}
    remade: dict[str, tuple[str, str, tuple[int, int], tuple[int, int]]] = {}
    uploads: dict[tuple[str, str], list[Any]] = {}  # (user, day) -> [first, last, names]
    renamed: set[tuple[int, int]] = set()

    for row in _csv_rows(journal):
        name = row.get("Name") or ""
        when = (row.get("UpdateTimestamp") or "").strip()[:19]
        reasons = row.get("UpdateReasons") or ""
        folder = row.get("ParentPath") or ""
        first = min(first or when, when)
        if "RenameNewName" in reasons and usn._WIPE_NAME.search(name):
            renamed.add(_key(row))
        extension = _extension(name)
        made = "FileCreate" in reasons
        gone = "FileDelete" in reasons
        if not (made or gone or extension in _ARCHIVES):
            continue
        path = f"{folder}\\{name}"
        if made and _BROWSER_CACHE.search(folder) and "upload" in name.lower():
            user = _USER.search(folder)
            page = uploads.setdefault((user.group(1) if user else "", when[:10]), [when, when, {}])
            page[1] = when
            page[2][re.sub(r"\[\d+\]", "", name)] = True
        if _SYSTEM.search(path):
            continue
        key = _key(row)
        if extension in _ARCHIVES:
            archive = archives.setdefault(key, [path, when, when])
            archive[2] = when
        if made and key not in seen:
            seen.add(key)
            if extension in _DATA:
                created.append((when, folder, extension))
            if path in deleted and extension in _DOCUMENTS | _PROGRAMS:
                gone_at, old = deleted.pop(path)
                if _minutes_apart(gone_at, when) <= _REMADE_MINUTES:
                    remade[path] = (gone_at, when, old, key)
        if gone and extension in _DOCUMENTS | _PROGRAMS:
            deleted[path] = (when, key)

    wanted = set(archives) | {k for _, _, old, new in remade.values() for k in (old, new)}
    sizes = _sizes(mft_csv, wanted) if mft_csv and wanted else {}

    items = _gathered(created, name_of)
    packed: dict[str, list[tuple[str, str, int | None]]] = defaultdict(list)
    for key, (path, start, end) in archives.items():
        size = sizes.get(key)
        if size is None or size >= _LARGE_BYTES:
            packed[path].append((start, end, size))
    for path, made_times in packed.items():
        known = [s for _, _, s in made_times if s is not None]
        items.append(_item(
            min(t[0] for t in made_times), "large archive", path,
            runs=f"{max(known)} bytes" if known else "size no longer recorded",
            source="file change journal", source_file=name_of, count=len(made_times),
            last=max(t[1] for t in made_times)))
    for path, (gone_at, made_at, old, new) in remade.items():
        before, after = sizes.get(old), sizes.get(new)
        items.append(_item(
            gone_at, "deleted and made again under the same name", path,
            runs=f"before {before if before is not None else 'unknown'} bytes, "
                 f"after {after if after is not None else 'unknown'} bytes",
            source="file change journal", source_file=name_of, last=made_at))
    for (user, _), (start, end, names) in uploads.items():
        items.append(_item(start, "upload page in the browser cache", ", ".join(names)[:300], user,
                           "cached web files with 'upload' in the name; what was sent is not recorded",
                           "file change journal", name_of, count=len(names), last=end))
    items += _wiped(journal, renamed)
    if mft_csv:
        items += _old_archives(mft_csv, first)
    return items


def _wiped(journal: Path, renamed: set[tuple[int, int]]) -> list[dict[str, Any]]:
    """Files changed, renamed to one repeated letter, then deleted, by folder and hour."""
    if not renamed:
        return []
    files: dict[tuple[int, int], dict[str, Any]] = {}
    for row in _csv_rows(journal):
        key = _key(row)
        if key not in renamed:
            continue
        reasons = row.get("UpdateReasons") or ""
        name = row.get("Name") or ""
        state = files.setdefault(key, {"name": "", "folder": "", "changed": False, "gone": ""})
        if "DataOverwrite" in reasons or "DataTruncation" in reasons:
            state["changed"] = True
        if "RenameOldName" in reasons and not state["name"] and not usn._WIPE_NAME.search(name):
            state["name"], state["folder"] = name, row.get("ParentPath") or ""
        if "FileDelete" in reasons:
            state["gone"] = (row.get("UpdateTimestamp") or "")[:19]
    groups: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for state in files.values():
        if state["changed"] and state["gone"] and state["name"]:
            groups[(state["folder"], state["gone"][:13])].append((state["gone"], state["name"]))
    items = []
    for (folder, _), found in groups.items():
        found.sort()
        names = ", ".join(n for _, n in found[:12]) + (" ..." if len(found) > 12 else "")
        items.append(_item(found[0][0], "wiped", folder or "(folder not known)", runs=names,
                           source="file change journal", source_file=str(journal),
                           count=len(found), last=found[-1][0]))
    return items


def from_hive_rows(rows: Iterable[dict[str, str]], user: str, source_file: str) -> list[dict[str, Any]]:
    """Typed web addresses and connected shares, from RECmd's rows for one user."""
    items, shares = [], set()
    for row in rows:
        category = row.get("Category") or ""
        key = row.get("KeyPath") or ""
        value, data = row.get("ValueName") or "", (row.get("ValueData") or "").strip()
        written = (row.get("LastWriteTimestamp") or "").strip()
        if category == "Web" and re.match(r"url\d+$", value) and data:
            if "go.microsoft.com/fwlink" in data:
                continue  # Internet Explorer puts this there itself
            # The key's time belongs to the newest address only.
            items.append(_item(written if value == "url1" else "", "typed web address", data, user,
                               f"typed in Internet Explorer ({value})", "user registry", source_file))
        elif category == "Network":
            leaf = key.rstrip("\\").rsplit("\\", 1)[-1]
            if value == "RemotePath" and data:
                items.append(_item(written, "network drive or share", data, user,
                                   f"drive {leaf.upper()}:", "user registry", source_file))
            elif leaf.startswith("##") and leaf not in shares:
                shares.add(leaf)
                items.append(_item(written, "network drive or share", leaf.replace("#", "\\"), user,
                                   "share connected", "user registry", source_file))
    return items


def upload_commands(commands: Iterable[tuple[str, str, str, str]]) -> list[dict[str, Any]]:
    """commands: (time, account, text, source file)."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for when, account, text, source_file in commands:
        for match in _UPLOAD_COMMAND.finditer(text):
            excerpt = " ".join(text[max(0, match.start() - 80):match.end() + 150].split())
            key = (account.lower(), excerpt)
            if key in found:
                found[key]["count"] += 1
                found[key]["time_utc"] = min(found[key]["time_utc"] or when[:19], when[:19])
                found[key]["last_time_utc"] = max(found[key]["last_time_utc"], when[:19])
            else:
                found[key] = _item(when, "command that sends a file", excerpt, account, "",
                                   "command text", source_file)
    return list(found.values())


class Commands:
    """Keeps the event rows whose command text sends a file."""

    def __init__(self) -> None:
        self.found: list[tuple[str, str, str, str]] = []

    def add(self, row: dict[str, str], source_file: str) -> None:
        eid = (row.get("EventId") or "").strip()
        if eid not in ("1", "4103", "4104", "4688"):
            return
        data = outbound.payload(row)
        if eid == "4104":
            text = outbound._code(data.get("ScriptBlockText", ""))
        elif eid == "4103":
            text = data.get("Payload", "")
        else:
            text = data.get("CommandLine", "")
        if _UPLOAD_COMMAND.search(text):
            account = (data.get("SubjectUserName") or data.get("User") or row.get("UserName") or "")
            self.found.append(((row.get("TimeCreated") or "").strip(), account, text, source_file))

    def add_text_files(self, folder: Path) -> None:
        """PowerShell history and transcripts. Their times are local, so none is given."""
        for path in sorted(folder.rglob("*.txt")) if folder.is_dir() else []:
            raw = path.read_bytes()
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig",
                              errors="replace")
            user = path.relative_to(folder).parts[0]
            self.found += [("", user, line, str(path)) for line in text.splitlines()
                           if _UPLOAD_COMMAND.search(line)]


def _mftecmd(source: Path, out_dir: Path, name: str, mft: Path | None = None) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = f" -m {shlex.quote(str(mft))}" if mft else ""
    run_tool(f"{usn.MFTECMD_BIN} -f {shlex.quote(str(source))}{paths} "
             f"--csv {shlex.quote(str(out_dir))} --csvf {name}",
             timeout=900 + 5 * (source.stat().st_size // (1024 * 1024)))
    written = out_dir / name
    if not written.is_file():
        raise RuntimeError(f"MFTECmd wrote no {name}")
    return written


def _hive_items(analysis: Path, out_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    hives = sorted(p for p in (analysis / "user_hives").rglob("*")
                   if p.is_file() and p.name.lower() == "ntuser.dat")
    if not hives:
        return [], []
    out_dir.mkdir(parents=True, exist_ok=True)
    batch = out_dir / "sending.reb"
    batch.write_text(_HIVE_BATCH, encoding="utf-8")
    items, errors = [], []
    for number, hive in enumerate(hives):
        user = hive.parent.name
        written = out_dir / f"{number:03}.csv"
        try:
            run_tool(f"{RECMD_BIN} -f {shlex.quote(str(hive))} --bn {shlex.quote(str(batch))} "
                     f"--nl --csv {shlex.quote(str(out_dir))} --csvf {written.name}", timeout=600)
            if written.is_file():  # a hive with none of these keys writes nothing
                items += from_hive_rows(_csv_rows(written), user, str(written))
        except Exception as exc:  # one damaged hive must not lose the others
            errors.append(f"registry of {user}: {str(exc)[:200]}")
    return items, errors


def list_movement(analysis: Path, run_dir: Path, commands: Commands) -> tuple[list[dict[str, Any]], list[str], bool]:
    """(items, what was not checked, whether a part failed)."""
    items: list[dict[str, Any]] = []
    not_checked: list[str] = []
    failed = False

    mft_csv = None
    journal, mft = analysis / "UsnJrnl_J", analysis / "MFT"
    try:
        if mft.is_file():
            mft_csv = _mftecmd(mft, run_dir / "files", "mft.csv")
        else:
            not_checked.append("file activity: no file table ($MFT), so sizes are unknown")
        if journal.is_file():
            parsed = _mftecmd(journal, run_dir / "files", "journal.csv", mft if mft_csv else None)
            items += from_journal(parsed, mft_csv)
            not_checked.append("file activity: the change journal only goes back so far; older "
                               "gathering, wiping and remaking is not seen")
        else:
            not_checked.append("file activity: the file change journal was not extracted, so "
                               "gathered, remade and wiped files are not listed")
            if mft_csv:
                items += _old_archives(mft_csv, "")
    except Exception as exc:
        failed = True
        not_checked.append(f"file activity: {str(exc)[:300]}")

    try:
        found, errors = _hive_items(analysis, run_dir / "hives")
        items += found
        not_checked += errors
        failed = failed or bool(errors)
        commands.add_text_files(analysis / "ps_history")
    except OSError as exc:
        failed = True
        not_checked.append(f"file activity: {exc}")
    items += upload_commands(commands.found)
    not_checked.append("file activity: uploads made inside a browser or a program leave no command; "
                       "browser history and network use records are not read, and caches with "
                       "unreadable file names show no upload page")
    return sorted(items, key=lambda i: (i["time_utc"], i["kind"], i["name"])), not_checked, failed
