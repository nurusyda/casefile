"""
parse_powershell_text() -- PowerShell history files and transcripts.

These are plain text files, so no other parser reads them: PSReadLine history
(every command typed, without times) and transcripts (what was typed and what
it did, one file per session).  Every line goes to a CSV so that a finding can
quote it.  A transcript's start time is the computer's LOCAL time, not UTC.
"""
from __future__ import annotations

import re
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from mcp_server.tools._shared import (
    PathConfinementError,
    _enforce_case_root,
    audit_log,
    write_result_csv,
)
from mcp_server.tools.event_logs import _word_patterns

TOOL_NAME = "parse_powershell_text"
_MAX_FILE_BYTES = 20 * 1024 * 1024
_MAX_RESULTS = 800
_MAX_TEXT = 300  # characters of a line returned to the LLM; the CSV has it all
_HEADER = {
    "started_local": re.compile(r"^Start time: (\d{14})", re.MULTILINE),
    "username": re.compile(r"^Username: (.+)$", re.MULTILINE),
    "run_as": re.compile(r"^RunAs User: (.+)$", re.MULTILINE),
    "machine": re.compile(r"^Machine: (.+)$", re.MULTILINE),
}
# What was asked for: a prompt line, or a parameter a command was given.
_COMMAND_LINE = re.compile(r"^(PS[ >]|>> ParameterBinding\()")


def _decode(data: bytes) -> str:
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding, "replace").replace("\x00", "")


def _read(path: Path, base: Path) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """(what the file is, one row per line that is not empty)."""
    _enforce_case_root(path)
    if path.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError("too large")
    text = _decode(path.read_bytes())
    parts = path.relative_to(base).parts
    head = text[:2000]
    info = {
        "file": "/".join(parts),
        "user_folder": parts[0] if len(parts) > 1 else "",
        "kind": "transcript" if "PowerShell transcript start" in head else
                "history" if path.name.lower().endswith("_history.txt") else "text",
        **{name: (m.group(1).strip() if (m := rx.search(head)) else "") for name, rx in _HEADER.items()},
    }
    rows = [{**info, "line": number, "text": line.strip()}
            for number, line in enumerate(text.splitlines(), 1) if line.strip()]
    return info, rows


def parse_powershell_text(
    ps_dir: str,
    contains: Optional[list[str]] = None,
    max_results: int = _MAX_RESULTS,
) -> dict[str, Any]:
    """Read every PowerShell history file and transcript under a folder.

    ps_dir: the case's analysis/ps_history folder (one subfolder per user).
    contains: return only the lines holding all these words or names. Every line
        of every file is searched. Without it, the distinct command lines and
        their parameters are returned, with how often each appears.

    A transcript's "started_local" is the computer's local time, NOT UTC.
    To cite a line, quote its "text" and "file" cells with tool
    "parse_powershell_text" and this call's invocation_id.
    """
    invocation_id = str(uuid.uuid4())
    t_start = time.monotonic()
    cmd = f"parse_powershell_text(ps_dir={ps_dir!r}, contains={contains!r})"

    def _log(returncode: int, count: int, error: str = "", **extra: Any) -> None:
        audit_log(tool=TOOL_NAME, invocation_id=invocation_id, cmd=cmd, returncode=returncode,
                  stdout_lines=count, stderr_excerpt=error, parsed_record_count=count,
                  duration_ms=int((time.monotonic() - t_start) * 1000), extra=extra or None)

    def _fail(error: str) -> dict[str, Any]:
        _log(1, 0, error)
        return {"invocation_id": invocation_id, "tool": TOOL_NAME, "error": error,
                "files": [], "lines": [], "failed_files": []}

    base = Path(ps_dir).resolve()
    try:
        _enforce_case_root(base)
    except PathConfinementError as exc:
        return _fail(str(exc))
    if not base.is_dir():
        return _fail(f"folder not found: {ps_dir}")

    files: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    failed: list[str] = []
    for path in sorted(base.rglob("*")):
        if path.suffix.lower() != ".txt" or path.is_symlink() or not path.is_file():
            continue
        try:
            info, found = _read(path, base)
        except (OSError, ValueError) as exc:
            failed.append(f"{path.name}: {exc}")
            continue
        files.append({**info, "lines": len(found)})
        rows += found
    if failed and not files:
        return _fail(f"no file could be read. {failed[0]}")

    words = _word_patterns(contains or [])
    if words:
        chosen = [{**r, "times": 1} for r in rows if all(w.search(r["text"]) for w in words)]
    else:
        seen: dict[tuple[str, str], dict[str, Any]] = {}
        for row in sorted(rows, key=lambda r: (r["started_local"], r["file"], r["line"])):
            if row["kind"] != "history" and not _COMMAND_LINE.match(row["text"]):
                continue
            key = (row["user_folder"], row["text"])
            if key in seen:
                seen[key]["times"] += 1
            else:
                seen[key] = {**row, "times": 1}
        chosen = list(seen.values())

    saved = write_result_csv("ps_text", f"ps_{invocation_id}.csv", rows)
    search = ({"contains": contains, "all_records": not failed, "matches": len(chosen),
               "first_utc": "", "last_utc": ""} if words else None)
    _log(0, len(rows), csv_files=saved, failed_files=failed, **({"search": search} if search else {}))

    keys = ("file", "user_folder", "started_local", "line", "text", "times")
    return {
        "invocation_id": invocation_id,
        "tool": TOOL_NAME,
        "error": None,
        "files": files,
        "total_lines": len(rows),
        "total_matching": len(chosen),
        "lines": [{**{k: r[k] for k in keys}, "text": r["text"][:_MAX_TEXT]}
                  for r in chosen[:max_results]],
        "capped": len(chosen) > max_results,
        "failed_files": failed,
        "csv_file": saved[0] if saved else None,
        **({"search": search} if search else {}),
        "analyst_note": "Times here are the computer's local time, not UTC. History files have no times.",
    }
