"""Reuse a finished change list when nothing it was made from has changed.

The list takes a long time on a large server and is asked for three times in a
run: by the investigation, for the group answers and for the report.

What a list was made from is noted in the call log, which the AI cannot write,
and the saved files must still match the hashes noted there. A list is only
noted when every part of it ran, so a failed or unfinished one is never reused.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Optional

from mcp_server.tools import _shared
from mcp_server.tools.event_logs import EVTXECMD_BIN
from mcp_server.tools.hayabusa import HAYABUSA_BIN, RULES_CONFIG, RULES_DIR
from mcp_server.tools.registry import RECMD_BIN


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _code_hash() -> str:
    root = Path(__file__).resolve().parent.parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        digest.update(f"{path.relative_to(root)}\0{file_hash(path)}\n".encode())
    return digest.hexdigest()


# Taken when the server loads: the code that is running, not what is on disk later.
_CODE = _code_hash()

# The parsers with their maps, and the scanner with its rules.
TOOL_PATHS = [Path(EVTXECMD_BIN.split()[-1]).parent, Path(RECMD_BIN.split()[-1]).parent,
              Path(HAYABUSA_BIN), Path(RULES_DIR), Path(RULES_CONFIG)]


_INPUTS = ("evtx", "Tasks", "Startup", "OBJECTS.DATA", "MFT", "UsnJrnl_J", "ps_history")


def _stamps(path: Path) -> list[tuple]:
    """Name, size and time of every file: enough to show that a tool changed."""
    if path.is_file():
        files = [path]
    elif path.is_dir():
        files = sorted(p for p in path.rglob("*") if p.is_file())
    else:
        return [(str(path), "missing")]
    return [(str(p), p.stat().st_size, p.stat().st_mtime_ns) for p in files]


def _is_hive(path: Path) -> bool:
    if path.suffix.lower() in (".log1", ".log2"):  # a hive's own change log
        return True
    with path.open("rb") as fh:
        return fh.read(4) == b"regf"


def _evidence(analysis: Path) -> list:
    """The contents of every file the list is made from."""
    present = [(analysis / name).exists() for name in _INPUTS]
    found: list[tuple] = []
    for folder, _, names in os.walk(analysis):
        for name in names:
            path = Path(folder) / name
            if not path.is_file():
                continue
            top = path.relative_to(analysis).parts[0]
            # The registry parser reads hives wherever they are in the folder.
            if top in _INPUTS or _is_hive(path):
                # The list takes a start-up file's time from the file itself.
                when = path.stat().st_mtime_ns if top == "Startup" else 0
                found.append((str(path.relative_to(analysis)), file_hash(path), when))
    return [present, sorted(found)]


def key(analysis: Path, since: Optional[str], until: Optional[str]) -> Optional[str]:
    """One value for the evidence, the code and the settings; None if unreadable."""
    try:
        parts = {"folder": str(analysis), "code": _CODE,
                 "settings": [since, until, _shared._load_case_iocs()],
                 "tools": [_stamps(p) for p in TOOL_PATHS], "evidence": _evidence(analysis)}
    except OSError:
        return None
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def find(wanted: str) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
    """(log entry, result) of the newest finished list made from `wanted`."""
    try:
        with _shared._audit_file().open(encoding="utf-8", errors="replace") as fh:
            lines = [line for line in fh if wanted in line]
    except OSError:
        return None
    for line in reversed(lines):
        try:
            entry = json.loads(line)
            if entry.get("returncode") != 0 or entry.get("reuse_key") != wanted:
                continue
            for path, digest in entry["saved"].items():
                _shared._enforce_case_root(Path(path))
                if file_hash(Path(path)) != digest:
                    raise ValueError("a saved file changed")
            result = json.loads(Path(entry["result_file"]).read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError, _shared.PathConfinementError):
            continue
        return entry, result
    return None
