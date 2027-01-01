"""
groups.py -- the code-made lists as groups that each need an answer.

One group is one other computer, one rule warning, or the entries created or set
to start that differ only in random-looking names.  Code makes the groups, so
which things need an answer does not depend on the AI.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

ANSWERS = ("bad", "normal", "unknown")
SECTIONS = {"O": "other computers", "R": "rule warnings",
            "F": "data gathered, packed, sent or wiped", "P": "created or set to start"}
# GUIDs, and hex with a digit in it that is long enough to be a random name.
_RANDOM = re.compile(r"(?<![a-z0-9])(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
                     r"|(?=[a-f]*[0-9])[0-9a-f]{5,})(?![a-z0-9])")


def _shape(text: str) -> str:
    return _RANDOM.sub("#", (text or "").lower())


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value).encode("utf-8", "replace")).hexdigest()


def _key(row: dict[str, str]) -> tuple[str, ...]:
    kind = row.get("kind", "")
    if kind.startswith("outbound: "):
        return "O", row.get("name", "")
    if kind.startswith("rule warning"):
        return "R", kind, row.get("name", "")
    if kind.startswith("files: "):
        # Folders a few levels down belong together: one wipe, one group.
        name = row.get("name", "")
        if kind == "files: wiped":
            name = "\\".join(name.split("\\")[:4])
        return "F", kind, _shape(name), row.get("account", "").lower()
    return ("P", kind, _shape(row.get("name", "")), _shape(row.get("runs", "")),
            row.get("account", "").lower())


def _member(row: dict[str, str]) -> list[str]:
    """What an answer was about. A rule's example text is left out: it can vary."""
    fields = ("kind", "name") if row.get("kind", "").startswith("rule warning") else (
        "kind", "name", "account", "runs")
    return [row.get(f, "") for f in fields]


def group_rows(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    """[{id, section, rows, entries}], other computers and warnings first."""
    grouped: dict[tuple[str, ...], list[dict[str, str]]] = {}
    for row in rows:
        grouped.setdefault(_key(row), []).append(row)
    groups = [{"id": f"{key[0]}-{_digest(key)[:8]}", "section": SECTIONS[key[0]], "rows": members,
               # Changes when the group's entries change, so an old answer is not reused.
               "entries": _digest(sorted(_member(r) for r in members))[:16]}
              for key, members in grouped.items()]
    order = list(SECTIONS.values())
    return sorted(groups, key=lambda g: order.index(g["section"]))


def answered(groups: list[dict[str, Any]], saved: Any) -> dict[str, dict[str, Any]]:
    """The saved answers that are complete and still about the same entries."""
    saved = saved.get("answers") if isinstance(saved, dict) else None
    found = {}
    for group in groups:
        item = saved.get(group["id"]) if isinstance(saved, dict) else None
        if (isinstance(item, dict) and item.get("answer") in ANSWERS
                and str(item.get("reason", "")).strip()
                and item.get("entries") == group["entries"]):
            found[group["id"]] = item
    return found
