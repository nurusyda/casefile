"""
"first", "earliest", "only" or "never" say something about ALL the records.
The proof check can only show that a quoted row exists, so these words need a
search of every record.  Without one, write "first one seen", "not seen".

What code can check: that a cited call searched every record, and for first,
earliest and latest that the quoted time is that search's first or last match.
It cannot check that the search looked for the right thing.
"""
from __future__ import annotations

import json
import re
from typing import Any

_WORDS = re.compile(r"(?<![\w-])(first|earliest|latest|only|sole|never|always|no other)(?![\w-])",
                    re.IGNORECASE)
# "first one seen", "only logon seen": says it is about what was looked at.
_SEEN = re.compile(r"(?:[ \t]+[\w.$-]+){0,4}?[ \t]+seen(?![\w-])", re.IGNORECASE)
_NOT_EXCUSED = {"never", "always", "no other"}
# Quoted text and paths are evidence, not the writer's own words.
_QUOTED = re.compile(r"\"[^\"\n]*\"|`[^`\n]*`|(?<!\w)'[^'\n]*'(?!\w)|\S*[\\/]\S*")


def unchecked_words(*texts: str) -> list[str]:
    """The words in these texts that claim something about all records."""
    found: list[str] = []
    for text in texts:
        text = _QUOTED.sub(" ", text or "")
        for match in _WORDS.finditer(text):
            word = match.group(1).lower()
            if word == "only" and (re.search(r"\bnot\s+$", text[:match.start()], re.IGNORECASE)
                                   or re.match(r"\s+(if|when)\b", text[match.end():], re.IGNORECASE)):
                continue
            if word not in _NOT_EXCUSED and _SEEN.match(text, match.end()):
                continue
            found.append(word)
    return list(dict.fromkeys(found))


def _values(quote: dict) -> list[str]:
    values = list(quote.get("exact_values") or [])
    if quote.get("exact_value"):
        values.append(quote["exact_value"])
    return [str(v).strip() for v in values]


def unbacked_words(words: list[str], quotes: list[dict], audit_lines) -> list[str]:
    """Those words that no complete search among the cited calls supports."""
    if not words:
        return []
    cited = {q.get("invocation_id") for q in quotes if isinstance(q, dict)}
    searches: dict[str, dict[str, Any]] = {}
    for line in audit_lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        search = entry.get("search")
        if entry.get("invocation_id") in cited and entry.get("returncode") == 0 \
                and isinstance(search, dict) and search.get("all_records"):
            searches[entry["invocation_id"]] = search

    def _quoted_time(field: str) -> bool:
        for quote in quotes:
            when = str(searches.get(quote.get("invocation_id"), {}).get(field) or "")[:19]
            if len(when) == 19 and any(v.startswith(when) for v in _values(quote)):
                return True
        return False

    def _backed(word: str) -> bool:
        if word in ("first", "earliest"):
            return _quoted_time("first_utc")
        if word == "latest":
            return _quoted_time("last_utc")
        return bool(searches)

    return [w for w in words if not _backed(w)]


def refusal(words: list[str]) -> str:
    listed = ", ".join(f'"{w}"' for w in words)
    return (
        f"Not recorded: {listed} says something about ALL the records, and no cited call "
        "searched them all. Either write what was seen (\"first one seen\", \"only one seen\", "
        "\"not seen\") and record it again, or search every record with "
        "parse_event_logs(evtx_path=<the folder with all the logs>, event_ids=[...], "
        "contains=[...]) and quote a row from that call; for first, earliest or latest, the "
        "quoted time must be the search's first_utc or last_utc.")
