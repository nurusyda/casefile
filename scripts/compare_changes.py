#!/usr/bin/env python3
"""compare_changes.py -- what changed, and what computers have in common.

Works on the change lists that list_persistence writes. Code only, no AI.

What is new or gone since an earlier list of the same computer:
    python3 scripts/compare_changes.py diff  BEFORE  AFTER
What two or more computers share:
    python3 scripts/compare_changes.py link  CASE  CASE [CASE ...]

Each argument is a changes_*.csv file or a case folder (its newest list is used).
Shared things are leads, not proof: company software is shared too.
"""
import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

_GENERIC_ACCOUNTS = {"system", "localsystem", "local service", "network service",
                     "localservice", "networkservice", "administrator", ""}
_ORDINARY_PROGRAMS = {"svchost.exe", "cmd.exe", "powershell.exe", "rundll32.exe", "msiexec.exe",
                      "conhost.exe", "explorer.exe", "taskhostw.exe", "dllhost.exe"}
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_PROGRAM = re.compile(r"[\w$.-]+\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|scr)(?![\w.])", re.IGNORECASE)


def load(source: str) -> list[dict[str, str]]:
    path = Path(source)
    if path.is_dir():
        lists = sorted(path.glob("analysis/changes_out/changes_*.csv"), key=lambda p: p.stat().st_mtime)
        if not lists:
            raise ValueError(f"no change list in {source}; run the report for that case first")
        path = lists[-1]
    csv.field_size_limit(10**9)
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def _key(row: dict[str, str]) -> tuple[str, str, str]:
    name = re.sub(r"_[0-9a-f]{4,8}$", "", row["name"].lower())  # per-logon service suffix
    return row["kind"], name, row["runs"].lower()


def diff(before: list[dict], after: list[dict]) -> tuple[list[dict], list[dict]]:
    """(new, gone) entries."""
    old, new = {_key(r) for r in before}, {_key(r) for r in after}
    return ([r for r in after if _key(r) not in old], [r for r in before if _key(r) not in new])


def _leads(row: dict[str, str]) -> set[tuple[str, str]]:
    """The things in one entry worth looking for on another computer."""
    text = f"{row['name']} {row['runs']}"
    leads = {("address", ip) for ip in _IP.findall(text)
             if not ip.startswith(("127.", "0.", "255."))}
    leads |= {("program", p.lower()) for p in _PROGRAM.findall(text)
              if p.lower() not in _ORDINARY_PROGRAMS}
    account = row["account"].rsplit("\\", 1)[-1].strip().lower()
    if account not in _GENERIC_ACCOUNTS and not account.endswith("$") and len(account) >= 3:
        leads.add(("account", account))
    if not row["name"].lower().startswith("\\microsoft\\") and row["kind"] != "remote PowerShell command":
        leads.add(("name", re.sub(r"_[0-9a-f]{4,8}$", "", row["name"].lower())))
    return leads


def link(lists: dict[str, list[dict]]) -> list[tuple[str, str, dict[str, str]]]:
    """(type, value, {computer: first time}) for things on two or more computers."""
    seen: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    for computer, rows in lists.items():
        for row in rows:
            for lead in _leads(row):
                first = seen[lead].get(computer)
                if first is None or row["time_utc"] < first:
                    seen[lead][computer] = row["time_utc"]
    shared = [(kind, value, where) for (kind, value), where in seen.items() if len(where) > 1]
    return sorted(shared, key=lambda s: (s[0], -len(s[2]), s[1]))


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[0] not in ("diff", "link") or (argv[0] == "diff" and len(argv) != 3):
        print(__doc__, file=sys.stderr)
        return 1
    try:
        if argv[0] == "diff":
            new, gone = diff(load(argv[1]), load(argv[2]))
            for label, rows in (("NEW", new), ("GONE", gone)):
                print(f"{label}: {len(rows)}")
                for r in rows:
                    print(f"  {r['time_utc'][:19]} | {r['kind']} | {r['name'][:80]} | {r['runs'][:100]}")
        else:
            names = {Path(a).name if Path(a).is_dir() else a: a for a in argv[1:]}
            if len(names) < 2:
                raise ValueError("give two or more different computers")
            shared = link({name: load(source) for name, source in names.items()})
            print(f"{len(shared)} things appear on more than one computer")
            for kind, value, where in shared:
                when = "; ".join(f"{c} {t[:19]}".strip() for c, t in sorted(where.items()))
                print(f"  {kind}: {value[:80]} | {when}")
    except (OSError, ValueError, KeyError, csv.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
