"""
outbound.py -- what this computer did to other computers, listed by code.

Read from event logs: logons with a given account (4648), PowerShell and program
command lines that name another computer (4103, 4104, 4688, Sysmon 1), Remote
Desktop connections (1024, 1102) and remote sessions (WinRM 6).
The list makes no judgement: mail, file shares and management tools are in it.
"""
from __future__ import annotations

import html
import json
import re
from typing import Any

EVENT_IDS = [1, 6, 1024, 1102, 4103, 4104, 4648, 4688]
KIND = "outbound: "
_PROVIDERS = {
    ("4648", "Microsoft-Windows-Security-Auditing"),
    ("4688", "Microsoft-Windows-Security-Auditing"),
    ("1", "Microsoft-Windows-Sysmon"),
    ("4103", "Microsoft-Windows-PowerShell"),
    ("4104", "Microsoft-Windows-PowerShell"),
    ("1024", "Microsoft-Windows-TerminalServices-ClientActiveXCore"),
    ("1102", "Microsoft-Windows-TerminalServices-ClientActiveXCore"),
    ("6", "Microsoft-Windows-WinRM"),
}
_HOST = r"[A-Za-z0-9][\w.\-]*"
_Q = "[\"']?"
_COMMANDS = tuple(re.compile(p, re.IGNORECASE | re.MULTILINE) for p in (
    rf"(?<![\w-])-(?:ComputerName|CN)(?!\w)[ \t:]+(?P<t>{_Q}{_HOST}{_Q}(?:[ \t]*,[ \t]*{_Q}{_HOST}{_Q})*)",
    # The computer given without its parameter name.
    rf"\b(?:Enter-PSSession|New-PSSession|Invoke-Command)[ \t]+{_Q}(?P<t>{_HOST}){_Q}(?=[ \t]*(?:$|\r|-|;|\|))",
    rf"\bwmic(?:\.exe)?\b[^\r\n]*?/node:[ \t]*{_Q}(?P<t>@?[\w.\-]+)",
    rf"\bschtasks(?:\.exe)?\b[^\r\n]*?[ \t]/s[ \t]+{_Q}(?P<t>{_HOST})",
    rf"\bmstsc(?:\.exe)?\b[^\r\n]*?/v:[ \t]*{_Q}(?P<t>{_HOST})",
    rf"\bwinrs(?:\.exe)?\b[^\r\n]*?[ \t]-r(?:emote)?:[ \t]*{_Q}(?:https?://)?(?P<t>{_HOST})",
    rf"\bpsexec(?:64)?(?:\.exe)?\b[^\r\n]*?[ \t]\\\\(?P<t>{_HOST})",
    # \\computer\share, and "sc \\computer create".
    rf"(?<![\w\\:])\\\\(?P<t>{_HOST})(?=\\[\w$]|[ \t]+(?:create|start|config|query)\b)",
))
_BLOCK_COMMENT = re.compile(r"<#.*?#>", re.DOTALL)
# A line comment; the parser writes a script's line breaks as ", ".
_LINE_COMMENT = re.compile(r"(?:^|(?<=, ))[ \t]*#(?!>)[^\r\n]*?(?=, |\r|$)", re.MULTILINE)
_CMDLET = re.compile(r"\b[A-Za-z]+-[A-Za-z]+\b")
_BINDING = re.compile(r'ParameterBinding\(([\w-]+)\): name="(?:ComputerName|CN|ConnectionUri)"; value="([^"]*)"')
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_NOT_A_COMPUTER = {"", ".", "-", "localhost", "::1", "0.0.0.0", "true", "false"}


def payload(row: dict[str, str]) -> dict[str, str]:
    """The named fields of an event's Payload, or {} if it cannot be read."""
    try:
        data = json.loads(row.get("Payload") or "")["EventData"]["Data"]
        data = data if isinstance(data, list) else [data]
        return {d["@Name"]: str(d.get("#text", "")) for d in data if "@Name" in d}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}


def _host(value: str) -> str:
    """'DC01.example.org:135' and 'http://dc01/wsman' are both 'dc01'."""
    value = value.strip().strip("\"'").lower()
    value = re.sub(r"^\w+://", "", value).split("/")[0]
    if value.count(":") == 1:
        value = value.split(":")[0]
    value = value.rstrip(".")
    if _IPV4.fullmatch(value) or value.startswith("@"):
        return value
    return value.split(".")[0].rstrip("$")


# What a script says to the user is not a command it ran.
_MESSAGE = re.compile(r"\b(?:throw|Write-(?:Warning|Verbose|Debug|Error|Host|Output))\b[ \t]+"
                      r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*')", re.IGNORECASE)


def _code(script: str) -> str:
    """A script block without its comments, whose examples name made-up computers.

    The parser leaves < and > as &lt; and &gt;. A long script is logged in parts,
    so a comment can start in one part and end in another.
    """
    text = _BLOCK_COMMENT.sub("", html.unescape(script))
    if "#>" in text:  # this part began inside a comment
        text = text.split("#>", 1)[1]
    text = text.split("<#", 1)[0]  # and this one ends inside a comment
    return _MESSAGE.sub("", _LINE_COMMENT.sub("", text))


def _account(domain: str, user: str) -> str:
    domain = (domain or "").split(".")[0].lower()
    user = (user or "").lower()
    return "" if user in ("", "-") else f"{domain}\\{user}" if domain else user


def _excerpt(text: str, start: int, end: int) -> tuple[str, str]:
    """(command word, the line holding the match), long lines cut in the middle."""
    left = text.rfind("\n", 0, start) + 1
    right = text.find("\n", end)
    line = text[left:len(text) if right < 0 else right].strip()
    cmdlet = _CMDLET.search(line)
    word = cmdlet.group(0) if cmdlet else (line.split() or [""])[0].rsplit("\\", 1)[-1]
    if len(line) > 200:
        line = f"{line[:90]} ... {text[max(left, start - 40):end + 50].strip()}"
    return word, line


class Outbound:
    """Feed it every event row, then ask for the merged list."""

    def __init__(self) -> None:
        self._hits: list[tuple[str, ...]] = []
        self._own: set[str] = set()
        self._sids: dict[str, str] = {}
        self._names: dict[str, set[str]] = {}  # address -> computer names seen with it

    def _hit(self, row: dict, how: str, target: str, account: str, what: str, key: str,
             source_file: str) -> None:
        self._hits.append(((row.get("TimeCreated") or "").strip(), how, _host(target), account,
                           what.strip()[:300], key.lower(), f"event {row.get('EventId')}", source_file))

    def _from_text(self, row: dict, how: str, text: str, account: str, source_file: str,
                   program: str = "") -> None:
        for pattern in _COMMANDS:
            for match in pattern.finditer(text):
                word, line = _excerpt(text, match.start(), match.end())
                for target in match.group("t").split(","):
                    self._hit(row, how, target, account, line, program or word, source_file)

    def add(self, row: dict[str, str], source_file: str) -> None:
        computer = _host(row.get("Computer") or "")
        if computer:
            self._own.add(computer)
        eid = (row.get("EventId") or "").strip()
        if (eid, (row.get("Provider") or "").strip()) not in _PROVIDERS:
            return
        d = payload(row)
        sid = (row.get("UserId") or "").strip()
        if eid == "4648":
            used = _account(d.get("TargetDomainName", ""), d.get("TargetUserName", ""))
            runner = _account(d.get("SubjectDomainName", ""), d.get("SubjectUserName", ""))
            if runner and d.get("SubjectUserSid") and not runner.endswith("$"):
                self._sids[d["SubjectUserSid"]] = runner
            target = d.get("TargetServerName", "")
            address = d.get("IpAddress", "")
            if address not in ("", "-") and d.get("IpPort") not in ("", "0", "-"):
                name = _host(target)
                if not _IPV4.fullmatch(name) and name not in _NOT_A_COMPUTER:
                    self._names.setdefault(address.replace("::ffff:", ""), set()).add(name)
            program = d.get("ProcessName", "").rsplit("\\", 1)[-1]
            program = "" if program == "-" else program
            what = program
            if runner and runner != used and not runner.endswith("$"):
                what = f"{program} run by {runner}".strip()
            self._hit(row, "logon with a given account", target, used, what, what, source_file)
        elif eid == "4103":
            text = d.get("Payload", "")
            for match in _BINDING.finditer(text):
                command, value = match.groups()
                for target in value.split(","):
                    self._hit(row, "PowerShell command", target, (row.get("UserName") or "").lower(),
                              f"{command} -ComputerName {value}", command, source_file)
        elif eid == "4104":
            self._from_text(row, "PowerShell command", _code(d.get("ScriptBlockText", "")),
                            sid, source_file)
        elif eid in ("1", "4688"):
            program = (d.get("Image") or d.get("NewProcessName") or "").rsplit("\\", 1)[-1]
            user = (_account(d.get("SubjectDomainName", ""), d.get("SubjectUserName", ""))
                    or d.get("User", "").lower())
            self._from_text(row, "command line", d.get("CommandLine", ""), user, source_file, program)
        elif eid in ("1024", "1102"):
            self._hit(row, "Remote Desktop", d.get("Value", ""), sid, "", "", source_file)
        else:  # WinRM 6
            self._hit(row, "remote session (WinRM)", d.get("connection", ""), sid, "", "", source_file)

    def rows(self) -> list[dict[str, Any]]:
        """One row per computer, way, account and command, ordered by computer."""
        address_name = {a: next(iter(n)) for a, n in self._names.items() if len(n) == 1}
        name_addresses: dict[str, set[str]] = {}
        for address, name in address_name.items():
            name_addresses.setdefault(name, set()).add(address)
        merged: dict[tuple[str, ...], dict[str, Any]] = {}
        for time, how, target, account, what, key, source, source_file in sorted(self._hits):
            target = address_name.get(target, target)
            if target in _NOT_A_COMPUTER or target.startswith("127.") or target in self._own:
                continue
            account = self._sids.get(account, account)
            group = (target, how, account, key)
            if group in merged:
                merged[group]["count"] += 1
                merged[group]["last_time_utc"] = time
                continue
            merged[group] = {
                # Name and address apart, so a finding can quote the name alone.
                "time_utc": time, "kind": KIND + how, "name": target,
                "address": ", ".join(sorted(name_addresses.get(target, ()))[:3]),
                "account": account, "runs": what, "count": 1, "last_time_utc": time,
                "source": source, "source_file": source_file,
            }
        return sorted(merged.values(), key=lambda r: (r["name"], r["time_utc"], r["kind"]))
