#!/usr/bin/env python3
"""generate_html_report.py -- one readable report for one case.

Writes <case>/reports/report.html with the timeline, the findings and the rows
that prove them, everything code found that was created or set to start, and
what was not checked. It also lists what the computer did to other computers.

Usage:
    CASEFILE_CASE_DIR=<case> python3 scripts/generate_html_report.py

Exit codes: 0 report written, 1 error (message on stderr).

Every string here can come from evidence an attacker wrote, so all of it is
escaped and the page loads nothing from anywhere.
"""
import csv
import json
import os
import re
import sys
from datetime import datetime, timezone
from html import escape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp_server.tools.changes import list_persistence  # noqa: E402
from mcp_server.tools.groups import answered, group_rows  # noqa: E402
from mcp_server.tools.wording import unchecked_words  # noqa: E402
from mcp_server.tools.grounding import (  # noqa: E402
    _quoted_contains,
    _quoted_values,
    _verify_exact_value_in_csv,
)

_MAX_LISTED = 2000
# A report gets shared. A long key after -k (remote access tools take their
# licence this way) is hidden on the page; the CSVs keep the original.
# Service group names after "svchost -k" have no digits, so they stay.
_KEY_ARGUMENT = re.compile(r"(?<= -k )(?=[^\s<]*\d)[^\s<]{12,}")

# Audit tool name prefix -> what it reads.
_SOURCES = {
    "EvtxECmd": "event logs",
    "RECmd": "registry",
    "MFTECmd": "file table ($MFT)",
    "AmcacheParser": "Amcache",
    "pyscca": "Prefetch",
    "Volatility3": "memory",
    "parse_hayabusa": "Sigma rules over event logs (Hayabusa)",
    "SBECmd": "shellbags",
    "LECmd": "shortcut files",
    "JLECmd": "jump lists",
    "parse_usn_journal": "file change journal ($UsnJrnl)",
}

_LABELS = {
    "GROUNDED": ("proven", "ok"),
    "ATTESTED_ONLY": ("seen, not proven", "mid"),
    "UNGROUNDED": ("nothing to check", "bad"),
    "CONTRADICTED": ("not in the evidence", "bad"),
    "INFERRED_LABELED": ("stated as a guess", "mid"),
}

_CSS = """
:root{--bg:#f5f7f9;--card:#fff;--ink:#17202a;--mut:#56636f;--line:#d5dce3;--ok:#1d6b43;--mid:#855500;--bad:#9d2b25;color-scheme:light dark}
@media(prefers-color-scheme:dark){:root{--bg:#12171d;--card:#1a2129;--ink:#e4e9ee;--mut:#98a6b3;--line:#2d3844;--ok:#80d3a4;--mid:#eec36a;--bad:#f29b95}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:28px 18px 60px;overflow-wrap:anywhere}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:34px 0 10px}h3{font-size:15px;margin:0 0 6px}
.mut{color:var(--mut)}article{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:14px 16px;margin-bottom:10px}
.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;vertical-align:top;padding:6px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600}.ok{color:var(--ok)}.mid{color:var(--mid)}.bad{color:var(--bad)}
.tag{font:600 12px ui-monospace,monospace}summary{cursor:pointer;color:var(--mut);font-size:13px}
td:first-child{white-space:nowrap}
.alarm{border:5px solid var(--bad);border-radius:8px;background:var(--card);padding:16px 18px;margin:18px 0}
.alarm h2{color:var(--bad);font-size:30px;line-height:1.2;margin:0 0 8px}
"""

# Not forensic tools: a refused finding is not a part of the evidence left unread.
_NOT_TOOLS = {"record_finding", "record_timeline_event", "approve_finding", "provenance_tag"}
_ALARM = "TOOLS FAILED: WHAT THEY READ IS NOT COVERED"
_MARK, _END = "<!-- casefile-warnings -->", "<!-- /casefile-warnings -->"


def _load(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _audit(path: Path) -> dict[str, dict]:
    entries = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                entry = json.loads(line)
                entries[entry["invocation_id"]] = entry
            except (ValueError, KeyError, TypeError):
                continue
    except OSError:
        pass
    return entries


def _reason(why: str) -> str:
    """One readable line: not a whole command line or a progress bar."""
    why = " ".join(why.split())
    if timed := re.search(r"timed out after \d+ ?(?:seconds|s\b)", why):
        return timed.group()
    if why.startswith("Command '") or "Progress:" in why:
        return "stopped with an error (details in audit/mcp.jsonl)"
    return why if len(why) <= 200 else why[:200] + " ..."


def _which(entry: dict) -> str:
    """The tool, with the memory plugin: one plugin working says nothing of another."""
    plugin = entry.get("plugin")
    return f"{entry.get('tool')} {plugin}" if plugin else str(entry.get("tool"))


def _failures(audit: dict) -> list[str]:
    """One line for each way a tool failed, fully or in part, oldest first."""
    entries = [e for e in audit.values() if e.get("tool") not in _NOT_TOOLS]
    lines: dict[tuple[str, str], int] = {}
    for position, entry in enumerate(entries):
        unread = entry.get("failed_files") or []
        if entry.get("returncode") not in (0, None):
            why = str(entry.get("error") or entry.get("stderr_excerpt") or "no reason recorded")
        elif unread:
            why = f"{len(unread)} file(s) could not be read: {'; '.join(map(str, unread[:3]))}"
        else:
            continue
        lines[(_which(entry), _reason(why))] = position
    out = []
    for (tool, why), position in lines.items():
        later = any(_which(e) == tool and e.get("returncode") == 0 and not e.get("failed_files")
                    for e in entries[position + 1:])
        reads = next((what for prefix, what in _SOURCES.items() if tool.startswith(prefix)), "")
        name = f"{reads[0].upper()}{reads[1:]} ({tool})" if reads else tool
        out.append(f"{name}: {why}" + (" (a later call of this tool worked)" if later else ""))
    return out


def _mark_written_reports(reports: Path, failed: list[str]) -> None:
    """Put the warnings at the top of the investigation's own written reports."""
    for path in sorted(reports.glob("*.md")):
        if path.is_symlink():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if text.startswith(_MARK) and _END in text:
            text = text.split(_END, 1)[1].lstrip("\n")
        claims = [line.strip()[:300] for line in text.splitlines() if unchecked_words(line)]
        block = []
        if failed:
            block += [f"# ⚠ {_ALARM}", "", *(f"- {line}" for line in failed), ""]
        if claims:
            block += ['## Read "first", "only" and "never" below as "seen", not as proof', "",
                      "Code checks these words in recorded findings, not in this written text:", "",
                      *(f"> {line}" for line in claims[:30]), ""]
        if block:
            text = "\n".join([_MARK, *block, _END, "", text])
        path.write_text(_KEY_ARGUMENT.sub("[key hidden]", text), encoding="utf-8", errors="replace")


def _table(headers, rows) -> str:
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(str(cell))}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><tr>{head}</tr>{body}</table></div>'


def _matched_row(quote: dict, audit: dict) -> tuple[str, list] | None:
    """(file name, [(column, cell)]) for the row holding a quote's values."""
    values = _quoted_values(quote)
    entry = audit.get(quote.get("invocation_id") or "", {})
    for path in entry.get("csv_files") or []:
        matched: list = []
        if not values or not _verify_exact_value_in_csv(
                [path], values, _quoted_contains(quote), matched=matched)[0]:
            continue
        try:
            with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
                header = next(csv.reader(fh), [])
        except (OSError, csv.Error):
            header = []
        cells = [(name, cell) for name, cell in zip(header, matched[0]) if cell.strip()]
        return Path(path).name, cells
    return None


def _evidence_row(quote: dict, audit: dict) -> str:
    """The row a proven quote was found on, column by column."""
    row = _matched_row(quote, audit)
    if not row:
        return ""
    return (f"<details><summary>evidence row, from {escape(row[0])}</summary>"
            f"{_table(['column', 'value'], [(n, c[:2000]) for n, c in row[1]])}</details>")


def _finding_html(finding: dict, checked: dict, audit: dict, review: dict) -> str:
    quotes = finding.get("evidence_quotes") or []
    claims = checked.get("claims") or []
    if len(claims) != len(quotes):
        quotes = [{}] * len(claims)
    lines = []
    for quote, claim in zip(quotes, claims):
        label, css = _LABELS.get(claim.get("status"), ("unknown", "mid"))
        text = quote.get("claim") or claim.get("claim_text") or ""
        proof = _evidence_row(quote, audit) if claim.get("status") == "GROUNDED" else (
            f'<div class="mut">{escape(claim.get("note", ""))}</div>')
        lines.append(f'<p><span class="tag {css}">{label}</span> {escape(text)}</p>{proof}')
    if not claims:
        lines.append('<p class="mid">No claim of this finding has been checked.</p>')
    if review:
        css = {"holds": "ok", "evidence does not show this": "bad"}.get(review.get("verdict"), "mid")
        lines.append(
            f'<p><span class="tag {css}">second opinion: {escape(review.get("verdict", ""))}</span> '
            f'<span class="mut">(another AI, not checked by code)</span><br>'
            f'{escape(review.get("innocent_explanation", ""))}<br>'
            f'<span class="mut">What would settle it: {escape(review.get("check", ""))}</span></p>')
    return (
        f'<article><h3>{escape(str(finding.get("id", "")))}: {escape(str(finding.get("title", "")))}</h3>'
        f'<p><span class="tag">{escape(str(finding.get("confidence", "")))}</span> '
        f'<span class="mut">{escape(str(finding.get("status", "")))}, as labelled by the AI</span></p>'
        f'<p>{escape(str(finding.get("observation", "")))}</p>'
        f'<p class="mut">Interpretation: {escape(str(finding.get("interpretation", "")))}</p>'
        f'{"".join(lines)}</article>')


def _changes(analysis: Path, not_checked: list[str], reused: list | None = None) -> list[dict]:
    """The undated change list: what the AI asked for must not limit it. When the
    list was reused, what it was reused from is added to `reused`."""
    if not analysis.is_dir():
        not_checked.append("change list: the case has no analysis folder")
        return []
    result = list_persistence(str(analysis))
    if result.get("error") or not result.get("csv_file"):
        not_checked.append(f"change list: {result.get('error') or 'could not be written'}")
        return []
    not_checked += result.get("not_checked") or []
    if reused is not None and result.get("reused"):
        reused.append(result["reused"])
    csv.field_size_limit(10**9)
    with open(result["csv_file"], newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def _group_sections(everything: list[dict], saved, not_checked: list[str]) -> str:
    """The AI's answer for each group, and every item it did not answer."""
    groups = group_rows(everything)
    if not groups:
        return ""
    answers = answered(groups, saved)
    order = {"bad": 0, "NOT ANSWERED": 1, "unknown": 2, "normal": 3}
    table, missed = [], []
    for group in groups:
        item = answers.get(group["id"], {})
        answer, reason = item.get("answer", "NOT ANSWERED"), str(item.get("reason", ""))
        rows = group["rows"]
        if item and item.get("seen", len(rows)) < len(rows):
            reason += f" (the AI saw {item['seen']} of {len(rows)} entries)"
        names = ", ".join(dict.fromkeys(r["name"] for r in rows))
        table.append((answer, group["id"], group["section"], rows[0]["kind"], names[:200],
                      len(rows), reason))
        if not item:
            missed += [(group["id"], r["kind"], r["time_utc"], r["name"], r["account"], r["runs"][:300])
                       for r in rows]
    table.sort(key=lambda row: order[row[0]])
    counts = {word: sum(row[0] == word for row in table) for word in order}
    left = counts["NOT ANSWERED"]
    if left:
        not_checked.append(f"{left} group(s) on the code-made lists were not answered by the AI")
    missing = (_table(["group", "kind", "time", "name", "account", "runs"], missed) if missed
               else "<p>None: every group was answered.</p>")
    return (f"<h2>Items the AI did not answer</h2>{missing}"
            "<h2>The AI's answer for each group on the code-made lists</h2>"
            f'<p class="mut">{len(table)} groups: {counts["bad"]} bad, {counts["unknown"]} unknown, '
            f'{counts["normal"]} normal, {left} not answered. An answer is an AI\'s opinion, '
            "not checked by code.</p>"
            + _table(["answer", "group", "list", "kind", "name", "items", "reason"], table))


def build(case: Path) -> Path:
    findings = _load(case / "findings.json", None)
    if findings is None:
        raise ValueError("findings.json is missing or is not valid JSON")
    if isinstance(findings, dict):
        findings = findings.get("findings", [])
    findings = [f for f in findings if f.get("status") != "SUPERSEDED"]
    timeline = _load(case / "timeline.json", [])
    analysis = case / "analysis"
    claim_path = Path(os.environ.get("CLAIM_REPORT") or analysis / "claim_accuracy_report.json")
    accuracy = _load(claim_path, {})
    checked = {f.get("finding_id"): f for f in accuracy.get("findings", [])}
    opinion = _load(analysis / "second_opinion.json", {})
    reviews = {r.get("id"): r for r in opinion.get("reviews", [])}
    audit = _audit(case / "audit" / "mcp.jsonl")

    # Read what the investigation ran BEFORE the change list adds its own calls.
    # The change list's own reading (under changes_out) is not the investigation's.
    ran = [e.get("tool", "") for e in audit.values() if e.get("returncode") == 0
           and not any("changes_out" in str(p) for p in e.get("csv_files") or [])]
    not_checked = [f"the investigation never read: {what}" for tool, what in _SOURCES.items()
                   if not any(name.startswith(tool) for name in ran)]
    reused: list[dict] = []
    everything = _changes(analysis, not_checked, reused)
    reused_note = "".join(
        f'<p><strong>The code-made lists below were reused, not built again.</strong> They were built '
        f'{escape(r["built_utc"].replace("T", " "))} UTC (call {escape(r["from_call"][:8])}) from the same '
        "evidence, code and settings.</p>" for r in reused)
    changes = [c for c in everything
               if not c["kind"].startswith(("rule warning", "outbound: ", "files: "))]
    activity = [(c["time_utc"], c["last_time_utc"], c["kind"][7:], c["name"], c["account"],
                 c["runs"][:300], c["count"]) for c in everything if c["kind"].startswith("files: ")]
    others = [(f'{c["name"]} ({c["address"]})' if c["address"] else c["name"], c["time_utc"], c["last_time_utc"], c["kind"][10:], c["account"], c["runs"],
               c["count"]) for c in everything if c["kind"].startswith("outbound: ")]
    warnings = [(c["time_utc"], c["last_time_utc"], c["kind"][14:-1], c["name"], c["count"], c["runs"][:300])
                for c in everything if c["kind"].startswith("rule warning")]
    audit = _audit(case / "audit" / "mcp.jsonl")
    # The list runs the rule scan itself, so "never read" alone would be wrong.
    rules = _SOURCES["parse_hayabusa"]
    unread_rules = f"the investigation never read: {rules}"
    if unread_rules in not_checked and any(
            e.get("tool") == "parse_hayabusa" and e.get("returncode") == 0 for e in audit.values()):
        not_checked[not_checked.index(unread_rules)] = (
            f"{rules}: run only for the code-made list, which shows the serious warnings; "
            "the investigation did not run the scanner separately")
    failed = _failures(audit)
    alarm = (f'<div class="alarm" role="alert"><h2>⚠ {_ALARM}</h2><ul>'
             f'{"".join(f"<li>{escape(line)}</li>" for line in failed)}</ul></div>' if failed else "")
    group_html = _group_sections(everything, _load(analysis / "group_answers.json", {}), not_checked)

    events = sorted(
        ((e.get("timestamp") or e.get("timestamp_utc") or "", e.get("description", ""),
          e.get("confidence", ""), e.get("artifact_source", "")) for e in timeline),
        key=lambda row: row[0])

    if accuracy.get("findings"):
        summary = (f'{accuracy.get("grounded", 0)} claims proven, '
                   f'{accuracy.get("attested_only", 0)} seen but not proven, '
                   f'{accuracy.get("contradicted", 0) + accuracy.get("ungrounded", 0)} wrong or uncheckable')
    else:
        summary = "the claims have not been checked"
        not_checked.append("claim check: no claim report, so nothing below is verified")

    if findings and any(f.get("id") not in reviews for f in findings):
        not_checked.append(f"second opinion: {sum(f.get('id') not in reviews for f in findings)} "
                           "finding(s) were not reviewed by a second AI")

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    listed = [(c["time_utc"], c["kind"], c["name"], c["account"], c["runs"], c["count"], c["source"])
              for c in changes[:_MAX_LISTED]]
    if len(changes) > _MAX_LISTED:
        not_checked.append(f"this page shows {_MAX_LISTED} of {len(changes)} listed changes; "
                           "the CSV in analysis/changes_out has them all")

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>CaseFile report: {escape(case.name)}</title><style>{_CSS}</style></head><body><main>
<h1>CaseFile report: {escape(case.name)}</h1>
<p class="mut">Generated {generated}. All times are UTC. Findings are drafts until an examiner approves them.</p>
{alarm}
{reused_note}
<p>{len(findings)} findings; {escape(summary)}. "Proven" means the quoted words are on one evidence row.
It does not mean the interpretation is right.</p>
<h2>Timeline written by the investigation</h2>
{_table(["time", "event", "label", "source"], events) if events else '<p class="mid">No timeline events were recorded.</p>'}
{group_html}
<h2>Findings</h2>
{"".join(_finding_html(f, checked.get(f.get("id"), {}), audit, reviews.get(f.get("id"), {}))
                   for f in findings) or '<p class="mid">No findings.</p>'}
<h2>What this computer did to other computers, listed by code</h2>
<p class="mut">{len(others)} entries, grouped by computer. Nothing here is judged: mail and administration are in it too.</p>
{_table(["computer", "first seen", "last seen", "how", "account", "command or program", "times"], others[:_MAX_LISTED]) if others else '<p class="mid">None recorded. See "Not checked".</p>'}
<h2>Data gathered, packed, sent or wiped, listed by code</h2>
<p class="mut">{len(activity)} entries. Nothing here is judged: backups, installers and ordinary copying are in it too.</p>
{_table(["first seen", "last seen", "what", "name", "account", "detail", "times"], activity[:_MAX_LISTED]) if activity else '<p class="mid">None recorded. See "Not checked".</p>'}
<h2>Warnings from the rule scanner, run by code</h2>
<p class="mut">{len(warnings)} serious rules matched. A warning is a pattern, not a verdict.</p>
{_table(["first seen", "last seen", "level", "rule", "times", "example"], warnings) if warnings else '<p class="mid">None, or the scanner did not run. See "Not checked".</p>'}
<h2>Everything created or set to start, listed by code</h2>
<p class="mut">{len(changes)} entries, oldest first. Nothing here is judged: most are normal.</p>
{_table(["time", "kind", "name", "account", "runs", "times", "source"], listed) if listed else '<p class="mid">No list.</p>'}
<h2>Not checked</h2>
<ul>{"".join(f"<li>{escape(n)}</li>" for n in dict.fromkeys(not_checked))}</ul>
</main></body></html>"""

    out = case / "reports" / "report.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_KEY_ARGUMENT.sub("[key hidden]", page), encoding="utf-8", errors="replace")
    _mark_written_reports(out.parent, failed)
    return out


def main() -> int:
    case_dir = os.environ.get("CASEFILE_CASE_DIR", "")
    if not case_dir or not Path(case_dir).is_dir():
        print("error: CASEFILE_CASE_DIR is not set or is not a directory", file=sys.stderr)
        return 1
    try:
        out = build(Path(case_dir).resolve())
    except (OSError, ValueError, csv.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"[generate_html_report] Written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
