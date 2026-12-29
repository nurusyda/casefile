#!/usr/bin/env python3
"""Say which findings a correction only weakened.

Compares the findings and claim report saved before the first correction with
those saved after the last one.  Usage: grounding_compare.py HISTORY_DIR
"""
import json
import os
import sys
from pathlib import Path

try:
    from mcp_server.tools.grounding import _quoted_values
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from mcp_server.tools.grounding import _quoted_values

_RANK = {"CONFIRMED": 2, "INFERRED": 1, "HYPOTHESIS": 0}


def _load(path: Path) -> list | dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _findings(path: Path) -> dict[str, dict]:
    data = _load(path)
    if isinstance(data, dict):
        data = data.get("findings", [])
    return {f.get("id"): f for f in data if isinstance(f, dict)}


def _claims(report_path: Path) -> dict[str, dict]:
    report = _load(report_path)
    return {f["finding_id"]: f for f in report.get("findings", [])} if report else {}


def _final(finding_id: str, findings: dict[str, dict]) -> dict | None:
    """Follow replacements to the finding that now stands for finding_id."""
    seen = set()
    current = findings.get(finding_id)
    while current and current.get("status") == "SUPERSEDED" and current.get("id") not in seen:
        seen.add(current.get("id"))
        current = findings.get(current.get("superseded_by"), current)
    return current


def _value_count(finding: dict) -> int:
    return sum(len(_quoted_values(q)) for q in finding.get("evidence_quotes") or [])


def _reasons(old: dict, new: dict, was: dict, now: dict) -> list[str]:
    reasons = []
    before, after = old.get("confidence"), new.get("confidence")
    if _RANK.get(after, 0) < _RANK.get(before, 0):
        reasons.append(f"confidence lowered {before} -> {after}")
    quotes = [len(f.get("evidence_quotes") or []) for f in (old, new)]
    if quotes[1] < quotes[0]:
        reasons.append(f"claims reduced {quotes[0]} -> {quotes[1]}")
    values = [_value_count(old), _value_count(new)]
    if values[1] < values[0]:
        reasons.append(f"quoted values reduced {values[0]} -> {values[1]}")
    unchecked = [r.get("attested_only", 0) + r.get("inferred_labeled", 0) for r in (was, now)]
    if now and unchecked[1] > unchecked[0]:
        reasons.append(f"unchecked claims rose {unchecked[0]} -> {unchecked[1]}")
    if now and now.get("grounded", 0) < was.get("grounded", 0):
        reasons.append(f"grounded claims fell {was['grounded']} -> {now['grounded']}")
    return reasons


def compare(history: Path) -> dict:
    rounds = sorted(
        int(p.name.split("_")[1]) for p in history.glob("correction_*_before_*.json"))
    last = max(rounds, default=1)
    old = _findings(history / "correction_1_before_findings.json")
    new = _findings(history / f"correction_{last}_after_findings.json")
    was = _claims(history / "correction_1_before_report.json")
    now = _claims(history / f"correction_{last}_after_report.json")

    weakened, corrected = [], []
    for finding_id, finding in old.items():
        if finding.get("status") == "SUPERSEDED":
            continue
        successor = _final(finding_id, new)
        if successor is None:
            weakened.append({"finding_id": finding_id, "replaced_by": None,
                             "reasons": ["finding removed from findings.json"]})
            continue
        replaced_by = successor["id"] if successor["id"] != finding_id else None
        before, after = was.get(finding_id, {}), now.get(successor["id"], {})
        reasons = _reasons(finding, successor, before, after)
        if reasons:
            weakened.append({"finding_id": finding_id, "replaced_by": replaced_by,
                             "reasons": reasons})
        elif (before.get("contradicted") or before.get("ungrounded")) and after and not (
                after.get("contradicted") or after.get("ungrounded")):
            corrected.append(finding_id)
    return {"weakened": weakened, "corrected": corrected}


def main() -> None:
    history = Path(sys.argv[1])
    result = compare(history)
    (history / "comparison.json").write_text(json.dumps(result, indent=2), encoding="utf-8")

    report_path = os.environ.get("CLAIM_REPORT")
    if report_path and Path(report_path).exists():
        report = _load(Path(report_path))
        report.update(result)
        Path(report_path).write_text(json.dumps(report, indent=2), encoding="utf-8")

    for finding_id in result["corrected"]:
        print(f"[grounding-compare] corrected: {finding_id}")
    for item in result["weakened"]:
        by = f" (replaced by {item['replaced_by']})" if item["replaced_by"] else ""
        print(f"[grounding-compare] WEAKENED: {item['finding_id']}{by}: "
              + "; ".join(item["reasons"]))
    # Exit 10 tells ralph.sh to say so in its own summary.
    sys.exit(10 if result["weakened"] else 0)


if __name__ == "__main__":
    main()
