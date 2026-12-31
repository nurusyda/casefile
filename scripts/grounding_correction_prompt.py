#!/usr/bin/env python3
"""
scripts/grounding_correction_prompt.py
========================================
Reads analysis/claim_accuracy_report.json and prints a specific correction
prompt listing every CONTRADICTED claim with its exact note.

Called by ralph.sh correction loop. Output is piped to `claude -p`.

Environment variables:
  CASE_DIR — path to the case directory
"""
import json
import os
import sys
from pathlib import Path

case_dir = os.environ.get("CASEFILE_CASE_DIR") or os.environ.get("CASE_DIR", ".")
if not os.environ.get("CASEFILE_CASE_DIR") and not os.environ.get("CASE_DIR"):
    print("error: neither CASEFILE_CASE_DIR nor CASE_DIR is set", file=sys.stderr)
    sys.exit(1)
report_path = Path(case_dir) / "analysis" / "claim_accuracy_report.json"

if not report_path.exists():
    print(
        "CORRECTION REQUIRED: Some findings could not be verified against tool outputs. "
        "Re-run the relevant MCP tools and update findings with exact values from tool output. "
        "Do NOT add new claims without running a tool first. "
        "Re-output <promise>TASK_COMPLETE</promise> when all claims are grounded."
    )
    sys.exit(0)

try:
    with open(report_path, encoding="utf-8") as fh:
        report = json.load(fh)
except (OSError, ValueError) as exc:
    print(
        f"CORRECTION REQUIRED: Could not read claim accuracy report ({exc}). "
        "Call get_findings() via MCP to inspect current findings. "
        "For each finding with CONTRADICTED or UNGROUNDED evidence_quotes, "
        "call record_finding() via MCP with corrected exact values from the audit log. "
        "Re-output <promise>TASK_COMPLETE</promise> when all claims are grounded."
    )
    sys.exit(0)

if report.get("error"):
    print(
        f"CORRECTION REQUIRED: {report['error']}. Record each finding again with "
        "record_finding(), with evidence_quotes taken from tool output. "
        "Re-output <promise>TASK_COMPLETE</promise> when done."
    )
    sys.exit(0)

lines = [
    "GROUNDING CORRECTION REQUIRED:",
    f"Hallucination rate: {report.get('hallucination_rate', '?')}",
    f"Contradicted claims: {report.get('contradicted', '?')}",
    "",
    "The following claims are CONTRADICTED (tool output does not support them):",
]

# Collect CONTRADICTED and UNGROUNDED independently — both must always
# be shown. Previously UNGROUNDED were suppressed when CONTRADICTED existed,
# causing the self-correction loop to miss incomplete corrections.
contradicted_lines = []
ungrounded_lines = []
for fdata in report.get("findings", []):
    fid = fdata.get("finding_id", "<unknown>")
    for claim in fdata.get("claims", []):
        status = claim.get("status")
        if status == "CONTRADICTED":
            contradicted_lines.append(
                f"  Finding {fid}: claim '{claim.get('claim_text', '')[:120]}'"
                f"\n    Reason: {claim.get('note', '')}"
            )
        elif status == "UNGROUNDED":
            ungrounded_lines.append(
                f"  Finding {fid} UNGROUNDED: '{claim.get('claim_text', '')[:120]}'"
            )

if contradicted_lines:
    lines.append("CONTRADICTED claims (tool output does not support them):")
    lines.extend(contradicted_lines)
else:
    lines.append("  (No CONTRADICTED claims found.)")

if ungrounded_lines:
    lines.append("UNGROUNDED claims (no tool output found for these):")
    lines.extend(ungrounded_lines)
else:
    lines.append("  (No UNGROUNDED claims found.)")
unproven_lines = [
    f"  Finding {fdata.get('finding_id', '<unknown>')}: '{claim.get('claim_text', '')[:120]}'"
    f"\n    Reason: {claim.get('note', '')}"
    for fdata in report.get("findings", [])
    for claim in fdata.get("claims", [])
    if claim.get("status") == "ATTESTED_ONLY"
]
if unproven_lines:
    lines.append("NOT PROVEN claims (the tool ran, but what you claimed was not checked):")
    lines.extend(unproven_lines)
    lines += [
        "  Prove each one from a row, or record a replacement labelled INFERRED.",
        "  Quote a cell that says what happened, not only a time or an empty label.",
        "  Every name, address, domain or hash in the claim must be on that row.",
        '  For a long cell, give one other whole cell plus "contains": "<word>".',
    ]

lines += [
    "",
    "For each CONTRADICTED, UNGROUNDED or NOT PROVEN claim:",
    "  1. Call get_findings() via MCP to retrieve the current finding.",
    "  2. Inspect the audit/mcp.jsonl entries for the relevant tool calls.",
    "     The invocation_id is in each audit entry — use it to find the exact",
    "     tool output that was actually produced.",
    "  3. Call record_finding() via MCP with corrected evidence_quotes AND",
    "     supersedes=\"<finding id>\", so the failed finding is replaced.",
    "     Without supersedes the old claim is still checked and still fails.",
    "     If a claim links facts (a process name and its PID), use",
    "     exact_values: [\"name\", \"pid\"] — both must be on one CSV row.",
    "     Each evidence_quote MUST use exact_value that is ONE verbatim field",
    "     value from the parser CSV output — a single cell value, not a composite",
    "     summary string. For EvtxECmd: use PayloadData1/PayloadData2/TimeCreated.",
    "     For AmcacheParser: use Name/SHA1/FullPath field values verbatim.",
    "     A date or time alone is not counted as grounded: add another value",
    "     from the same row with exact_values.",
    "     CORRECT: \"exact_value\": \"Name: ExampleService\"",
    "     WRONG:   \"exact_value\": \"EID=7045 ServiceName=ExampleService executable=...\"",
    "     Do NOT construct composite strings. Copy ONE CSV cell value exactly.",
    "  4. If the audit log does not contain a value that supports the claim,",
    "     record a replacement (with supersedes) without that claim, labelled",
    "     INFERRED, with explicit reasoning in the interpretation field.",
    "  5. Do NOT add new claims without a corresponding audit log entry.",
    "",
    "When all claims are corrected, re-output <promise>TASK_COMPLETE</promise>.",
]

print("\n".join(lines))
