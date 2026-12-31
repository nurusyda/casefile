#!/usr/bin/env python3
"""
scripts/grounding_recheck.py
=============================
Re-verification of findings after a correction iteration in ralph.sh.

Lighter than grounding_verify.py — just checks for CONTRADICTED claims
and updates the claim accuracy report. Does not repeat attestation warnings.

Exit codes:
  0 — no CONTRADICTED claims remaining
  2 — CONTRADICTED claims still present (caller should retry or escalate)

Environment variables:
  CASE_DIR        — path to the case directory
  AUDIT_LOG       — path to audit/mcp.jsonl
  FINDINGS_FILE   — path to findings.json
  CLAIM_REPORT    — path to write updated claim_accuracy_report.json
"""
import json
from datetime import datetime, timezone
import os
import sys
from pathlib import Path

try:
    from mcp_server.tools.grounding import (
        verify_finding_claims,
        build_claim_accuracy_report,
        split_superseded,
    )
except ImportError as e:
    print(f"[grounding-recheck] IMPORT ERROR: {e}", flush=True)
    sys.exit(1)  # Fatal: grounding module required; exit(0) would silently skip all checks

case_dir = os.environ.get("CASE_DIR", ".")
audit_log_path = os.environ.get("AUDIT_LOG", f"{case_dir}/audit/mcp.jsonl")
findings_file = os.environ.get("FINDINGS_FILE", f"{case_dir}/findings.json")
claim_report_path = os.environ.get("CLAIM_REPORT", f"{case_dir}/analysis/claim_accuracy_report.json")

def _fail(problem: str) -> None:
    """Emptying or deleting the findings must not count as fixing them."""
    print(f"[grounding-recheck] FATAL: {problem}", flush=True)
    Path(claim_report_path).parent.mkdir(parents=True, exist_ok=True)
    with open(claim_report_path, "w", encoding="utf-8") as fh:
        json.dump({"error": problem, "all_passed": False, "total_claims": 0, "findings": []}, fh)
    sys.exit(2)


if not Path(findings_file).exists():
    _fail(f"findings file is missing: {findings_file}")

try:
    with open(findings_file, encoding="utf-8") as fh:
        findings = json.load(fh)
except ValueError as exc:
    _fail(f"findings file is not valid JSON: {exc}")

if isinstance(findings, dict):
    findings = findings.get("findings", [])
if not findings:
    _fail(f"findings file holds no findings: {findings_file}")

results = []
total_contradicted = 0
total_ungrounded = 0
findings, superseded = split_superseded(findings)
if not findings:
    _fail("every finding is marked superseded")

for finding in findings:
    fid = finding.get("id") or finding.get("finding_id", "<unknown>")
    try:
        result = verify_finding_claims(finding, audit_log_path)
        results.append(result)
        total_contradicted += result.contradicted
        total_ungrounded += result.ungrounded
        if result.ungrounded > 0:
            print(
                f"[grounding-recheck] STILL UNGROUNDED — {fid}: "
                f"{result.ungrounded} claim(s)",
                flush=True,
            )
        if result.contradicted > 0:
            for claim in result.claims:
                if claim.status == "CONTRADICTED":
                    print(
                        f"[grounding-recheck] STILL CONTRADICTED — {fid}: "
                        f"'{claim.claim_text[:80]}' — {claim.note}",
                        flush=True,
                    )
    except Exception as exc:
        print(f"[grounding-recheck] verify_finding_claims failed for {fid}: {exc}", flush=True)
        total_contradicted += 1  # Count verification failures as unresolved

# Always write a report — ralph.sh depends on this file to trigger corrections.
# When every verification raised, results is empty; produce a minimal error report
# so the self-correction loop does not silently stall.
Path(claim_report_path).parent.mkdir(parents=True, exist_ok=True)
if results:
    report = build_claim_accuracy_report(results)
else:
    report = {
        "total_claims": 0,
        "grounded": 0,
        "ungrounded": 0,
        "contradicted": total_contradicted,
        "inferred_labeled": 0,
        "attested_only": 0,
        "grounding_rate": 0.0,
        "hallucination_rate": 1.0,
        "all_passed": False,
        "tier2_verified": 0,
        "findings": [],
        "error": f"All {total_contradicted} finding verifications raised exceptions — "
                 f"check [grounding-recheck] stderr lines above for details.",
    }
report["generated_at"] = datetime.now(timezone.utc).isoformat()
report["superseded"] = superseded
with open(claim_report_path, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
print(
    f"[grounding-recheck] hallucination_rate={report.get('hallucination_rate')} "
    f"contradicted={report.get('contradicted')} "
    f"ungrounded={report.get('ungrounded')} "
    f"attested_only={report.get('attested_only')}",
    flush=True,
)

if report.get("confirmed_without_grounded"):
    print(
        f"[grounding-recheck] WARNING: {report['confirmed_without_grounded']} finding(s) labelled "
        "CONFIRMED have no grounded claim: "
        + ", ".join(report["confirmed_without_grounded_ids"]),
        flush=True,
    )

if total_contradicted > 0 or total_ungrounded > 0:
    sys.exit(2)
sys.exit(4 if any(r.attested_only for r in results) else 0)
