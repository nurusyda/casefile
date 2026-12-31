#!/usr/bin/env python3
"""
scripts/grounding_verify.py
============================
Post-completion grounding verification for ralph.sh.

Called by ralph.sh after TASK_COMPLETE is detected.
Reads findings.json, runs verify_finding_claims() and assert_sources_attested()
on every finding, writes analysis/claim_accuracy_report.json.

Exit codes:
  0 — nothing CONTRADICTED or UNGROUNDED (ATTESTED_ONLY claims may remain)
  A missing or empty findings file also exits 2.
  2 — one or more CONTRADICTED or UNGROUNDED claims detected (triggers correction loop)

Environment variables (all required):
  CASE_DIR        — path to the case directory
  AUDIT_LOG       — path to audit/mcp.jsonl
  FINDINGS_FILE   — path to findings.json
  CLAIM_REPORT    — path to write claim_accuracy_report.json
"""
import json
from datetime import datetime, timezone
import os
import sys
from pathlib import Path

try:
    from mcp_server.tools.grounding import (
        verify_finding_claims,
        get_attested_sources,
        assert_sources_attested,
        build_claim_accuracy_report,
        split_superseded,
    )
except ImportError:
    # Allow running without `pip install -e .`
    # Only inject repo root when PYTHONPATH is not externally controlled;
    # when PYTHONPATH is already set the caller is deliberately managing it.
    if "PYTHONPATH" not in os.environ:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    try:
        from mcp_server.tools.grounding import (
            verify_finding_claims,
            get_attested_sources,
            assert_sources_attested,
            build_claim_accuracy_report,
            split_superseded,
        )
    except ImportError as e:
        print(f"[grounding] IMPORT ERROR: {e}", flush=True)
        print("[grounding] FATAL: grounding module not available — cannot verify findings.", flush=True)
        sys.exit(1)  # Fatal: grounding module required; exit(0) would silently skip all checks

def _require_env(key: str, default: str) -> str:
    val = os.environ.get(key)
    return val if val is not None else default

case_dir = _require_env("CASE_DIR", ".")
audit_log_path = _require_env("AUDIT_LOG", f"{case_dir}/audit/mcp.jsonl")
findings_file = _require_env("FINDINGS_FILE", f"{case_dir}/findings.json")
claim_report_path = _require_env("CLAIM_REPORT", f"{case_dir}/analysis/claim_accuracy_report.json")

def _fail(problem: str) -> None:
    """Nothing to verify is a failure: a run cannot pass by recording nothing."""
    print(f"[grounding] FATAL: {problem}", flush=True)
    Path(claim_report_path).parent.mkdir(parents=True, exist_ok=True)
    with open(claim_report_path, "w", encoding="utf-8") as fh:
        json.dump({"error": problem, "all_passed": False, "total_claims": 0, "findings": []}, fh)
    sys.exit(2)


# Load findings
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

# Get attested sources from audit log
try:
    attested = get_attested_sources(audit_log_path)
except Exception as exc:
    print(f"[grounding] Cannot load audit log {audit_log_path}: {exc}", flush=True)
    print("[grounding] FATAL: grounding verification cannot run without audit trail.", flush=True)
    sys.exit(2)
print(f"[grounding] Attested tools: {sorted(attested)}", flush=True)

# Verify each finding
results = []
total_contradicted = 0
total_ungrounded = 0
attestation_warnings: list[str] = []

findings, superseded = split_superseded(findings)
if not findings:
    _fail("every finding is marked superseded")

for finding in findings:
    fid = finding.get("id") or finding.get("finding_id", "<unknown>")

    # Source attestation check
    try:
        attn_warns = assert_sources_attested(finding, attested)
        attestation_warnings.extend(attn_warns)
        for w in attn_warns:
            print(f"[grounding] ATTESTATION WARNING: {w}", flush=True)
    except Exception as exc:
        print(f"[grounding] assert_sources_attested failed for {fid}: {exc}", flush=True)

    # Claim-level verification
    try:
        result = verify_finding_claims(finding, audit_log_path)
        results.append(result)

        if result.contradicted > 0:
            total_contradicted += result.contradicted
            for claim in result.claims:
                if claim.status == "CONTRADICTED":
                    print(
                        f"[grounding] CONTRADICTED — {fid}: "
                        f"claim '{claim.claim_text[:80]}' — {claim.note}",
                        flush=True,
                    )
        if result.ungrounded > 0:
            total_ungrounded += result.ungrounded
            print(
                f"[grounding] UNGROUNDED — {fid}: {result.ungrounded} ungrounded claim(s)",
                flush=True,
            )
        if result.attested_only > 0:
            print(
                f"[grounding] ATTESTED_ONLY — {fid}: {result.attested_only} claim(s), "
                "quoted value not checked",
                flush=True,
            )
        elif result.passed and not getattr(result, "confirmed_without_grounded", False):
            print(f"[grounding] GROUNDED ✓ — {fid}", flush=True)

    except Exception as exc:
        print(f"[grounding] verify_finding_claims failed for {fid}: {exc}", flush=True)
        total_contradicted += 1  # Treat verifier failure as unresolved grounding failure
        results.append(None)  # Sentinel — prevents incomplete report from being written

# Build and write claim accuracy report
# Check for sentinel None values (verification crashes) before building report
if any(r is None for r in results):
    print(
        "[grounding] FATAL: one or more findings could not be verified — "
        "forcing correction loop.",
        flush=True,
    )
    sys.exit(2)
if results:
    report = build_claim_accuracy_report(results)
    report["generated_at"] = datetime.now(timezone.utc).isoformat()
    report["superseded"] = superseded
    Path(claim_report_path).parent.mkdir(parents=True, exist_ok=True)
    with open(claim_report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"[grounding] Claim accuracy report written to {claim_report_path}", flush=True)
    print(
        f"[grounding] Summary: "
        f"findings={len(results)} "
        f"claims={report.get('total_claims', '?')} "
        f"grounded={report.get('grounded', '?')} "
        f"attested_only={report.get('attested_only', '?')} "
        f"contradicted={report.get('contradicted', '?')} "
        f"hallucination_rate={report.get('hallucination_rate', '?')}",
        flush=True,
    )
    if report.get("confirmed_without_grounded"):
        print(
            f"[grounding] WARNING: {report['confirmed_without_grounded']} finding(s) labelled "
            "CONFIRMED have no grounded claim: "
            + ", ".join(report["confirmed_without_grounded_ids"]),
            flush=True,
        )

# Exit non-zero if CONTRADICTED or UNGROUNDED claims — forces correction loop
if total_contradicted > 0 or total_ungrounded > 0:
    print(
        f"[grounding] {total_contradicted} CONTRADICTED, {total_ungrounded} UNGROUNDED claim(s). "
        "Signalling correction needed.",
        flush=True,
    )
    sys.exit(2)

if attestation_warnings:
    print(
        f"[grounding] {len(attestation_warnings)} attestation warning(s). "
        "Findings reference tools with no audit log entries.",
        flush=True,
    )

print("[grounding] No contradicted or ungrounded claims. ✓", flush=True)
# 4 = nothing is wrong, but some claims were seen and not proven.
unproven = sum(r.attested_only for r in results)
if unproven:
    print(f"[grounding] {unproven} claim(s) not proven. Signalling one retry.", flush=True)
    sys.exit(4)
sys.exit(0)
