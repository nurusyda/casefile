"""
tests/test_grounding.py
=======================
Tests for mcp_server/tools/grounding.py — Block 10 Phase 1.

Baseline: 296 tests (session end May 13, 2026). Count must increase.

Schema verified against live repo 2026-05-13:
  - finding dicts use "confidence" (not "label"), "finding_id" (not "label")
  - evidence_quotes schema: {"tool": str, "claim": str,
      "invocation_id"?: str, "audit_field"?: str, "audit_expected"?: str}
  - audit log entries: {invocation_id, tool, ts, returncode,
      parsed_record_count, ...extra fields merged at top level}

Run on live machine:
  pytest tests/test_grounding.py -v
  pytest tests/ -q 2>&1 | tail -3   # must be > 296
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from mcp_server.tools.grounding import (
    build_claim_accuracy_report,
    BASELINE_ASSUMPTION_PATTERNS,
    ClaimVerification,
    GroundingError,
    VerificationResult,
    _build_tool_index,
    _check_audit_field,
    _load_audit_log,
    assert_sources_attested,
    build_claim_accuracy_report,
    detect_baseline_assumptions,
    get_attested_sources,
    validate_evidence_quotes,
    verify_finding_claims,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_audit_log(tmp_path: Path, entries: list[dict]) -> str:
    """Write a JSONL audit log file and return its path string."""
    log_file = tmp_path / "mcp.jsonl"
    lines = [json.dumps(e) for e in entries]
    log_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return str(log_file)


def _audit_entry(
    invocation_id: str = "inv_001",
    tool: str = "parse_amcache",
    parsed_record_count: int = 1,
    **extra,
) -> dict:
    """Build a minimal valid audit log entry."""
    base = {
        "ts": "2026-05-13T10:00:00+00:00",
        "invocation_id": invocation_id,
        "tool": tool,
        "examiner": "testuser",
        "cmd": f"{tool}()",
        "returncode": 0,
        "stdout_lines": 0,
        "stderr_excerpt": "",
        "parsed_record_count": parsed_record_count,
        "duration_ms": 5,
    }
    base.update(extra)
    return base


def _confirmed_finding(
    finding_id: str = "F-testuser-001",
    evidence_quotes: list[dict] | None = None,
    narrative: str = "",
) -> dict:
    """Build a minimal CONFIRMED finding dict matching record_finding() schema."""
    return {
        "finding_id": finding_id,
        "status": "DRAFT",
        "confidence": "CONFIRMED",
        "title": "Test finding",
        "observation": "Observed something",
        "interpretation": narrative or "Interpreted something",
        "artifact_source": "/cases/test/amcache.hve",
        "supporting_tool": "parse_amcache",
        "evidence_quotes": evidence_quotes if evidence_quotes is not None else [],
    }


def _inferred_finding(
    finding_id: str = "F-testuser-002",
    evidence_quotes: list[dict] | None = None,
) -> dict:
    """Build a minimal INFERRED finding dict."""
    return {
        "finding_id": finding_id,
        "status": "DRAFT",
        "confidence": "INFERRED",
        "title": "Inferred finding",
        "observation": "X",
        "interpretation": "Y",
        "artifact_source": "/cases/test/prefetch",
        "supporting_tool": "parse_prefetch",
        "evidence_quotes": evidence_quotes if evidence_quotes is not None else [],
    }


def _quote(
    tool: str = "parse_amcache",
    claim: str = "amcache found suspicious entries",
    invocation_id: str | None = None,
    audit_field: str | None = None,
    audit_expected: str | None = None,
) -> dict:
    """Build an evidence_quote dict."""
    q: dict = {"tool": tool, "claim": claim}
    if invocation_id is not None:
        q["invocation_id"] = invocation_id
    if audit_field is not None:
        q["audit_field"] = audit_field
    if audit_expected is not None:
        q["audit_expected"] = audit_expected
    return q


# ---------------------------------------------------------------------------
# _load_audit_log
# ---------------------------------------------------------------------------

class TestLoadAuditLog:
    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(GroundingError, match="not found"):
            _load_audit_log(str(tmp_path / "nonexistent.jsonl"))

    def test_valid_single_entry(self, tmp_path):
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001")])
        index = _load_audit_log(log_path)
        assert "inv_001" in index
        assert index["inv_001"]["tool"] == "parse_amcache"

    def test_valid_multiple_entries(self, tmp_path):
        entries = [
            _audit_entry("inv_001", "parse_amcache"),
            _audit_entry("inv_002", "parse_prefetch"),
            _audit_entry("inv_003", "parse_memory"),
        ]
        log_path = _write_audit_log(tmp_path, entries)
        index = _load_audit_log(log_path)
        assert set(index.keys()) == {"inv_001", "inv_002", "inv_003"}

    def test_empty_lines_skipped(self, tmp_path):
        log_file = tmp_path / "mcp.jsonl"
        log_file.write_text(
            "\n" + json.dumps(_audit_entry("inv_001")) + "\n\n",
            encoding="utf-8",
        )
        index = _load_audit_log(str(log_file))
        assert "inv_001" in index

    def test_malformed_json_raises(self, tmp_path):
        log_file = tmp_path / "mcp.jsonl"
        log_file.write_text(
            json.dumps(_audit_entry("inv_001")) + "\n{bad json}\n",
            encoding="utf-8",
        )
        with pytest.raises(GroundingError, match="Malformed JSON"):
            _load_audit_log(str(log_file))

    def test_missing_invocation_id_raises(self, tmp_path):
        log_file = tmp_path / "mcp.jsonl"
        log_file.write_text(
            json.dumps({"tool": "parse_amcache", "returncode": 0}) + "\n",
            encoding="utf-8",
        )
        with pytest.raises(GroundingError, match="missing 'invocation_id'"):
            _load_audit_log(str(log_file))

    def test_empty_file_returns_empty_index(self, tmp_path):
        log_file = tmp_path / "mcp.jsonl"
        log_file.write_text("", encoding="utf-8")
        index = _load_audit_log(str(log_file))
        assert index == {}

    def test_extra_fields_preserved(self, tmp_path):
        entry = _audit_entry("inv_001", suspicious_count=3, capped=False)
        log_path = _write_audit_log(tmp_path, [entry])
        index = _load_audit_log(log_path)
        assert index["inv_001"]["suspicious_count"] == 3
        assert index["inv_001"]["capped"] is False


# ---------------------------------------------------------------------------
# _build_tool_index
# ---------------------------------------------------------------------------

class TestBuildToolIndex:
    def test_groups_by_tool(self, tmp_path):
        entries = [
            _audit_entry("inv_001", "parse_amcache"),
            _audit_entry("inv_002", "parse_amcache"),
            _audit_entry("inv_003", "parse_prefetch"),
        ]
        log_path = _write_audit_log(tmp_path, entries)
        index = _load_audit_log(log_path)
        by_tool = _build_tool_index(index)
        assert len(by_tool["parse_amcache"]) == 2
        assert len(by_tool["parse_prefetch"]) == 1

    def test_empty_index_returns_empty(self):
        by_tool = _build_tool_index({})
        assert by_tool == {}


# ---------------------------------------------------------------------------
# _check_audit_field
# ---------------------------------------------------------------------------

class TestCheckAuditField:
    def test_gt_zero_satisfied(self):
        entry = _audit_entry("inv_001", suspicious_count=3)
        ok, note = _check_audit_field(entry, "suspicious_count", "> 0")
        assert ok == "OK"
        assert "satisfies" in note

    def test_gt_zero_not_satisfied(self):
        entry = _audit_entry("inv_001", suspicious_count=0)
        ok, note = _check_audit_field(entry, "suspicious_count", "> 0")
        assert ok == "MISMATCH"
        assert "does NOT satisfy" in note

    def test_gte_satisfied(self):
        entry = _audit_entry("inv_001", parsed_record_count=1)
        ok, _ = _check_audit_field(entry, "parsed_record_count", ">= 1")
        assert ok == "OK"

    def test_equality_string(self):
        entry = _audit_entry("inv_001", verdict="CONFIRMED_RUNNING")
        ok, _ = _check_audit_field(entry, "verdict", "== CONFIRMED_RUNNING")
        assert ok == "OK"

    def test_equality_mismatch(self):
        entry = _audit_entry("inv_001", verdict="NOT_FOUND")
        ok, _ = _check_audit_field(entry, "verdict", "== CONFIRMED_RUNNING")
        assert ok == "MISMATCH"

    def test_boolean_true(self):
        entry = _audit_entry("inv_001", capped=True)
        ok, _ = _check_audit_field(entry, "capped", "true")
        assert ok == "OK"

    def test_boolean_false_on_truthy_value(self):
        entry = _audit_entry("inv_001", capped=True)
        ok, _ = _check_audit_field(entry, "capped", "false")
        assert ok == "MISMATCH"

    def test_substring_match(self):
        entry = _audit_entry("inv_001", verdict="CONFIRMED_RUNNING")
        ok, _ = _check_audit_field(entry, "verdict", "CONFIRMED")
        assert ok == "OK"

    def test_missing_field_returns_false(self):
        entry = _audit_entry("inv_001")
        ok, note = _check_audit_field(entry, "nonexistent_field", "> 0")
        assert ok == "MISSING"
        assert "not found" in note

    def test_nested_dot_path(self):
        entry = _audit_entry(
            "inv_001",
            **{"params": {"process_name": "subject_srv.exe"}},
        )
        ok, _ = _check_audit_field(entry, "params.process_name", "subject_srv.exe")
        assert ok == "OK"

    def test_nested_path_missing_key(self):
        entry = _audit_entry("inv_001", **{"params": {"other": "x"}})
        ok, note = _check_audit_field(entry, "params.process_name", "subject_srv.exe")
        assert ok == "MISSING"

    def test_numeric_comparison_on_non_numeric_returns_false(self):
        entry = _audit_entry("inv_001", verdict="CONFIRMED_RUNNING")
        ok, note = _check_audit_field(entry, "verdict", "> 0")
        assert ok == "MISSING"


# ---------------------------------------------------------------------------
# validate_evidence_quotes
# ---------------------------------------------------------------------------

class TestValidateEvidenceQuotes:
    def test_confirmed_with_valid_quote_passes(self):
        finding = _confirmed_finding(evidence_quotes=[_quote()])
        validate_evidence_quotes(finding)  # no raise

    def test_confirmed_empty_quotes_raises(self):
        finding = _confirmed_finding(evidence_quotes=[])
        with pytest.raises(GroundingError, match="evidence_quotes is empty"):
            validate_evidence_quotes(finding)

    def test_inferred_empty_quotes_passes(self):
        finding = _inferred_finding(evidence_quotes=[])
        validate_evidence_quotes(finding)  # no raise

    def test_missing_tool_key_raises(self):
        bad_quote = {"claim": "something happened"}
        finding = _confirmed_finding(evidence_quotes=[bad_quote])
        with pytest.raises(GroundingError, match="missing required fields"):
            validate_evidence_quotes(finding)

    def test_missing_claim_key_raises(self):
        bad_quote = {"tool": "parse_amcache"}
        finding = _confirmed_finding(evidence_quotes=[bad_quote])
        with pytest.raises(GroundingError, match="missing required fields"):
            validate_evidence_quotes(finding)

    def test_empty_tool_string_raises(self):
        finding = _confirmed_finding(evidence_quotes=[_quote(tool="")])
        with pytest.raises(GroundingError, match="non-empty string"):
            validate_evidence_quotes(finding)

    def test_empty_claim_string_raises(self):
        finding = _confirmed_finding(evidence_quotes=[_quote(claim="")])
        with pytest.raises(GroundingError, match="non-empty string"):
            validate_evidence_quotes(finding)

    def test_empty_invocation_id_raises(self):
        finding = _confirmed_finding(evidence_quotes=[_quote(invocation_id="")])
        with pytest.raises(GroundingError, match="non-empty string"):
            validate_evidence_quotes(finding)

    def test_valid_invocation_id_passes(self):
        finding = _confirmed_finding(
            evidence_quotes=[_quote(invocation_id="inv_abc123")]
        )
        validate_evidence_quotes(finding)  # no raise

    def test_multiple_valid_quotes_pass(self):
        finding = _confirmed_finding(evidence_quotes=[_quote(), _quote(tool="parse_prefetch")])
        validate_evidence_quotes(finding)  # no raise

    def test_uses_id_key_if_finding_id_absent(self):
        """Finding stored on disk uses 'id' key — validate_evidence_quotes accepts it."""
        finding = {
            "id": "F-testuser-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [],
        }
        with pytest.raises(GroundingError, match="F-testuser-001"):
            validate_evidence_quotes(finding)


# ---------------------------------------------------------------------------
# verify_finding_claims
# ---------------------------------------------------------------------------

class TestVerifyFindingClaims:
    def test_tool_attested_only(self, tmp_path):
        """Tool appears in audit log but nothing checks the claim → ATTESTED_ONLY."""
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001", "parse_amcache")])
        finding = _confirmed_finding(
            evidence_quotes=[_quote(tool="parse_amcache", invocation_id="inv_001")]
        )
        result = verify_finding_claims(finding, log_path)
        assert result.passed is True
        assert result.attested_only == 1
        assert result.claims[0].status == "ATTESTED_ONLY"

    def test_tool_by_name_only_is_attested(self, tmp_path):
        """No invocation_id — tool-name attestation sufficient."""
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001", "parse_amcache")])
        finding = _confirmed_finding(
            evidence_quotes=[_quote(tool="parse_amcache")]  # no invocation_id
        )
        result = verify_finding_claims(finding, log_path)
        assert result.attested_only == 1
        assert result.passed is True

    def test_invocation_id_not_found_ungrounded(self, tmp_path):
        """invocation_id missing from audit log → UNGROUNDED."""
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_OTHER")])
        finding = _confirmed_finding(
            evidence_quotes=[_quote(invocation_id="inv_MISSING")]
        )
        result = verify_finding_claims(finding, log_path)
        assert result.ungrounded == 1
        assert result.passed is True  # UNGROUNDED does not fail

    def test_tool_not_in_log_ungrounded(self, tmp_path):
        """Tool name not present in audit log → UNGROUNDED."""
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001", "parse_amcache")])
        finding = _confirmed_finding(
            evidence_quotes=[_quote(tool="parse_shimcache")]  # never called
        )
        result = verify_finding_claims(finding, log_path)
        assert result.ungrounded == 1

    def test_audit_field_check_alone_is_not_proof(self, tmp_path):
        """audit_field check passes but does not prove the claim → ATTESTED_ONLY."""
        entry = _audit_entry("inv_001", "parse_amcache", suspicious_count=3)
        log_path = _write_audit_log(tmp_path, [entry])
        finding = _confirmed_finding(evidence_quotes=[
            _quote(
                tool="parse_amcache",
                invocation_id="inv_001",
                audit_field="suspicious_count",
                audit_expected="> 0",
            )
        ])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is True
        assert result.attested_only == 1
        assert "field check passed" in result.claims[0].note

    def test_audit_field_check_contradicted(self, tmp_path):
        """audit_field check fails → CONTRADICTED, passed=False."""
        entry = _audit_entry("inv_001", "parse_amcache", suspicious_count=0)
        log_path = _write_audit_log(tmp_path, [entry])
        finding = _confirmed_finding(evidence_quotes=[
            _quote(
                tool="parse_amcache",
                invocation_id="inv_001",
                audit_field="suspicious_count",
                audit_expected="> 0",
            )
        ])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is False
        assert result.contradicted == 1
        assert "HALLUCINATION DETECTED" in result.claims[0].note

    def test_wrong_tool_for_invocation_id_contradicted(self, tmp_path):
        """invocation_id exists but tool name mismatches → CONTRADICTED."""
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001", "parse_amcache")])
        finding = _confirmed_finding(evidence_quotes=[
            _quote(tool="parse_prefetch", invocation_id="inv_001")
        ])
        result = verify_finding_claims(finding, log_path)
        assert result.contradicted == 1
        assert result.passed is False

    def test_inferred_no_quotes_inferred_labeled(self, tmp_path):
        """INFERRED finding with no quotes → INFERRED_LABELED, passed=True."""
        log_path = _write_audit_log(tmp_path, [])
        finding = _inferred_finding(evidence_quotes=[])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is True
        assert result.inferred_labeled == 1
        assert result.claims[0].status == "INFERRED_LABELED"

    def test_confirmed_no_quotes_ungrounded_fails(self, tmp_path):
        """CONFIRMED with no quotes → UNGROUNDED, passed=False."""
        log_path = _write_audit_log(tmp_path, [])
        finding = _confirmed_finding(evidence_quotes=[])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is False
        assert result.ungrounded == 1

    def test_multiple_quotes_all_attested(self, tmp_path):
        """Multiple quotes, all attested → all ATTESTED_ONLY."""
        entries = [
            _audit_entry("inv_001", "parse_amcache"),
            _audit_entry("inv_002", "parse_prefetch"),
        ]
        log_path = _write_audit_log(tmp_path, entries)
        finding = _confirmed_finding(evidence_quotes=[
            _quote(tool="parse_amcache", invocation_id="inv_001"),
            _quote(tool="parse_prefetch", invocation_id="inv_002",
                   claim="prefetch confirms execution"),
        ])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is True
        assert result.attested_only == 2
        assert result.total_claims == 2

    def test_mixed_attested_and_contradicted(self, tmp_path):
        """One ATTESTED_ONLY, one CONTRADICTED → passed=False."""
        entries = [
            _audit_entry("inv_001", "parse_amcache", suspicious_count=3),
            _audit_entry("inv_002", "parse_prefetch", suspicious_count=0),
        ]
        log_path = _write_audit_log(tmp_path, entries)
        finding = _confirmed_finding(evidence_quotes=[
            _quote(tool="parse_amcache", invocation_id="inv_001",
                   audit_field="suspicious_count", audit_expected="> 0"),
            _quote(tool="parse_prefetch", invocation_id="inv_002",
                   claim="prefetch suspicious", audit_field="suspicious_count",
                   audit_expected="> 0"),
        ])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is False
        assert result.attested_only == 1
        assert result.contradicted == 1

    def test_correlate_evidence_verdict_grounded(self, tmp_path):
        """Verify correlate_evidence verdict field from real audit schema."""
        entry = _audit_entry(
            "inv_corr_001",
            "correlate_evidence",
            parsed_record_count=2,
            **{
                "params": {"process_name": "subject_srv.exe", "case_dir": "/cases/test"},
                "sources_present": ["amcache", "prefetch"],
                "verdict": "CONFIRMED_RUNNING",
            },
        )
        log_path = _write_audit_log(tmp_path, [entry])
        finding = _confirmed_finding(evidence_quotes=[
            _quote(
                tool="correlate_evidence",
                invocation_id="inv_corr_001",
                claim="subject_srv.exe verdict is CONFIRMED_RUNNING",
                audit_field="verdict",
                audit_expected="== CONFIRMED_RUNNING",
            )
        ])
        result = verify_finding_claims(finding, log_path)
        assert result.passed is True
        assert result.grounded == 1

    def test_missing_audit_log_raises(self, tmp_path):
        finding = _confirmed_finding(evidence_quotes=[_quote()])
        with pytest.raises(GroundingError, match="not found"):
            verify_finding_claims(finding, str(tmp_path / "missing.jsonl"))

    def test_hallucination_rate_zero_when_only_attested(self, tmp_path):
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001")])
        finding = _confirmed_finding(
            evidence_quotes=[_quote(invocation_id="inv_001")]
        )
        result = verify_finding_claims(finding, log_path)
        assert result.hallucination_rate == 0.0
        assert result.grounding_rate == 0.0

    def test_uses_id_key_for_finding_id(self, tmp_path):
        """Stored record uses 'id' — verifier still works."""
        log_path = _write_audit_log(tmp_path, [_audit_entry("inv_001")])
        finding = {
            "id": "F-testuser-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [_quote(invocation_id="inv_001")],
        }
        result = verify_finding_claims(finding, log_path)
        assert result.finding_id == "F-testuser-001"
        assert result.passed is True


# ---------------------------------------------------------------------------
# get_attested_sources
# ---------------------------------------------------------------------------

class TestGetAttestedSources:
    def test_returns_tool_name_set(self, tmp_path):
        entries = [
            _audit_entry("inv_001", "parse_amcache"),
            _audit_entry("inv_002", "parse_prefetch"),
            _audit_entry("inv_003", "parse_amcache"),  # duplicate
        ]
        log_path = _write_audit_log(tmp_path, entries)
        sources = get_attested_sources(log_path)
        assert sources == {"parse_amcache", "parse_prefetch"}

    def test_empty_log_returns_empty_set(self, tmp_path):
        log_path = _write_audit_log(tmp_path, [])
        assert get_attested_sources(log_path) == set()

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(GroundingError, match="not found"):
            get_attested_sources(str(tmp_path / "no.jsonl"))


# ---------------------------------------------------------------------------
# assert_sources_attested
# ---------------------------------------------------------------------------

class TestAssertSourcesAttested:
    def test_all_attested_no_warnings(self):
        finding = _confirmed_finding(evidence_quotes=[
            _quote(tool="parse_amcache"),
            _quote(tool="parse_prefetch", claim="prefetch check"),
        ])
        warnings = assert_sources_attested(finding, {"parse_amcache", "parse_prefetch"})
        assert warnings == []

    def test_unattested_tool_produces_warning(self):
        finding = _confirmed_finding(evidence_quotes=[
            _quote(tool="parse_shimcache", claim="shimcache check")
        ])
        warnings = assert_sources_attested(finding, {"parse_amcache"})
        assert len(warnings) == 1
        assert "parse_shimcache" in warnings[0]

    def test_no_quotes_no_warnings(self):
        finding = _inferred_finding(evidence_quotes=[])
        assert assert_sources_attested(finding, {"parse_amcache"}) == []

    def test_multiple_unattested(self):
        finding = _confirmed_finding(evidence_quotes=[
            _quote(tool="parse_shimcache", claim="a"),
            _quote(tool="parse_network", claim="b"),
        ])
        warnings = assert_sources_attested(finding, set())
        assert len(warnings) == 2


# ---------------------------------------------------------------------------
# detect_baseline_assumptions
# ---------------------------------------------------------------------------

class TestDetectBaselineAssumptions:
    def test_clean_narrative_no_warnings(self):
        narrative = "subject_srv.exe was found in C:\\Windows\\Temp by amcache."
        assert detect_baseline_assumptions(narrative) == []

    def test_normally_runs_from_detected(self):
        narrative = "This binary normally runs from C:\\Windows\\System32."
        warnings = detect_baseline_assumptions(narrative)
        assert any("normally runs from" in w for w in warnings)

    def test_case_insensitive(self):
        narrative = "The process NORMALLY RUNS FROM System32."
        assert len(detect_baseline_assumptions(narrative)) >= 1

    def test_typically_spawned_by_detected(self):
        narrative = "svchost.exe is typically spawned by services.exe."
        assert len(detect_baseline_assumptions(narrative)) >= 1

    def test_in_a_normal_environment_detected(self):
        narrative = "In a normal environment this path would be System32."
        assert len(detect_baseline_assumptions(narrative)) >= 1

    def test_by_default_detected(self):
        narrative = "By default explorer runs."
        assert len(detect_baseline_assumptions(narrative)) >= 1

    def test_multiple_patterns_multiple_warnings(self):
        narrative = (
            "The process normally runs from System32. "
            "In a normal environment this is not suspicious."
        )
        assert len(detect_baseline_assumptions(narrative)) >= 2

    def test_empty_narrative(self):
        assert detect_baseline_assumptions("") == []


# ---------------------------------------------------------------------------
# VerificationResult helpers
# ---------------------------------------------------------------------------

class TestVerificationResultHelpers:
    def _make_result(self, grounded=1, ungrounded=0, contradicted=0,
                     inferred_labeled=0, passed=True):
        total = grounded + ungrounded + contradicted + inferred_labeled
        return VerificationResult(
            finding_id="F-001",
            total_claims=total,
            grounded=grounded,
            ungrounded=ungrounded,
            contradicted=contradicted,
            inferred_labeled=inferred_labeled,
            passed=passed,
        )

    def test_hallucination_rate_zero(self):
        r = self._make_result(grounded=5)
        assert r.hallucination_rate == 0.0

    def test_hallucination_rate_nonzero(self):
        r = self._make_result(grounded=3, contradicted=1, passed=False)
        assert r.hallucination_rate == 0.25

    def test_grounding_rate_full(self):
        r = self._make_result(grounded=4)
        assert r.grounding_rate == 1.0

    def test_grounding_rate_partial(self):
        r = self._make_result(grounded=3, ungrounded=1)
        assert r.grounding_rate == 0.75

    def test_zero_claims_rates(self):
        r = VerificationResult(
            finding_id="F-000", total_claims=0,
            grounded=0, ungrounded=0, contradicted=0, inferred_labeled=0,
        )
        assert r.hallucination_rate == 0.0
        assert r.grounding_rate == 1.0

    def test_to_dict_structure(self):
        claim = ClaimVerification(
            claim_text="tool='parse_amcache'",
            status="GROUNDED",
            supporting_invocation_id="inv_001",
            note="Verified.",
        )
        r = VerificationResult(
            finding_id="F-001", total_claims=1, grounded=1,
            ungrounded=0, contradicted=0, inferred_labeled=0,
            claims=[claim], passed=True,
        )
        d = r.to_dict()
        assert d["finding_id"] == "F-001"
        assert d["passed"] is True
        assert d["hallucination_rate"] == 0.0
        assert d["grounding_rate"] == 1.0
        assert len(d["claims"]) == 1
        assert d["claims"][0]["status"] == "GROUNDED"


# ---------------------------------------------------------------------------
# build_claim_accuracy_report
# ---------------------------------------------------------------------------

class TestBuildClaimAccuracyReport:
    def _result(self, finding_id="F-001", grounded=1, ungrounded=0,
                contradicted=0, inferred_labeled=0, passed=True):
        total = grounded + ungrounded + contradicted + inferred_labeled
        return VerificationResult(
            finding_id=finding_id, total_claims=total,
            grounded=grounded, ungrounded=ungrounded,
            contradicted=contradicted, inferred_labeled=inferred_labeled,
            passed=passed,
        )

    def test_all_grounded(self):
        results = [self._result("F-001", grounded=3), self._result("F-002", grounded=2)]
        report = build_claim_accuracy_report(results)
        assert report["total_claims"] == 5
        assert report["grounded"] == 5
        assert report["hallucination_rate"] == 0.0
        assert report["grounding_rate"] == 1.0
        assert report["all_passed"] is True

    def test_one_contradicted(self):
        results = [
            self._result("F-001", grounded=3),
            self._result("F-002", grounded=1, contradicted=1, passed=False),
        ]
        report = build_claim_accuracy_report(results)
        assert report["contradicted"] == 1
        assert report["all_passed"] is False
        assert report["hallucination_rate"] == round(1 / 5, 4)

    def test_empty_results(self):
        report = build_claim_accuracy_report([])
        assert report["total_claims"] == 0
        assert report["grounding_rate"] == 1.0
        assert report["hallucination_rate"] == 0.0
        assert report["all_passed"] is True
        assert report["findings"] == []

    def test_findings_list_populated(self):
        results = [self._result("F-001"), self._result("F-002")]
        report = build_claim_accuracy_report(results)
        assert len(report["findings"]) == 2
        ids = {f["finding_id"] for f in report["findings"]}
        assert ids == {"F-001", "F-002"}


def test_check_audit_field_no_space_operator():
    """CR-4 regression: '>0' without space must parse as numeric, not substring match."""
    from mcp_server.tools.grounding import _check_audit_field
    entry = {"suspicious_count": 3}
    ok, msg = _check_audit_field(entry, "suspicious_count", ">0")
    assert ok == "OK", f"Expected True for 3 > 0, got: {msg}"
    ok2, msg2 = _check_audit_field(entry, "suspicious_count", ">=10")
    assert ok2 == "MISMATCH", f"Expected MISMATCH for 3 >= 10, got: {ok2} / {msg2}"


def test_check_audit_field_stringified_boolean():
    """CR-5 regression: string 'false' must not be truthy when expected='true'."""
    from mcp_server.tools.grounding import _check_audit_field
    entry = {"capped": "false"}
    ok, _ = _check_audit_field(entry, "capped", "true")
    assert ok == "MISMATCH"
    ok2, _ = _check_audit_field(entry, "capped", "false")
    assert ok2 == "OK"


import pytest  # noqa: E402


@pytest.mark.parametrize("bad_quotes", ["not a list", "", 0, {}])
def test_record_finding_non_list_evidence_quotes_raises(tmp_path, monkeypatch, bad_quotes):
    """CR-7 regression: non-list evidence_quotes must raise GroundingSchemaError."""
    import mcp_server.tools.findings as _findings_mod
    import mcp_server.tools._shared as _shared_mod
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    (tmp_path / "audit").mkdir()
    monkeypatch.setattr(_findings_mod, "_case_dir", lambda: case_dir)
    monkeypatch.setattr(_shared_mod, "AUDIT_FILE", tmp_path / "audit" / "mcp.jsonl")
    from mcp_server.tools.findings import record_finding
    from mcp_server.tools.grounding import GroundingSchemaError
    with pytest.raises(GroundingSchemaError, match="must be a list"):
        record_finding(
            title="T", observation="O", interpretation="I",
            confidence="CONFIRMED", artifact_source="/a", supporting_tool="parse_amcache",
            evidence_quotes=bad_quotes,
        )


# ===========================================================================
# Tier 2: _verify_exact_value_in_csv unit tests
# ===========================================================================

class TestVerifyExactValueInCsv:

    def test_value_found_exact_match(self, tmp_path):
        csv = tmp_path / "amcache.csv"
        csv.write_text("Name,Path\nsubject_srv.exe,C:\\Temp\\subject_srv.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv)], "subject_srv.exe")
        assert found is True
        assert "subject_srv.exe" in note

    def test_value_found_case_insensitive(self, tmp_path):
        csv = tmp_path / "amcache.csv"
        csv.write_text("Name\nSUBJECT_SRV.EXE\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv)], "subject_srv.exe")
        assert found is True

    def test_full_path_field_does_not_match_filename_alone(self, tmp_path):
        # Exact field equality — "C:\Windows\Temp\subject_srv.exe" != "subject_srv.exe"
        # Prevents false grounding: subject_srv.exe.bak or full paths must not match.
        csv = tmp_path / "amcache.csv"
        csv.write_text("Path\nC:\\Windows\\Temp\\subject_srv.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv)], "subject_srv.exe")
        assert found is False  # full path field != filename alone

    def test_exact_field_value_matches(self, tmp_path):
        # A field that IS exactly the value → matches (case-insensitive).
        csv = tmp_path / "amcache.csv"
        csv.write_text("Name,Path\nsubject_srv.exe,C:\\Windows\\Temp\\subject_srv.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv)], "subject_srv.exe")
        assert found is True  # "Name" field is exactly "subject_srv.exe"

    def test_value_not_found(self, tmp_path):
        csv = tmp_path / "amcache.csv"
        csv.write_text("Name\nlegit.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv)], "subject_srv.exe")
        assert found is False
        assert "NOT found" in note

    def test_empty_csv_files_list(self):
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([], "subject_srv.exe")
        assert found is False
        assert "no CSV files" in note

    def test_searches_multiple_files_stops_on_first_hit(self, tmp_path):
        csv1 = tmp_path / "miss.csv"
        csv1.write_text("Name\nlegit.exe\n")
        csv2 = tmp_path / "hit.csv"
        csv2.write_text("Name\nsubject_srv.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv1), str(csv2)], "subject_srv.exe")
        assert found is True
        assert "found in CSV output" in note  # path not exposed — CR2 path-disclosure fix

    def test_unreadable_file_skipped_continues_to_next(self, tmp_path):
        missing = tmp_path / "does_not_exist.csv"
        good = tmp_path / "good.csv"
        good.write_text("Name\nsubject_srv.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(missing), str(good)], "subject_srv.exe")
        assert found is True

    def test_all_files_unreadable_returns_not_found(self, tmp_path):
        missing = tmp_path / "does_not_exist.csv"
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(missing)], "subject_srv.exe")
        assert found is False

    def test_note_contains_searched_path_on_miss(self, tmp_path):
        csv = tmp_path / "amcache.csv"
        csv.write_text("Name\nlegit.exe\n")
        from mcp_server.tools.grounding import _verify_exact_value_in_csv
        found, note, _ = _verify_exact_value_in_csv([str(csv)], "subject_srv.exe")
        assert "NOT found" in note  # path not exposed — CR2 path-disclosure fix
        assert "1 file(s) read" in note


# ===========================================================================
# Tier 2: verify_finding_claims — else branch (attestation + exact_value)
# ===========================================================================

class TestVerifyFindingClaimsTier2AttestedBranch:

    def _make_audit_log(self, tmp_path, csv_content):
        import json, uuid
        csv_path = tmp_path / "amcache_output.csv"
        csv_path.write_text(csv_content)
        inv_id = f"inv_{uuid.uuid4().hex[:8]}"
        audit = tmp_path / "mcp.jsonl"
        entry = {
            "invocation_id": inv_id,
            "tool": "parse_amcache",
            "ts": "2026-05-13T10:00:00Z",
            "examiner": "test",
            "cmd": "AmcacheParser",
            "returncode": 0,
            "stdout_lines": 1,
            "stderr_excerpt": "",
            "parsed_record_count": 1,
            "duration_ms": 100,
            "extra": {
                "amcache_path": str(tmp_path / "Amcache.hve"),
                "output_dir": str(tmp_path),
                "csv_files": [str(csv_path)],
                "suspicious_count": 1,
                "capped": False,
            },
        }
        audit.write_text(json.dumps(entry) + "\n")
        return audit, inv_id

    def test_exact_value_found_in_csv_grounded(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log(
            tmp_path, "Name,Path\nsubject_srv.exe,C:\\Temp\\subject_srv.exe\n"
        )
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "subject_srv.exe was present in Amcache",
                "invocation_id": inv_id,
                "exact_value": "subject_srv.exe",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.contradicted == 0
        assert result.grounded == 1
        assert result.passed is True
        assert "Tier 2" in result.claims[0].note

    def test_exact_value_not_in_csv_contradicted(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log(
            tmp_path, "Name,Path\nlegit.exe,C:\\Windows\\legit.exe\n"
        )
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "subject_srv.exe was present in Amcache",
                "invocation_id": inv_id,
                "exact_value": "subject_srv.exe",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.contradicted == 1
        assert result.grounded == 0
        assert result.passed is False
        assert "HALLUCINATION DETECTED (Tier 2)" in result.claims[0].note

    def test_no_exact_value_is_attested_only(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log(tmp_path, "Name\nlegit.exe\n")
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "Amcache was parsed",
                "invocation_id": inv_id,
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.attested_only == 1
        assert result.contradicted == 0
        note = result.claims[0].note
        assert "Tier 1" in note or "attested" in note.lower()

    def test_no_csv_files_in_audit_is_attested_only(self, tmp_path):
        import json
        inv_id = "inv_nocsv001"
        audit = tmp_path / "mcp.jsonl"
        entry = {
            "invocation_id": inv_id,
            "tool": "parse_prefetch",
            "ts": "2026-05-13T10:00:00Z",
            "examiner": "test",
            "cmd": "pyscca",
            "returncode": 0,
            "stdout_lines": 1,
            "stderr_excerpt": "",
            "parsed_record_count": 1,
            "duration_ms": 50,
            "extra": {
                "prefetch_path": str(tmp_path / "Prefetch"),
                "pf_files_found": 1,
                "parse_errors": 0,
                "suspicious_count": 1,
                "capped": False,
            },
        }
        audit.write_text(json.dumps(entry) + "\n")
        from mcp_server.tools.grounding import verify_finding_claims
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_prefetch",
                "claim": "subject_srv.exe ran 8 times",
                "invocation_id": inv_id,
                "exact_value": "subject_srv.exe",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.grounded == 0
        assert result.attested_only == 1
        assert result.contradicted == 0
        note = result.claims[0].note
        assert "Tier 1" in note or "csv_files" in note.lower() or "attested" in note.lower()


# ===========================================================================
# Tier 2: unreadable CSV must NOT certify the claim
#
# Regression tests for the fail-open defect: when csv_files was present and
# exact_value was supplied but every cited CSV was skipped (oversized,
# missing/unreadable, or outside CASEFILE_CASE_ROOT), the verifier returned
# GROUNDED with a "Tier 1 attestation only" note. That counted unverified
# values toward the published grounding rate. Correct status is UNGROUNDED:
# CONTRADICTED would be wrong (no evidence against the claim) but so is
# certifying it (no evidence for it).
# ===========================================================================

class TestTier2UnreadableCsvIsUngrounded:

    def _audit_with_csv_files(self, tmp_path, csv_files):
        import json
        inv_id = "inv_unreadable001"
        audit = tmp_path / "mcp.jsonl"
        entry = {
            "invocation_id": inv_id,
            "tool": "parse_amcache",
            "ts": "2026-12-29T10:00:00Z",
            "examiner": "test",
            "cmd": "AmcacheParser",
            "returncode": 0,
            "stdout_lines": 1,
            "stderr_excerpt": "",
            "parsed_record_count": 5,
            "duration_ms": 200,
            "csv_files": [str(p) for p in csv_files],
        }
        audit.write_text(json.dumps(entry) + "\n")
        return audit, inv_id

    def _finding(self, inv_id, exact_value="csrss.exe"):
        return {
            "id": "F-tier2-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "csrss.exe present in Amcache",
                "invocation_id": inv_id,
                "exact_value": exact_value,
            }],
        }

    def test_missing_csv_file_is_ungrounded_not_grounded(self, tmp_path):
        """Cited CSV does not exist on disk — cannot verify, must not certify."""
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._audit_with_csv_files(
            tmp_path, [tmp_path / "does_not_exist.csv"]
        )
        result = verify_finding_claims(self._finding(inv_id), str(audit))
        assert result.ungrounded == 1
        assert result.grounded == 0
        assert result.contradicted == 0, "absence of a readable CSV is not a fabrication"
        assert "could not run" in result.claims[0].note

    def test_oversized_csv_is_ungrounded_not_grounded(self, tmp_path, monkeypatch):
        """CSV above the size guard is skipped — skipping must cost the claim."""
        from mcp_server.tools import grounding
        csv_path = tmp_path / "huge.csv"
        csv_path.write_text("Name\ncsrss.exe\n", encoding="utf-8")
        # Shrink the guard rather than writing a 512 MB file.
        monkeypatch.setattr(grounding, "_MAX_CSV_BYTES", 4)
        audit, inv_id = self._audit_with_csv_files(tmp_path, [csv_path])
        result = grounding.verify_finding_claims(self._finding(inv_id), str(audit))
        assert result.ungrounded == 1
        assert result.grounded == 0
        assert result.contradicted == 0

    def test_csv_outside_case_root_is_ungrounded(self, tmp_path, monkeypatch):
        """CSV outside CASEFILE_CASE_ROOT is skipped — claim stays unverified."""
        from mcp_server.tools.grounding import verify_finding_claims
        outside = tmp_path / "outside"
        outside.mkdir()
        csv_path = outside / "amcache.csv"
        csv_path.write_text("Name\ncsrss.exe\n", encoding="utf-8")
        case_root = tmp_path / "case"
        (case_root / "audit").mkdir(parents=True)
        audit, inv_id = self._audit_with_csv_files(case_root, [csv_path])
        monkeypatch.setenv("CASEFILE_CASE_ROOT", str(case_root))
        result = verify_finding_claims(self._finding(inv_id), str(audit))
        assert result.ungrounded == 1
        assert result.grounded == 0
        assert result.contradicted == 0

    def test_readable_csv_still_grounds_normally(self, tmp_path):
        """Control: a readable CSV containing the value still passes Tier 2."""
        from mcp_server.tools.grounding import verify_finding_claims
        csv_path = tmp_path / "amcache.csv"
        csv_path.write_text("Name,SHA1\ncsrss.exe,abc123\n", encoding="utf-8")
        audit, inv_id = self._audit_with_csv_files(tmp_path, [csv_path])
        result = verify_finding_claims(self._finding(inv_id), str(audit))
        assert result.grounded == 1
        assert result.ungrounded == 0
        assert "Tier 2 CSV check passed" in result.claims[0].note

    def test_readable_csv_without_value_still_contradicts(self, tmp_path):
        """Control: a readable CSV lacking the value is still CONTRADICTED."""
        from mcp_server.tools.grounding import verify_finding_claims
        csv_path = tmp_path / "amcache.csv"
        csv_path.write_text("Name,SHA1\nexplorer.exe,def456\n", encoding="utf-8")
        audit, inv_id = self._audit_with_csv_files(tmp_path, [csv_path])
        result = verify_finding_claims(self._finding(inv_id), str(audit))
        assert result.contradicted == 1
        assert result.grounded == 0


# ===========================================================================
# ATTESTED_ONLY: a quoted value with no CSV to check it against
# The PID and process name below are invented; no tool ever produced them.
# ===========================================================================

class TestAttestedOnly:

    def _result(self, tmp_path, quote_extra, confidence="CONFIRMED"):
        import json
        from mcp_server.tools.grounding import verify_finding_claims
        audit = tmp_path / "mcp.jsonl"
        audit.write_text(json.dumps({
            "invocation_id": "mem-madeup01", "tool": "Volatility3",
            "plugin": "windows.pslist", "parsed_record_count": 129,
        }) + "\n", encoding="utf-8")
        finding = {"id": "F-mem-001", "confidence": confidence, "evidence_quotes": [{
            "tool": "parse_memory", "claim": "madeup_proc.exe is PID 99999",
            "invocation_id": "mem-madeup01", **quote_extra,
        }]}
        return verify_finding_claims(finding, str(audit))

    def test_invented_memory_value_is_not_grounded(self, tmp_path):
        result = self._result(tmp_path, {"exact_value": "99999"})
        assert result.claims[0].status == "ATTESTED_ONLY"
        assert (result.attested_only, result.grounded) == (1, 0)
        assert (result.ungrounded, result.contradicted) == (0, 0)
        assert result.grounding_rate == 0.0
        assert result.passed is True

    def test_passing_audit_field_does_not_vouch_for_the_value(self, tmp_path):
        result = self._result(tmp_path, {
            "exact_value": "99999",
            "audit_field": "parsed_record_count", "audit_expected": "> 0",
        })
        assert result.claims[0].status == "ATTESTED_ONLY"

    def test_claim_that_quotes_no_value_is_attested_only_too(self, tmp_path):
        result = self._result(tmp_path, {})
        assert result.claims[0].status == "ATTESTED_ONLY"
        assert result.attested_only == 1

    def test_report_counts_it_separately(self, tmp_path):
        from mcp_server.tools.grounding import build_claim_accuracy_report
        report = build_claim_accuracy_report([self._result(tmp_path, {"exact_value": "99999"})])
        assert report["attested_only"] == 1
        assert report["grounded"] == 0
        assert report["findings"][0]["attested_only"] == 1

    def test_asks_for_one_retry_and_is_not_reported_as_wrong(self, tmp_path):
        import json, os, subprocess, sys
        from pathlib import Path
        self._result(tmp_path, {})  # writes the audit log
        findings = tmp_path / "findings.json"
        findings.write_text(json.dumps([{
            "id": "F-mem-001", "confidence": "CONFIRMED", "evidence_quotes": [{
                "tool": "parse_memory", "claim": "madeup_proc.exe is PID 99999",
                "invocation_id": "mem-madeup01", "exact_value": "99999",
            }],
        }]), encoding="utf-8")
        root = Path(__file__).resolve().parent.parent
        env = {**os.environ, "CASE_DIR": str(tmp_path), "PYTHONPATH": str(root),
               "AUDIT_LOG": str(tmp_path / "mcp.jsonl"), "FINDINGS_FILE": str(findings),
               "CLAIM_REPORT": str(tmp_path / "report.json")}
        for script in ("grounding_verify.py", "grounding_recheck.py"):
            run = subprocess.run([sys.executable, str(root / "scripts" / script)],
                                 env=env, capture_output=True, text=True, timeout=60)
            # 4 = nothing contradicted, but something was not proven
            assert run.returncode == 4, run.stdout + run.stderr
            report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
            assert (report["attested_only"], report["contradicted"]) == (1, 0)


# ===========================================================================
# No exact_value: GROUNDED only when the audit_field check states the claim
# ===========================================================================

_CORR = {"tool": "correlate_evidence", "params": {"process_name": "subject_srv.exe"},
         "verdict": "NOT_FOUND", "parsed_record_count": 0}
_HOST = {"tool": "detect_host_type", "host_type": "MEMORY_ONLY", "parsed_record_count": 1}
_PSLIST = {"tool": "Volatility3", "parsed_record_count": 0}


@pytest.mark.parametrize("entry, field, expected, claim, status", [
    (_CORR, "verdict", "NOT_FOUND", "subject_srv.exe verdict is NOT_FOUND", "GROUNDED"),
    (_HOST, "host_type", "== MEMORY_ONLY", "Host classified as MEMORY_ONLY", "GROUNDED"),
    (_PSLIST, "parsed_record_count", "0", "pslist returned 0 records", "GROUNDED"),
    # a check that passes without saying what the claim says
    (_PSLIST, "parsed_record_count", ">= 0", "madeup.exe is PID 99999", "ATTESTED_ONLY"),
    (_PSLIST, "parsed_record_count", "0", "madeup.exe is PID 0", "ATTESTED_ONLY"),
    # wrong process, negated, or carrying a second statement
    (_CORR, "verdict", "NOT_FOUND", "madeup.exe verdict is NOT_FOUND", "ATTESTED_ONLY"),
    (_CORR, "verdict", "NOT_FOUND", "subject_srv.exe is not NOT_FOUND", "ATTESTED_ONLY"),
    (_CORR, "verdict", "NOT_FOUND",
     "subject_srv.exe is NOT_FOUND because it was wiped", "ATTESTED_ONLY"),
    # inputs and counts of sources prove nothing
    (_CORR, "params.process_name", "subject_srv.exe", "subject_srv.exe ran", "ATTESTED_ONLY"),
    (_CORR, "parsed_record_count", "0", "found 0 records", "ATTESTED_ONLY"),
])
def test_what_an_audit_field_proves(tmp_path, entry, field, expected, claim, status):
    log_path = _write_audit_log(tmp_path, [{"invocation_id": "inv_p", **entry}])
    finding = _confirmed_finding(evidence_quotes=[_quote(
        tool=entry["tool"], invocation_id="inv_p", claim=claim,
        audit_field=field, audit_expected=expected)])
    assert verify_finding_claims(finding, log_path).claims[0].status == status


def test_proof_needs_a_cited_invocation_id(tmp_path):
    log_path = _write_audit_log(tmp_path, [{"invocation_id": "inv_p", **_HOST}])
    finding = _confirmed_finding(evidence_quotes=[_quote(
        tool="detect_host_type", claim="Host classified as MEMORY_ONLY",
        audit_field="host_type", audit_expected="MEMORY_ONLY")])
    assert verify_finding_claims(finding, log_path).claims[0].status == "ATTESTED_ONLY"


# ===========================================================================
# Tool name resolution — generic MCP prefix strip
# ===========================================================================

class TestResolveToolNamePrefixStrip:

    def test_prefixed_parser_resolves_to_backend_name(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("mcp__casefile__parse_prefetch") == "pyscca"

    def test_prefixed_tool_without_alias_entry_still_resolves(self):
        """The bug class 891956b patched three instances of: any registered
        tool cited in prefixed form must resolve, not only the hardcoded few."""
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("mcp__casefile__parse_usn_journal") == "parse_usn_journal"
        assert _resolve_tool_name("mcp__casefile__check_timeline_contradictions") == (
            "check_timeline_contradictions"
        )

    def test_unprefixed_and_unknown_names_pass_through(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("pyscca") == "pyscca"
        assert _resolve_tool_name("unknown_tool") == "unknown_tool"
        assert _resolve_tool_name("") == ""


# ===========================================================================
# Tier 2: verify_finding_claims — audit_field satisfied + exact_value
# ===========================================================================

class TestVerifyFindingClaimsTier2FieldBranch:

    def _make_audit_log_with_field(self, tmp_path, csv_content):
        import json
        csv_path = tmp_path / "amcache_output.csv"
        csv_path.write_text(csv_content)
        inv_id = "inv_field001"
        audit = tmp_path / "mcp.jsonl"
        entry = {
            "invocation_id": inv_id,
            "tool": "parse_amcache",
            "ts": "2026-05-13T10:00:00Z",
            "examiner": "test",
            "cmd": "AmcacheParser",
            "returncode": 0,
            "stdout_lines": 1,
            "stderr_excerpt": "",
            "parsed_record_count": 5,
            "duration_ms": 200,
            "extra": {
                "amcache_path": str(tmp_path / "Amcache.hve"),
                "output_dir": str(tmp_path),
                "csv_files": [str(csv_path)],
                "suspicious_count": 3,
                "capped": False,
            },
        }
        audit.write_text(json.dumps(entry) + "\n")
        return audit, inv_id

    def test_field_pass_and_csv_pass_grounded(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log_with_field(
            tmp_path, "Name\nsubject_srv.exe\n"
        )
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "3 suspicious entries found",
                "invocation_id": inv_id,
                "audit_field": "extra.suspicious_count",
                "audit_expected": ">= 1",
                "exact_value": "subject_srv.exe",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.grounded == 1
        assert result.contradicted == 0
        assert "Tier 2 CSV check passed" in result.claims[0].note

    def test_field_pass_but_csv_fail_contradicted(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log_with_field(
            tmp_path, "Name\nlegit.exe\n"
        )
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "subject_srv.exe found with 3 suspicious entries",
                "invocation_id": inv_id,
                "audit_field": "extra.suspicious_count",
                "audit_expected": ">= 1",
                "exact_value": "subject_srv.exe",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.contradicted == 1
        assert result.grounded == 0
        assert "HALLUCINATION DETECTED (Tier 2)" in result.claims[0].note

    def test_field_pass_no_exact_value_is_attested_only(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log_with_field(
            tmp_path, "Name\nlegit.exe\n"
        )
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "suspicious entries found",
                "invocation_id": inv_id,
                "audit_field": "extra.suspicious_count",
                "audit_expected": ">= 1",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.attested_only == 1
        assert result.contradicted == 0

    def test_field_fail_csv_not_checked(self, tmp_path):
        from mcp_server.tools.grounding import verify_finding_claims
        audit, inv_id = self._make_audit_log_with_field(
            tmp_path, "Name\nsubject_srv.exe\n"
        )
        finding = {
            "id": "F-001",
            "confidence": "CONFIRMED",
            "evidence_quotes": [{
                "tool": "parse_amcache",
                "claim": "zero suspicious entries",
                "invocation_id": inv_id,
                "audit_field": "extra.suspicious_count",
                "audit_expected": "== 0",
                "exact_value": "subject_srv.exe",
            }],
        }
        result = verify_finding_claims(finding, str(audit))
        assert result.contradicted == 1
        note = result.claims[0].note
        assert "HALLUCINATION DETECTED" in note
        assert "Tier 2" not in note


# ---------------------------------------------------------------------------
# _resolve_tool_name
# ---------------------------------------------------------------------------
class TestResolveToolName:
    def test_parse_prefetch_resolves_to_pyscca(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("parse_prefetch") == "pyscca"

    def test_parse_memory_resolves_to_volatility3(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("parse_memory") == "Volatility3"

    def test_parse_event_logs_resolves_to_evtxecmd(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("parse_event_logs") == "EvtxECmd"

    def test_parse_registry_resolves_to_recmd(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("parse_registry") == "RECmd"

    def test_parse_amcache_resolves_to_amcacheparser(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("parse_amcache") == "AmcacheParser"

    def test_parse_mft_resolves_to_mftecmd(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("parse_mft") == "MFTECmd"

    def test_canonical_name_passthrough(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("pyscca") == "pyscca"
        assert _resolve_tool_name("Volatility3") == "Volatility3"
        assert _resolve_tool_name("EvtxECmd") == "EvtxECmd"

    def test_unknown_name_passthrough(self):
        from mcp_server.tools.grounding import _resolve_tool_name
        assert _resolve_tool_name("some_unknown_tool") == "some_unknown_tool"


# ---------------------------------------------------------------------------
# A time alone is not proof
# ---------------------------------------------------------------------------

_TIMES = [
    "2020-01-02 03:04:05",
    "2020-01-02 03:04:05.1234567",
    "2020-01-02T03:04:05.123456Z",
    "2020-01-02 03:04:05.000000 UTC",
    "2020-01-02T03:04:05+00:00",
    "1/2/2020 3:04:05 PM",
    "2020-01-02",
    "03:04:05",
    "Created: 2020-01-02 03:04:05",
    "Created0x10: 1/2/2020 3:04:05 PM",
    "2020-01-02 03:04:05, 2020-01-03 03:04:05",
]
_NOT_TIMES = [
    "example.exe",
    "192.0.2.10",
    "192.0.2.10:445",
    "10.0.19041.1",
    "1234",
    r"c:\example\2020-01-02\example.exe",
    "example-2020-01-02.log",
    "Started at 2020-01-02 03:04:05 by example",
    "Name: ExampleService",
]


def _csv_claim(tmp_path, rows, confidence="CONFIRMED", **quoted):
    """Verify one quote against a CSV holding *rows*; return the whole result."""
    csv_path = tmp_path / "out.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["first", "second"])
        writer.writerows(rows)
    audit = _write_audit_log(tmp_path, [_audit_entry(csv_files=[str(csv_path)])])
    quote = {**_quote(invocation_id="inv_001"), **quoted}
    finding = _confirmed_finding(evidence_quotes=[quote])
    finding["confidence"] = confidence
    return verify_finding_claims(finding, audit)


@pytest.mark.parametrize("value", _TIMES)
def test_a_time_alone_is_not_grounded(tmp_path, value):
    result = _csv_claim(tmp_path, [[value, "example.exe"]], exact_value=value)
    assert result.claims[0].status == "ATTESTED_ONLY"
    assert result.grounded == 0 and result.attested_only == 1
    assert "only a time" in result.claims[0].note
    assert build_claim_accuracy_report([result])["tier2_verified"] == 0


@pytest.mark.parametrize("value", _NOT_TIMES)
def test_other_values_are_still_grounded(tmp_path, value):
    result = _csv_claim(tmp_path, [[value, "x"]], exact_value=value)
    assert result.claims[0].status == "GROUNDED"


def test_a_time_with_another_value_from_its_row_is_grounded(tmp_path):
    result = _csv_claim(tmp_path, [["2020-01-02 03:04:05", "example.exe"]],
                        exact_values=["2020-01-02 03:04:05", "example.exe"])
    assert result.claims[0].status == "GROUNDED"


def test_two_times_from_one_row_are_still_only_times(tmp_path):
    pair = ["2020-01-02 03:04:05", "2020-01-03 03:04:05"]
    result = _csv_claim(tmp_path, [pair], exact_values=pair)
    assert result.claims[0].status == "ATTESTED_ONLY"


@pytest.mark.parametrize("quoted", [
    {"exact_value": "2020-09-09 09:09:09"},
    {"exact_values": ["2020-01-02 03:04:05", "other.exe"]},   # each real, different rows
])
def test_a_wrong_time_is_still_contradicted(tmp_path, quoted):
    rows = [["2020-01-02 03:04:05", "example.exe"], ["2020-05-05 05:05:05", "other.exe"]]
    assert _csv_claim(tmp_path, rows, **quoted).claims[0].status == "CONTRADICTED"


@pytest.mark.parametrize("confidence, value, unproven", [
    ("CONFIRMED", "2020-01-02 03:04:05", True),
    ("CONFIRMED", "example.exe", False),
    ("INFERRED", "2020-01-02 03:04:05", False),
])
def test_confirmed_with_nothing_grounded_is_counted_apart(tmp_path, confidence, value, unproven):
    result = _csv_claim(tmp_path, [["2020-01-02 03:04:05", "example.exe"]],
                        confidence=confidence, exact_value=value)
    assert result.confirmed_without_grounded is unproven
    report = build_claim_accuracy_report([result])
    assert report["confirmed_without_grounded"] == int(unproven)
    assert report["confirmed_without_grounded_ids"] == ([result.finding_id] if unproven else [])
    assert report["total_claims"] == 1      # not added to the claim totals


def test_confirmed_with_no_quotes_is_counted(tmp_path):
    audit = _write_audit_log(tmp_path, [_audit_entry()])
    result = verify_finding_claims(_confirmed_finding(), audit)
    assert result.confirmed_without_grounded
