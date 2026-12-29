"""parse_memory and correlate_evidence save a CSV, so quoted values are checked.

All process names, PIDs and hashes below are invented.
"""
import json
import subprocess

import pytest

from mcp_server.tools import correlation
from mcp_server.tools.correlation import SourceResult, correlate_evidence
from mcp_server.tools.grounding import verify_finding_claims
from mcp_server.tools.memory import parse_memory

PSLIST = (
    "Volatility 3 Framework 2.20.0\n\n"
    "PID\tPPID\tImageFileName\n\n"
    "4321\t4\tmadeup_svc.exe\n"
    "* 4400\t4321\tmadeup_kid.exe\n"
)


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    root.mkdir()
    monkeypatch.setenv("CASEFILE_CASE_ROOT", str(root))
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(root))
    monkeypatch.setattr("mcp_server.tools._shared.AUDIT_FILE", root / "audit.jsonl")
    monkeypatch.setattr("mcp_server.tools.memory._analysis_dir", lambda: root / "analysis")
    return root


def _status(case, tool, invocation_id, value):
    finding = {"id": "F-1", "confidence": "CONFIRMED", "evidence_quotes": [{
        "tool": tool, "claim": f"the output contains {value}",
        "invocation_id": invocation_id, "exact_value": value,
    }]}
    return verify_finding_claims(finding, str(case / "audit.jsonl")).claims[0].status


def _last_entry(case):
    return json.loads((case / "audit.jsonl").read_text(encoding="utf-8").splitlines()[-1])


def _run_memory(case, monkeypatch, stdout, use_cache=False):
    image = case / "image.raw"
    image.write_bytes(b"not a real memory image")
    monkeypatch.setattr(
        "mcp_server.tools.memory.run_tool",
        lambda cmd, timeout=0: subprocess.CompletedProcess(cmd, 0, stdout, ""),
    )
    return parse_memory(str(image), "windows.pslist", use_cache=use_cache)


@pytest.mark.parametrize("value, status", [
    ("madeup_svc.exe", "GROUNDED"),
    ("4400", "GROUNDED"),            # the pstree "* " marker is not part of the PID
    ("99999", "CONTRADICTED"),
])
def test_memory_values_are_checked(case, monkeypatch, value, status):
    result = _run_memory(case, monkeypatch, PSLIST)
    assert _status(case, "parse_memory", result["invocation_id"], value) == status


def test_cached_memory_result_lists_a_csv_too(case, monkeypatch):
    _run_memory(case, monkeypatch, PSLIST)
    result = _run_memory(case, monkeypatch, PSLIST, use_cache=True)
    assert result["cached"] is True
    assert _status(case, "parse_memory", result["invocation_id"], "4321") == "GROUNDED"


def test_no_records_means_no_csv(case, monkeypatch):
    result = _run_memory(case, monkeypatch, "Volatility 3 Framework 2.20.0\n")
    assert _last_entry(case)["csv_files"] == []
    assert _status(case, "parse_memory", result["invocation_id"], "4321") == "ATTESTED_ONLY"


def _stub_sources(monkeypatch, **found):
    for source in ("amcache", "prefetch", "memory", "mft"):
        details = found.get(source)
        monkeypatch.setattr(
            correlation, f"_call_parse_{source}",
            lambda name, case_dir, s=source, d=details: SourceResult(
                source=s, present=d is not None, details=d or {}),
        )


@pytest.mark.parametrize("value, status", [
    ("4321", "GROUNDED"),
    ("CONFIRMED_RUNNING", "GROUNDED"),
    ("99999", "CONTRADICTED"),
])
def test_correlation_values_are_checked(case, monkeypatch, value, status):
    _stub_sources(
        monkeypatch,
        memory={"pid": "4321", "image_filename": "madeup_svc.exe"},
        prefetch={"executable_name": "MADEUP_SVC.EXE", "run_count": 3},
    )
    result = correlate_evidence("madeup_svc.exe", str(case))
    assert _status(case, "correlate_evidence", result["invocation_id"], value) == status


def test_queried_name_does_not_ground_itself(case, monkeypatch):
    _stub_sources(monkeypatch)
    result = correlate_evidence("never_there.exe", str(case))
    assert result["verdict"] == "NOT_FOUND"
    inv = result["invocation_id"]
    assert _status(case, "correlate_evidence", inv, "never_there.exe") == "CONTRADICTED"
    assert _status(case, "correlate_evidence", inv, "NOT_FOUND") == "GROUNDED"
