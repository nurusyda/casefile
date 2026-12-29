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


# ── Values that must share a row ────────────────────────────────────────────

def _pair_status(case, tool, invocation_id, values):
    finding = {"id": "F-1", "confidence": "CONFIRMED", "evidence_quotes": [{
        "tool": tool, "claim": " / ".join(values),
        "invocation_id": invocation_id, "exact_values": values,
    }]}
    return verify_finding_claims(finding, str(case / "audit.jsonl")).claims[0].status


@pytest.mark.parametrize("values, status", [
    (["madeup_svc.exe", "4321"], "GROUNDED"),
    (["madeup_kid.exe", "4400", "4321"], "GROUNDED"),     # name, PID, parent PID
    (["madeup_svc.exe", "4400"], "CONTRADICTED"),         # real process, another's real PID
    (["4321", "4321"], "CONTRADICTED"),                   # one cell cannot count twice
    (["PID", "ImageFileName"], "CONTRADICTED"),           # header names are not evidence
])
def test_linked_values_must_be_on_one_row(case, monkeypatch, values, status):
    result = _run_memory(case, monkeypatch, PSLIST)
    assert _pair_status(case, "parse_memory", result["invocation_id"], values) == status


def test_each_value_of_the_wrong_pair_is_real_on_its_own(case, monkeypatch):
    result = _run_memory(case, monkeypatch, PSLIST)
    for value in ("madeup_svc.exe", "4400"):
        assert _status(case, "parse_memory", result["invocation_id"], value) == "GROUNDED"


@pytest.mark.parametrize("bad", ["madeup_svc.exe", ["only_one"], ["a", ""], ["a", 4]])
def test_exact_values_must_be_two_or_more_strings(bad):
    from mcp_server.tools.grounding import GroundingSchemaError, validate_evidence_quotes
    with pytest.raises(GroundingSchemaError):
        validate_evidence_quotes({"confidence": "CONFIRMED", "evidence_quotes": [
            {"tool": "parse_memory", "claim": "c", "exact_values": bad}]})


# ── Dedicated Volatility tools ──────────────────────────────────────────────

NETSCAN = (
    "Volatility 3 Framework 2.20.0\n\n"
    "Offset\tProto\tLocalAddr\tLocalPort\tForeignAddr\tForeignPort\tState\tPID\tOwner\tCreated\n\n"
    "0x1\tTCPv4\t10.0.0.1\t49000\t10.0.0.9\t8080\tESTABLISHED\t4321\tmadeup_svc.exe\t-\n"
    "0x2\tTCPv4\t10.0.0.1\t49001\t10.0.0.7\t443\tCLOSED\t4400\tmadeup_kid.exe\t-\n"
)


@pytest.mark.parametrize("name, stdout, right, wrong", [
    ("pslist", PSLIST, ["madeup_svc.exe", "4321"], ["madeup_svc.exe", "4400"]),
    ("netscan", NETSCAN, ["madeup_svc.exe", "10.0.0.9"], ["madeup_svc.exe", "10.0.0.7"]),
])
def test_volatility_tools_list_a_csv_that_can_be_checked(case, monkeypatch, name, stdout, right, wrong):
    import importlib
    tool = getattr(importlib.import_module(f"mcp_server.tools.vol_{name}"), f"parse_volatility_{name}")
    image = case / "image.raw"
    image.write_bytes(b"not a real memory image")
    monkeypatch.setattr("mcp_server.tools.memory.run_tool",
                        lambda cmd, timeout=0: subprocess.CompletedProcess(cmd, 0, stdout, ""))
    first = tool(str(image), output_dir=str(case / "out"), use_cache=False)
    second = tool(str(image), output_dir=str(case / "out"), use_cache=False)
    entry = _last_entry(case)
    assert entry["invocation_id"] == second["invocation_id"]
    assert entry["csv_files"] and first["invocation_id"] not in entry["csv_files"][0]
    # cited by the MCP tool name, as an agent would
    cited = f"parse_volatility_{name}"
    assert _pair_status(case, cited, second["invocation_id"], right) == "GROUNDED"
    assert _pair_status(case, cited, second["invocation_id"], wrong) == "CONTRADICTED"


def test_saved_memory_results_never_show_another_image_path(case, monkeypatch):
    _run_memory(case, monkeypatch, PSLIST, use_cache=True)
    moved = case / "renamed.raw"
    moved.write_bytes((case / "image.raw").read_bytes())
    cached = parse_memory(str(moved), "windows.pslist")
    assert cached["cached"] is True and cached["image_path"] == str(moved)
    monkeypatch.setenv("CASEFILE_BLIND", "1")
    assert parse_memory(str(moved), "windows.pslist")["cached"] is False


@pytest.mark.parametrize("found, values", [
    ({"memory": {"pid": "4321", "image_filename": "madeup_svc.exe"}},
     ["MEMORY_ONLY", "4321"]),
    ({"mft": {"full_path": r".\madeup\madeup_svc.exe"}},
     ["INSTALLED_NEVER_RAN", r".\madeup\madeup_svc.exe"]),
    ({}, ["NOT_FOUND"]),
])
def test_correlation_can_be_quoted_as_the_instructions_say(case, monkeypatch, found, values):
    """The verdict plus a value a source returned is checkable and grounds."""
    _stub_sources(monkeypatch, **found)
    result = correlate_evidence("madeup_svc.exe", str(case))
    assert result["verdict"] == values[0]
    quoted = {"exact_values": values} if len(values) > 1 else {"exact_value": values[0]}
    finding = {"id": "F-1", "confidence": "CONFIRMED", "evidence_quotes": [{
        "tool": "correlate_evidence", "claim": "verdict", "invocation_id": result["invocation_id"],
        **quoted}]}
    checked = verify_finding_claims(finding, str(case / "audit.jsonl"))
    assert checked.claims[0].status == "GROUNDED"
    assert not checked.confirmed_without_grounded
