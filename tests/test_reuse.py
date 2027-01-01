"""The change list is reused only when evidence, code and settings are the same."""
import json
import sys
from pathlib import Path

import pytest

from mcp_server.tools import changes, reuse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import generate_html_report  # noqa: E402
from test_changes_and_proof import _csv  # noqa: E402

_SERVICE = {"TimeCreated": "2020-01-03 00:00:00", "EventId": "7045",
            "Provider": "Service Control Manager", "PayloadData1": "Name: Helper",
            "ExecutableInfo": "C:\\Temp\\sample.exe", "UserName": "", "Payload": "",
            "PayloadData2": "", "PayloadData3": ""}


@pytest.fixture
def case(tmp_path, monkeypatch):
    """A case with one log and one hive, and parsers that count their runs."""
    analysis = tmp_path / "case" / "analysis"
    (analysis / "evtx").mkdir(parents=True)
    (analysis / "evtx" / "System.evtx").write_bytes(b"log one")
    (analysis / "SOFTWARE").write_bytes(b"regf hive one")
    parts = {"runs": 0, "events": {"error": None}, "registry": {"error": None}, "scan": {}}

    def fake_events(evtx_path, event_ids, output_dir, include_all):
        parts["runs"] += 1
        _csv(Path(output_dir) / "evtx.csv", [_SERVICE])
        return parts["events"]

    def fake_registry(hive_dir, output_dir, include_all):
        if parts["registry"] == "stop":
            raise KeyboardInterrupt
        return parts["registry"]

    def fake_scan(evtx_dir, output_path, min_level):
        if parts["scan"] == "fail":
            raise RuntimeError("scan timed out")
        _csv(Path(output_path), [{"Timestamp": "", "RuleTitle": "", "Level": "low", "Details": ""}])
        return parts["scan"]

    monkeypatch.setattr(changes, "parse_event_logs", fake_events)
    monkeypatch.setattr(changes, "parse_registry", fake_registry)
    monkeypatch.setattr(changes, "parse_hayabusa", fake_scan)
    return analysis, parts


def _log(analysis):
    from mcp_server.tools import _shared
    lines = _shared._audit_file().read_text().splitlines()
    return [e for e in map(json.loads, lines) if e["tool"] == "PersistenceChanges"]


def test_the_same_case_is_not_read_twice(case):
    analysis, parts = case
    first = changes.list_persistence(str(analysis))
    second = changes.list_persistence(str(analysis))
    third = changes.list_persistence(str(analysis))
    assert parts["runs"] == 1
    assert "reused" not in first
    assert second["reused"]["from_call"] == third["reused"]["from_call"] == first["invocation_id"]
    assert second["items"] == first["items"] and second["csv_file"] == first["csv_file"]
    # A finding can cite the new call: its log entry names the same CSV.
    assert second["invocation_id"] != first["invocation_id"]
    assert _log(analysis)[1]["csv_files"] == [first["csv_file"]]


@pytest.mark.parametrize("name,content", [
    ("evtx/System.evtx", b"log ONE"),            # same size, other content
    ("evtx/Security.evtx", b"another log"),
    ("SOFTWARE", b"regf hive two"),
    ("SOFTWARE.LOG1", b"pending changes"),
    ("user_hives/alice/NTUSER.DAT", b"regf a user's hive"),
    ("Tasks/job", b"a task"),
    ("Startup/tool.lnk", b"x"),
    ("OBJECTS.DATA", b"wmi"),
])
def test_changed_evidence_is_read_again(case, name, content):
    analysis, parts = case
    changes.list_persistence(str(analysis))
    path = analysis / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    assert "reused" not in changes.list_persistence(str(analysis))
    assert parts["runs"] == 2


def test_other_code_other_tools_or_other_settings_are_read_again(case, tmp_path, monkeypatch):
    analysis, parts = case
    changes.list_persistence(str(analysis))
    assert "reused" not in changes.list_persistence(str(analysis), since="2020-01-01")
    assert "reused" not in changes.list_persistence(str(analysis), until="2020-02-01")
    monkeypatch.setattr(reuse, "_CODE", "a newer version")
    assert "reused" not in changes.list_persistence(str(analysis))
    rules = tmp_path / "rules"
    rules.mkdir()
    monkeypatch.setattr(reuse, "TOOL_PATHS", [rules])
    assert "reused" not in changes.list_persistence(str(analysis))
    (rules / "new_rule.yml").write_text("title: x")
    assert "reused" not in changes.list_persistence(str(analysis))
    assert parts["runs"] == 6


@pytest.mark.parametrize("part,outcome", [
    ("events", {"error": "EvtxECmd timed out"}),
    ("events", {"error": None, "failed_files": ["Security.evtx: damaged"]}),
    ("registry", {"error": "RECmd exited 1"}),
    ("scan", "fail"),
    ("scan", {"exit_code": 101}),
])
def test_a_list_with_a_failed_part_is_never_reused(case, part, outcome):
    analysis, parts = case
    parts[part] = outcome
    changes.list_persistence(str(analysis))
    assert "reused" not in changes.list_persistence(str(analysis))
    assert parts["runs"] == 2


def test_an_unfinished_list_is_never_reused(case):
    analysis, parts = case
    parts["registry"] = "stop"
    with pytest.raises(KeyboardInterrupt):
        changes.list_persistence(str(analysis))
    parts["registry"] = {"error": None}
    assert "reused" not in changes.list_persistence(str(analysis))
    assert parts["runs"] == 2


@pytest.mark.parametrize("which", ["csv_file", "result_file"])
def test_a_saved_list_that_was_altered_is_not_reused(case, which):
    analysis, parts = case
    first = changes.list_persistence(str(analysis))
    saved = Path(first["csv_file"]) if which == "csv_file" else Path(_log(analysis)[0]["result_file"])
    saved.write_text(saved.read_text().replace("Helper", "Nothing"))
    again = changes.list_persistence(str(analysis))
    assert "reused" not in again and parts["runs"] == 2
    assert [i["name"] for i in again["items"]] == ["Helper"]


def test_the_report_says_the_list_was_reused(case, monkeypatch):
    analysis, parts = case
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(analysis.parent))
    (analysis.parent / "findings.json").write_text("[]")
    page = analysis.parent / "reports" / "report.html"
    assert generate_html_report.main() == 0
    assert "were reused" not in page.read_text()
    assert generate_html_report.main() == 0
    assert "code-made lists below were reused" in page.read_text() and parts["runs"] == 1


def test_the_report_does_not_say_the_rules_were_never_read_when_the_list_ran_them(case, monkeypatch):
    from mcp_server.tools import _shared
    analysis, parts = case
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(analysis.parent))
    (analysis.parent / "findings.json").write_text("[]")
    page = analysis.parent / "reports" / "report.html"
    assert generate_html_report.main() == 0  # the fake scanner logs nothing
    assert "never read: Sigma rules" in page.read_text()
    _shared.audit_log(tool="parse_hayabusa", invocation_id="x", cmd="scan", returncode=0,
                      stdout_lines=1, stderr_excerpt="", parsed_record_count=1, duration_ms=1,
                      extra={"csv_files": [str(analysis / "changes_out" / "hayabusa.csv")]})
    assert generate_html_report.main() == 0
    text = page.read_text()
    assert "never read: Sigma rules" not in text
    assert "run only for the code-made list" in text
    assert "never read: Prefetch" in text
