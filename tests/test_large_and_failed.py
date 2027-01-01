"""Big logs, the file change journal, process scans, words that need a full
search, PowerShell text files and failed tools.  All names here are invented."""
import json
import re
import shlex
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import generate_html_report as report  # noqa: E402
from mcp_server.tools import _shared, event_logs, findings, hayabusa, memory, ps_text, shellbags, usn  # noqa: E402
from mcp_server.tools.wording import unchecked_words  # noqa: E402

OK = SimpleNamespace(returncode=0, stdout="", stderr="")
EVENT_HEADER = ("Channel,Computer,EventId,TimeCreated,UserName,PayloadData1,PayloadData2,"
                "Payload,RecordNumber,SourceFile\n")


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(tmp_path))
    monkeypatch.setenv("CASEFILE_CASE_ROOT", str(tmp_path))
    monkeypatch.setattr(_shared, "AUDIT_FILE", tmp_path / "audit" / "mcp.jsonl")
    return tmp_path


def _audit(case):
    return [json.loads(line) for line in (case / "audit" / "mcp.jsonl").read_text().splitlines()]


def _option(cmd, name):
    parts = shlex.split(cmd)
    return parts[parts.index(name) + 1]


# ── event logs ───────────────────────────────────────────────────────────────

def _logs(case, *names):
    folder = case / "analysis" / "evtx"
    folder.mkdir(parents=True, exist_ok=True)
    for name in names:
        (folder / f"{name}.evtx").write_bytes(b"ElfFile\x00")
    return folder


def _fake_evtxecmd(rows_by_log, broken=()):
    """Stands in for EvtxECmd: writes the CSV each command asks for."""
    def run(cmd, timeout=0):
        log = Path(_option(cmd, "-f")).stem
        if log in broken:
            raise RuntimeError("Tool exited 1.")
        out = Path(_option(cmd, "--csv")) / _option(cmd, "--csvf")
        out.write_text(EVENT_HEADER + "".join(rows_by_log.get(log, [])), encoding="utf-8")
        return OK
    return run


def _logon(time, account, address, number):
    return (f"Security,pc1,4624,{time},-,Target: {account},LogonType 3,"
            f'"{account} from {address}",{number},x.evtx\n')


ROWS = {
    "a": [_logon("2024-02-02 10:00:00.0000001", "alice", "10.0.0.11", 1),
          _logon("2024-02-03 11:00:00.0000000", "bob", "10.0.0.1", 2)],
    "b": [_logon("2024-01-01 09:00:00.0000000", "alice", "10.0.0.2", 3)],
    "c": [],
}


def test_each_log_is_read_alone_and_the_results_are_merged(case, monkeypatch):
    folder = _logs(case, "a", "b", "c")
    monkeypatch.setattr(event_logs, "run_tool", _fake_evtxecmd(ROWS))
    result = event_logs.parse_event_logs(str(folder), output_dir=str(case / "out"))
    assert result["error"] is None and result["failed_files"] == []
    assert result["total_entries"] == 3
    assert [e["record_number"] for e in result["entries"]] == [3, 1, 2]
    assert len(_audit(case)[-1]["csv_files"]) == 3


def test_one_unreadable_log_is_reported_and_the_rest_are_still_read(case, monkeypatch):
    folder = _logs(case, "a", "b")
    monkeypatch.setattr(event_logs, "run_tool", _fake_evtxecmd(ROWS, broken={"a"}))
    result = event_logs.parse_event_logs(str(folder), output_dir=str(case / "out"))
    assert result["error"] is None and result["total_entries"] == 1
    assert result["failed_files"][0].startswith("a.evtx")
    assert result["analyst_note"].startswith("INCOMPLETE")
    assert _audit(case)[-1]["failed_files"] == result["failed_files"]


def test_no_readable_log_is_an_error(case, monkeypatch):
    folder = _logs(case, "a", "b")
    monkeypatch.setattr(event_logs, "run_tool", _fake_evtxecmd(ROWS, broken={"a", "b"}))
    result = event_logs.parse_event_logs(str(folder), output_dir=str(case / "out"))
    assert "no log could be read" in result["error"]


def test_big_logs_get_more_time():
    assert event_logs._file_timeout(262 * 1024 * 1024) > event_logs._file_timeout(1024) >= 900


def test_both_lists_stay_capped_when_everything_is_suspicious(case, monkeypatch):
    rows = [f"Security,pc1,4648,2024-01-01 00:00:00.{n:07d},-,,,,{n},x.evtx\n" for n in range(1500)]
    folder = _logs(case, "a", "b")
    monkeypatch.setattr(event_logs, "run_tool", _fake_evtxecmd({"a": rows, "b": []}))
    result = event_logs.parse_event_logs(str(folder), output_dir=str(case / "out"))
    assert (result["total_entries"], result["suspicious_total"]) == (1500, 1500)
    assert len(result["entries"]) == len(result["suspicious"]) == 1000
    assert result["entries"][0]["record_number"] == 0


def _search(case, monkeypatch, words, **kwargs):
    folder = _logs(case, "a", "b", "c")
    monkeypatch.setattr(event_logs, "run_tool", _fake_evtxecmd(ROWS))
    return event_logs.parse_event_logs(str(folder), contains=words,
                                       output_dir=str(case / "out"), **kwargs)


def test_a_search_reads_every_record_and_gives_the_first_and_last(case, monkeypatch):
    search = _search(case, monkeypatch, ["alice"])["search"]
    assert search["all_records"] and search["matches"] == 2
    assert search["first_utc"].startswith("2024-01-01 09:00:00")
    assert search["last"]["record_number"] == 1


def test_an_address_does_not_match_a_longer_one(case, monkeypatch):
    assert _search(case, monkeypatch, ["10.0.0.1"])["search"]["matches"] == 1


def test_a_search_that_left_out_a_log_is_not_complete(case, monkeypatch):
    other = case / "analysis" / "older"
    other.mkdir(parents=True)
    (other / "z.evtx").write_bytes(b"ElfFile\x00")
    assert _search(case, monkeypatch, ["alice"])["search"]["all_records"] is False


# ── words that claim something about all records ─────────────────────────────

@pytest.mark.parametrize("text, words", [
    ("The earliest logon found came from pc2", ["earliest"]),
    ("First logon of alice", ["first"]),
    ("alice never signed in here", ["never"]),
    ("This is the only copy", ["only"]),
    ("First one seen on 1 January", []),
    ("earliest logon seen came from pc2", []),
    ("only one seen", []),
    ("No logon seen", []),
    ("It was not only copied but moved", []),
    ('The task is named "First Run"', []),
    (r"It ran C:\tools\only\first.exe", []),
    ("a read-only share", []),
])
def test_which_words_need_a_search(text, words):
    assert unchecked_words(text) == words


def _record(title, quotes):
    return findings.record_finding(title, "o", "i", "INFERRED", "event logs", "parse_event_logs",
                                   evidence_quotes=quotes)


def _quote(invocation, *values):
    return {"tool": "EvtxECmd", "claim": "alice logged on", "invocation_id": invocation,
            "exact_values": list(values)}


def test_first_without_a_search_is_refused_and_seen_is_accepted(case):
    with pytest.raises(ValueError, match="first one seen"):
        _record("First logon of alice", [])
    assert _record("First logon of alice seen", [])["finding_id"]
    assert not (case / "findings.json").read_text().count("First logon of alice\"")


def test_first_with_a_complete_search_must_quote_its_first_time(case, monkeypatch):
    result = _search(case, monkeypatch, ["alice"])
    invocation = result["invocation_id"]
    with pytest.raises(ValueError, match="first"):
        _record("First logon of alice", [_quote(invocation, "2024-02-02 10:00:00.0000001", "Target: alice")])
    good = _quote(invocation, "2024-01-01 09:00:00.0000000", "Target: alice")
    assert _record("First logon of alice", [good])["finding_id"]


def test_only_is_accepted_after_a_complete_search_but_not_a_partial_one(case, monkeypatch):
    whole = _search(case, monkeypatch, ["bob"])["invocation_id"]
    assert _record("The only logon of bob", [_quote(whole, "Target: bob", "bob from 10.0.0.1")])["finding_id"]
    one = event_logs.parse_event_logs(str(case / "analysis" / "evtx" / "a.evtx"), contains=["bob"],
                                      output_dir=str(case / "one"))["invocation_id"]
    with pytest.raises(ValueError, match="only"):
        _record("The only logon of bob", [_quote(one, "Target: bob", "bob from 10.0.0.1")])


def test_a_timeline_entry_must_say_seen(case):
    with pytest.raises(ValueError):
        findings.record_timeline_event("2024-01-01T09:00:00Z", "First logon", "x", "logon", "x")


# ── file change journal ──────────────────────────────────────────────────────

JOURNAL_HEADER = ("Name,Extension,EntryNumber,SequenceNumber,ParentEntryNumber,ParentSequenceNumber,"
                  "ParentPath,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,FileAttributes\n")


def _change(number, name, when, reasons, entry):
    return f"{name},,{entry},1,5,1,,{number},{when},{reasons},Archive\n"


def _journal(case, monkeypatch, rows):
    path = case / "analysis" / "UsnJrnl_J"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
    commands = []

    def run(cmd, timeout=0):
        commands.append(cmd)
        out = Path(_option(cmd, "--csv")) / "usn.csv"
        out.write_text(JOURNAL_HEADER + "".join(rows), encoding="utf-8")
        return OK
    monkeypatch.setattr(usn, "run_tool", run)
    return path, commands


def _many_then_a_wipe():
    rows = [_change(n, f"f{n}.log", "2024-01-01 00:00:00.0000000", "DataExtend", 100 + n)
            for n in range(12000)]
    when = "2024-03-03 03:03:03.0000000"
    return rows + [_change(20001, "secret.doc", when, "DataOverwrite|Close", 7),
                   _change(20002, "ZZZZZZ.ZZZ", when, "RenameNewName", 7),
                   _change(20003, "ZZZZZZ.ZZZ", when, "FileDelete|Close", 7)]


def test_the_whole_journal_is_read_with_the_parsers_own_words(case, monkeypatch):
    path, commands = _journal(case, monkeypatch, _many_then_a_wipe())
    result = usn.parse_usn_journal(str(path))
    assert "-q" not in commands[0].split()  # MFTECmd rejects it and writes nothing
    assert result["total_parsed"] == 12003
    assert [e["name"] for e in result["deleted"]] == ["ZZZZZZ.ZZZ"]
    assert result["sdelete_sequences"][0]["mft_entry"] == 7
    assert result["sdelete_sequences"][0]["zzz_rename_detected"]
    assert Path(result["csv_file"]).is_file()
    assert _audit(case)[-1]["returncode"] == 0


def test_ordinary_deleted_files_are_not_called_wiped(case, monkeypatch):
    when = "2024-03-03 03:03:03.0000000"
    rows = [_change(1, "cache.tmp", when, "DataTruncation|Close", 7),
            _change(2, "cache.tmp", when, "FileDelete|Close", 7),
            # the same file number, reused: another file's rename proves nothing
            f"ZZZZZZ.ZZZ,,7,2,5,1,,3,{when},RenameNewName,Archive\n"]
    path, _ = _journal(case, monkeypatch, rows)
    result = usn.parse_usn_journal(str(path))
    assert result["sdelete_sequences"] == [] and result["wiped_candidates"] == 0


def test_journal_filters_and_period(case, monkeypatch):
    path, _ = _journal(case, monkeypatch, _many_then_a_wipe())
    result = usn.parse_usn_journal(str(path), since="2024-03-01", reason_filter=["DELETE_FILE"])
    assert [e["usn"] for e in result["entries"]] == [20003]
    named = usn.parse_usn_journal(str(path), filename_filter=["secret"])
    assert named["search"]["all_records"] and named["search"]["matches"] == 1
    assert named["search"]["first_utc"].startswith("2024-03-03")


def test_a_journal_the_parser_cannot_read_is_a_failure(case, monkeypatch):
    path, _ = _journal(case, monkeypatch, [])
    monkeypatch.setattr(usn, "run_tool", lambda cmd, timeout=0: OK)
    assert "NOT read" in usn.parse_usn_journal(str(path))["error"]
    assert _audit(case)[-1]["returncode"] == 1


# ── memory ───────────────────────────────────────────────────────────────────

def test_the_process_scan_is_allowed():
    assert "windows.psscan" in memory.ALLOWED_PLUGINS


def test_an_empty_process_list_is_a_failure_and_names_the_scan(case, monkeypatch):
    image = case / "memory.img"
    image.write_bytes(b"x" * 1024)
    monkeypatch.setattr(memory, "run_tool", lambda cmd, timeout=0: SimpleNamespace(
        returncode=0, stderr="", stdout="Volatility 3\n\nPID\tPPID\tImageFileName\n\n"))
    result = memory.parse_memory(str(image), plugin="windows.pslist", use_cache=False)
    assert "windows.psscan" in result["error"]
    assert _audit(case)[-1]["returncode"] == 1


# ── folder history, PowerShell text, rule scan ───────────────────────────────

def test_hives_in_one_folder_per_user_are_found(case, monkeypatch):
    hive = case / "analysis" / "user_hives" / "alice" / "UsrClass.dat"
    hive.parent.mkdir(parents=True)
    hive.write_bytes(b"regf")
    monkeypatch.setattr(shellbags, "run_tool", lambda cmd, timeout=0: OK)
    result = shellbags.parse_shellbags(str(hive.parent.parent), output_dir=str(case / "sb"))
    assert result["error"] is None


def _text_files(case):
    folder = case / "analysis" / "ps_history"
    (folder / "alice").mkdir(parents=True)
    (folder / "bob").mkdir()
    (folder / "alice" / "ConsoleHost_history.txt").write_text("whoami\nGet-Date\nwhoami\n")
    (folder / "bob" / "PowerShell_transcript.pc1.abc.20240101.txt").write_text(
        "**********\nWindows PowerShell transcript start\nStart time: 20240101120000\n"
        "Username: pc1\\bob\n**********\nPS C:\\> Get-Item report.txt\nsome output\n"
        '>> ParameterBinding(Get-Item): name="Path"; value="report.txt"\n', encoding="utf-16")
    return folder


def test_commands_are_listed_once_with_their_count(case):
    result = ps_text.parse_powershell_text(str(_text_files(case)))
    lines = {line["text"]: line["times"] for line in result["lines"]}
    assert lines["whoami"] == 2
    assert "some output" not in lines and "PS C:\\> Get-Item report.txt" in lines
    assert [f["kind"] for f in result["files"]] == ["history", "transcript"]
    assert result["files"][1]["started_local"] == "20240101120000"


def test_a_word_is_searched_in_every_line_and_can_be_proven(case):
    result = ps_text.parse_powershell_text(str(_text_files(case)), contains=["output"])
    assert [line["text"] for line in result["lines"]] == ["some output"]
    assert result["search"]["all_records"]
    entry = _audit(case)[-1]
    assert "some output" in Path(entry["csv_files"][0]).read_text()


def test_rules_below_the_level_asked_are_not_run(case, monkeypatch):
    seen = {}

    def run(args, **kwargs):
        seen.update(args=args, timeout=kwargs["timeout"])
        return OK
    monkeypatch.setattr(hayabusa.subprocess, "run", run)
    hayabusa._run_hayabusa(str(_logs(case, "a")), case / "out.csv", "medium")
    assert seen["args"][-2:] == ["--min-level", "medium"]
    assert seen["timeout"] >= 1800


# ── failed tools ─────────────────────────────────────────────────────────────

def test_failed_and_partly_failed_tools_are_listed(case):
    audit = {
        "1": {"tool": "EvtxECmd", "returncode": 1, "stderr_excerpt": "timed out"},
        "2": {"tool": "record_finding", "returncode": 1, "stderr_excerpt": "refused"},
        "3": {"tool": "EvtxECmd", "returncode": 0, "failed_files": ["a.evtx: bad"]},
        "4": {"tool": "parse_usn_journal", "returncode": 1, "stderr_excerpt": "no CSV"},
        "5": {"tool": "parse_usn_journal", "returncode": 0},
    }
    lines = report._failures(audit)
    assert len(lines) == 3 and not any("refused" in line for line in lines)
    assert any("a.evtx" in line for line in lines)
    assert any(line.endswith("(a later call of this tool worked)") for line in lines)


def test_the_written_report_gets_one_warning_at_the_top(case):
    path = case / "reports" / "x_findings.md"
    path.parent.mkdir()
    path.write_text("# Findings\n\nThe first logon was at noon.\n")
    for _ in range(2):
        report._mark_written_reports(path.parent, ["EvtxECmd: timed out"])
    text = path.read_text()
    assert text.count("TOOLS FAILED") == 1
    assert text.index("# ⚠ TOOLS FAILED") < text.index("# Findings")
    assert "> The first logon was at noon." in text


def test_the_html_report_opens_with_the_warning(case, monkeypatch):
    (case / "findings.json").write_text("[]")
    (case / "audit").mkdir()
    (case / "audit" / "mcp.jsonl").write_text(json.dumps(
        {"invocation_id": "1", "tool": "parse_hayabusa", "returncode": -1,
         "error": "hayabusa timed out"}) + "\n")
    page = report.build(case).read_text()
    assert re.search(r'class="alarm".*TOOLS FAILED.*hayabusa timed out', page, re.DOTALL)
    assert page.index('class="alarm"') < page.index("Timeline written")


@pytest.mark.parametrize("new_name", [
    "ZZZZZZZZ.ZZZ", "Z" * 40, "reportsaBBBBBBBB.BBBBBBBB", "tAAAAAAAAAAAAA.AAA", "A.AAA",
    "sharedfolderZZ.ZZZ",
])
def test_wipe_names_are_recognised_with_part_of_the_path_in_front(new_name):
    assert usn._WIPE_NAME.search(new_name)


@pytest.mark.parametrize("new_name", [
    "report.docx", "aaa.txt", "setup.msi", "IMG_0000.jpg", "ZZZ", "address.css", "file.tmp",
    "buzz.dll",
])
def test_ordinary_names_are_not_wipe_names(new_name):
    assert not usn._WIPE_NAME.search(new_name)


def test_a_wipe_with_a_prefix_is_detected(case, monkeypatch):
    when = "2024-03-03 03:03:03.0000000"
    rows = [_change(1, "secret.db", when, "DataOverwrite|Close", 7),
            _change(2, "secret.db", when, "RenameOldName", 7),
            _change(3, "foldernameAAAAAAAA.AAAAAAAA", when, "RenameNewName", 7),
            _change(4, "foldernameAAAAAAAA.AAAAAAAA", when, "FileDelete|Close", 7)]
    path, _ = _journal(case, monkeypatch, rows)
    found = usn.parse_usn_journal(str(path))["sdelete_sequences"]
    assert [s["original_name"] for s in found] == ["secret.db"]


def test_many_renames_per_file_do_not_push_other_wipes_out(case, monkeypatch):
    when = "2024-03-03 03:03:03.0000000"
    rows, usn_number = [], iter(range(1, 10_000))
    for entry in range(1, 41):
        rows.append(_change(next(usn_number), f"doc{entry}.db", when, "DataOverwrite|Close", entry))
        rows.append(_change(next(usn_number), f"doc{entry}.db", when, "RenameOldName", entry))
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            rows.append(_change(next(usn_number), letter * 12, when, "RenameNewName", entry))
        rows.append(_change(next(usn_number), "Z" * 12, when, "FileDelete|Close", entry))
    path, _ = _journal(case, monkeypatch, rows)
    monkeypatch.setattr(usn, "_MAX_HELD", 200)  # far fewer than the 1160 records
    result = usn.parse_usn_journal(str(path))
    assert len(result["sdelete_sequences"]) == 40
