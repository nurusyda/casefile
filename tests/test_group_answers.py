"""Every group on the code-made lists gets an answer, or is shown as unanswered."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import generate_html_report as report  # noqa: E402
import group_answers  # noqa: E402
from mcp_server.tools.groups import answered, group_rows  # noqa: E402


def _row(name, runs="", kind="service installed", account="LocalSystem"):
    return {"time_utc": "2020-01-02 03:00:00", "kind": kind, "name": name, "address": "",
            "account": account, "runs": runs, "count": "1", "last_time_utc": "2020-01-02 03:00:00",
            "source": "event 7045"}


ROWS = [
    _row("a1b2c3d", "\\\\127.0.0.1\\C$\\9f8e7d6.exe"),
    _row("0c4d5e6", "\\\\127.0.0.1\\C$\\1a2b3c4.exe"),
    _row("Updater", "C:\\x\\updater.exe"),
    _row("fs01", "WMIC.exe", "outbound: logon with a given account"),
    _row("fs01", "", "outbound: Remote Desktop"),
    _row("Made-up Rule", "Cmdline: x", "rule warning (high)"),
]


def test_random_names_group_together_and_one_computer_is_one_group():
    groups = group_rows(ROWS)
    assert [(g["section"], len(g["rows"])) for g in groups] == [
        ("other computers", 2), ("rule warnings", 1), ("created or set to start", 2),
        ("created or set to start", 1)]
    assert len({g["id"] for g in groups}) == 4
    assert {
        g["id"] for g in group_rows(list(reversed(ROWS)))} == {g["id"] for g in groups}


def test_an_answer_stops_counting_when_the_entries_change():
    group = group_rows([ROWS[3]])[0]
    saved = {"answers": {group["id"]: {"answer": "bad", "reason": "x", "entries": group["entries"]}}}
    assert answered([group], saved)
    assert not answered(group_rows([ROWS[3], ROWS[4]]), saved)


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "findings.json").write_text("[]", encoding="utf-8")
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(tmp_path))
    for module in (report, group_answers):
        monkeypatch.setattr(module, "_changes", lambda analysis, not_checked, reused=None: ROWS)
    return tmp_path


def _ai(skip_first, skip_always, prompts):
    """Answers each group asked, except the ones told to skip."""
    def ask(prompt):
        prompts.append(prompt)
        asked = [line.split()[1] for line in prompt.splitlines() if line.startswith("Group ")]
        skip = set(skip_always) | (set(skip_first) if len(prompts) == 1 else set())
        return json.dumps([{"group": i, "answer": "normal", "reason": "made-up reason"}
                           for i in asked if i not in skip])
    return ask


def test_skipped_groups_are_asked_again(case, monkeypatch):
    first = group_rows(ROWS)[0]["id"]
    prompts = []
    monkeypatch.setattr(group_answers, "_ask", _ai([first], [], prompts))
    assert group_answers.main() == 0
    assert len(prompts) == 2 and prompts[1].count("\nGroup ") == 1
    saved = json.loads((case / "analysis" / "group_answers.json").read_text(encoding="utf-8"))
    assert saved["unanswered"] == 0 and len(saved["answers"]) == 4
    page = report.build(case).read_text(encoding="utf-8")
    assert "every group was answered" in page


def test_the_report_shows_what_was_never_answered(case, monkeypatch):
    rule = next(g for g in group_rows(ROWS) if g["section"] == "rule warnings")["id"]
    monkeypatch.setattr(group_answers, "_ask", _ai([], [rule], []))
    assert group_answers.main() == 0
    page = report.build(case).read_text(encoding="utf-8")
    missed = page.split("Items the AI did not answer</h2>")[1].split("<h2>")[0]
    assert "Made-up Rule" in missed and "Updater" not in missed
    assert "1 group(s) on the code-made lists were not answered" in page


@pytest.mark.parametrize("reply", [
    "no json here",
    '[{"group": "P-nothing", "answer": "normal", "reason": "x"}]',
    "[1, 2]",
])
def test_a_useless_reply_leaves_everything_unanswered(case, monkeypatch, reply):
    monkeypatch.setattr(group_answers, "_ask", lambda prompt: reply)
    assert group_answers.main() == 0
    page = report.build(case).read_text(encoding="utf-8")
    assert "4 group(s) on the code-made lists were not answered" in page


def test_a_word_outside_the_three_or_no_reason_is_not_an_answer(case, monkeypatch):
    ids = [g["id"] for g in group_rows(ROWS)]
    reply = json.dumps([{"group": ids[0], "answer": "probably fine", "reason": "x"},
                        {"group": ids[1], "answer": "normal", "reason": "  "}])
    monkeypatch.setattr(group_answers, "_ask", lambda prompt: reply)
    group_answers.main()
    saved = json.loads((case / "analysis" / "group_answers.json").read_text(encoding="utf-8"))
    assert saved["answers"] == {}
