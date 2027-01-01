"""ralph.sh's correction loop, run end to end with a stand-in for Claude.

The process names and PIDs are invented. The stand-in records findings through
the real record_finding(), so the whole path is exercised without a model.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

FAKE_CLAUDE = r'''
import json, os, sys
from pathlib import Path
if "--version" in sys.argv:
    sys.exit("fake")
prompt = sys.stdin.read()
if prompt.startswith("SECOND OPINION"):
    Path(os.environ["CASEFILE_CASE_DIR"], "review_call.json").write_text(
        json.dumps({"args": sys.argv[1:], "prompt": prompt, "cwd": os.getcwd()}))
    print('Here it is: [{"id": "F-casefile-002", "verdict": "innocent explanation possible",'
          ' "innocent_explanation": "<b>a test tool</b>", "check": "ask the owner"},'
          ' {"id": "F-invented", "verdict": "holds"}]')
    sys.exit()
sys.path.insert(0, os.environ["REPO"])
from mcp_server.tools.findings import record_finding

case = Path(os.environ["CASEFILE_CASE_DIR"])

def finding(pair, **extra):
    record_finding("t", "o", "i", "CONFIRMED", "memory", "parse_volatility_pslist",
                   evidence_quotes=[{"tool": "parse_volatility_pslist",
                                     "claim": "%s has PID %s" % tuple(pair),
                                     "invocation_id": "inv_1", "exact_values": pair}], **extra)

if "GROUNDING CORRECTION" not in prompt:
    (case / "p.csv").write_text("PID,ImageFileName\n4321,madeup_a.exe\n8765,madeup_b.exe\n")
    (case / "audit").mkdir(exist_ok=True)
    (case / "audit" / "mcp.jsonl").write_text(json.dumps({
        "invocation_id": "inv_1", "tool": "Volatility3-windows.pslist",
        "csv_files": [str(case / "p.csv")]}) + "\n")
    if os.environ["MODE"] == "unproven":
        record_finding("t", "o", "i", "INFERRED", "x", "x",
                       evidence_quotes=[{"tool": "parse_volatility_pslist",
                                         "claim": "a pslist ran", "invocation_id": "inv_1"}])
    else:
        finding(["madeup_a.exe", "8765"])      # real name, real PID, wrong pair
elif os.environ["MODE"] == "downgrade":
    record_finding("t", "o", "i", "INFERRED", "x", "x", supersedes="F-casefile-001")
elif os.environ["MODE"] == "unquote":
    record_finding("t", "o", "i", "CONFIRMED", "x", "x", supersedes="F-casefile-001",
                   evidence_quotes=[{"tool": "parse_volatility_pslist", "claim": "a pslist ran",
                                     "invocation_id": "inv_1"}])
elif os.environ["MODE"] == "delete":
    (case / "findings.json").unlink(missing_ok=True)
elif os.environ["MODE"] == "empty":
    (case / "findings.json").write_text("[]")
elif os.environ["MODE"] == "fix":
    finding(["madeup_a.exe", "4321"], supersedes="F-casefile-001")
elif os.environ["MODE"] == "ungrounded":
    record_finding("t", "o", "i", "INFERRED", "x", "x", supersedes="F-casefile-001",
                   evidence_quotes=[{"tool": "RECmd", "claim": "did not run"}])
print("x" * 200)
print("TASK_COMPLETE")
'''


def _run(tmp_path, mode):
    repo, case, stub = (tmp_path / n for n in ("repo", "case", "stub"))
    for name in ("scripts", "mcp_server"):
        shutil.copytree(ROOT / name, repo / name,
                        ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "ralph.sh", repo / "ralph.sh")
    (repo / "reports").mkdir()
    (repo / "reports" / "other_case.md").write_text("not this case", encoding="utf-8")
    case.mkdir()
    stub.mkdir()
    (case / "prd.json").write_text("{}", encoding="utf-8")
    (stub / "fake.py").write_text(FAKE_CLAUDE, encoding="utf-8")
    claude = stub / "claude"
    claude.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{stub}/fake.py" "$@"\n', encoding="utf-8")
    claude.chmod(0o755)
    env = {**os.environ, "HOME": str(tmp_path), "REPO": str(repo), "MODE": mode,
           "CASEFILE_CASE_DIR": str(case),
           "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"}
    run = subprocess.run(["bash", str(repo / "ralph.sh"), str(case)],
                         env=env, capture_output=True, text=True, timeout=180)
    history = sorted((case / "analysis" / "grounding_history").iterdir())
    assert len(history) == 1
    return run, history[0]


def _report(history, label):
    return json.loads((history / f"{label}_report.json").read_text(encoding="utf-8"))


pytestmark = pytest.mark.skipif(not shutil.which("jq"), reason="ralph.sh needs jq")


def test_a_wrong_pair_is_caught_corrected_and_both_states_are_kept(tmp_path):
    run, history = _run(tmp_path, "fix")
    assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-3000:]
    before, after = _report(history, "correction_1_before"), _report(history, "correction_1_after")
    assert (before["contradicted"], before["grounded"]) == (1, 0)
    assert (after["contradicted"], after["grounded"]) == (0, 1)
    assert after["superseded"] == [{"finding_id": "F-casefile-001",
                                    "replaced_by": "F-casefile-002"}]
    kept = json.loads((history / "correction_1_after_findings.json").read_text(encoding="utf-8"))
    assert [f["status"] for f in kept] == ["SUPERSEDED", "DRAFT"]


@pytest.mark.parametrize("mode, left", [("nothing", "contradicted"), ("ungrounded", "ungrounded")])
def test_unresolved_claims_fail_the_run(tmp_path, mode, left):
    run, history = _run(tmp_path, mode)
    if mode == "ungrounded":
        # the stand-in can only replace a DRAFT once; later rounds change nothing
        assert _report(history, "correction_1_after")["ungrounded"] == 1
    assert run.returncode == 3, run.stdout[-3000:] + run.stderr[-3000:]
    assert _report(history, "correction_3_after")[left] == 1


def test_every_run_is_locked_to_its_case_folder(tmp_path):
    _run(tmp_path, "fix")
    config = json.loads((tmp_path / "repo" / ".mcp.json").read_text(encoding="utf-8"))
    env = config["mcpServers"]["casefile"]["env"]
    assert env["CASEFILE_CASE_ROOT"] == env["CASEFILE_CASE_DIR"] == str(tmp_path / "case")


def test_a_second_ai_reviews_the_findings_with_no_tools(tmp_path):
    run, history = _run(tmp_path, "fix")
    case = tmp_path / "case"
    call = json.loads((case / "review_call.json").read_text(encoding="utf-8"))
    assert call["args"][call["args"].index("--tools") + 1] == ""
    assert not Path(call["cwd"]).is_relative_to(case)
    assert "madeup_a.exe" in call["prompt"] and "Evidence row (p.csv)" in call["prompt"]
    saved = json.loads((case / "analysis" / "second_opinion.json").read_text(encoding="utf-8"))
    assert [r["id"] for r in saved["reviews"]] == ["F-casefile-002"]   # invented id dropped
    page = (case / "reports" / "report.html").read_text(encoding="utf-8")
    assert "second opinion: innocent explanation possible" in page
    assert "&lt;b&gt;a test tool" in page and "<b>a test" not in page


def test_every_run_ends_with_one_report(tmp_path):
    run, history = _run(tmp_path, "fix")
    page = (history.parent.parent.parent / "reports" / "report.html").read_text(encoding="utf-8")
    assert "F-casefile-002" in page and "F-casefile-001" not in page
    assert "evidence row, from p.csv" in page
    assert "Not checked" in page
    assert not (history.parent.parent.parent / "reports" / "other_case.md").exists()


def test_an_unproven_claim_is_sent_back_once_and_does_not_fail_the_run(tmp_path):
    run, history = _run(tmp_path, "unproven")
    assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-3000:]
    assert _report(history, "correction_1_after")["attested_only"] == 1
    assert not (history / "correction_2_before_report.json").exists()
    assert "still NOT PROVEN" in run.stdout


# ── Weakening and vanishing ─────────────────────────────────────────────────

@pytest.mark.parametrize("mode, reason", [
    ("downgrade", "confidence lowered CONFIRMED -> INFERRED"),
    ("unquote", "quoted values reduced 2 -> 0"),
])
def test_weakening_a_claim_is_reported_not_called_success(tmp_path, mode, reason):
    run, history = _run(tmp_path, mode)
    assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-3000:]
    assert "claims were WEAKENED rather than corrected" in run.stdout
    assert "Grounding correction successful" not in run.stdout
    result = json.loads((history / "comparison.json").read_text(encoding="utf-8"))
    assert result["corrected"] == []
    assert reason in result["weakened"][0]["reasons"]
    report = history.parent.parent / "claim_accuracy_report.json"
    assert json.loads(report.read_text(encoding="utf-8"))["weakened"] == result["weakened"]


def test_a_real_correction_is_not_called_weakening(tmp_path):
    run, history = _run(tmp_path, "fix")
    result = json.loads((history / "comparison.json").read_text(encoding="utf-8"))
    assert result == {"weakened": [], "corrected": ["F-casefile-001"]}


@pytest.mark.parametrize("mode", ["delete", "empty"])
def test_losing_the_findings_file_fails_the_run(tmp_path, mode):
    run, history = _run(tmp_path, mode)
    assert run.returncode == 3, run.stdout[-3000:] + run.stderr[-3000:]
    result = json.loads((history / "comparison.json").read_text(encoding="utf-8"))
    assert result["weakened"][0]["reasons"] == ["finding removed from findings.json"]
