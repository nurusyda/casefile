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
prompt = sys.stdin.read()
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
    finding(["madeup_a.exe", "8765"])          # real name, real PID, wrong pair
elif os.environ["MODE"] == "fix":
    finding(["madeup_a.exe", "4321"], supersedes="F-casefile-001")
elif os.environ["MODE"] == "ungrounded":
    record_finding("t", "o", "i", "INFERRED", "x", "x", supersedes="F-casefile-001",
                   evidence_quotes=[{"tool": "RECmd", "claim": "never ran"}])
print("x" * 200)
print("TASK_COMPLETE")
'''


def _run(tmp_path, mode):
    repo, case, stub = (tmp_path / n for n in ("repo", "case", "stub"))
    for name in ("scripts", "mcp_server"):
        shutil.copytree(ROOT / name, repo / name,
                        ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "ralph.sh", repo / "ralph.sh")
    case.mkdir()
    stub.mkdir()
    (case / "prd.json").write_text("{}", encoding="utf-8")
    (stub / "fake.py").write_text(FAKE_CLAUDE, encoding="utf-8")
    claude = stub / "claude"
    claude.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{stub}/fake.py"\n', encoding="utf-8")
    claude.chmod(0o755)
    env = {**os.environ, "HOME": str(tmp_path), "REPO": str(repo), "MODE": mode,
           "CASEFILE_CASE_DIR": str(case), "CASEFILE_CASE_ROOT": str(case),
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
