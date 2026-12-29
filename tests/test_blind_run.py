"""No case answer may appear in the text the agent reads during a blind run.

ralph.sh is run for real in blind mode with a stand-in for Claude, which records
every prompt, its working folder and its settings.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Answers to this case.  The indicator lists in the case files are added below,
# so a new indicator is covered without editing this test.
_KNOWN = [
    r"subject_srv", r"stun\.exe", r"msedge\.exe", r"pssdnsvc", r"atmfd", r"lariat", r"prunsrv",
    r"msadvapi", r"shieldbase", r"tdungan", r"spsql", r"tyler\.", r"rsydow", r"nfury",
    r"cbarton", r"spfarm", r"spservices", r"mnemosyne", r"base-(rd|dc|file|wkstn|hunt)",
    r"172\.(15|16)\.\d+\.\d+", r"0300c7833", r"a03d616", r"perfmon", r"dashlane",
    r"f-response", r"crimson", r"\b2018-0\d-\d\d", r"\b\d{1,2}/\d{1,2}/2018", r"\bp\.exe",
]


def _answers() -> re.Pattern:
    prd = json.loads((ROOT / "prd.json").read_text(encoding="utf-8"))
    truth = json.loads((ROOT / "reports" / "ground_truth_CRIMSON_OSPREY.json").read_text(encoding="utf-8"))
    listed = prd.get("known_iocs", []) + prd.get("suspicious_patterns", [])
    listed += [c["ioc"] for c in truth["checkpoints"] if c.get("ioc")]
    # "stun" alone is too short to be told apart from ordinary words
    listed = [re.escape(x) for x in listed if len(x) > 5]
    return re.compile("|".join(_KNOWN + listed), re.IGNORECASE)


def _leaks(texts: dict[str, str]) -> list[str]:
    rx = _answers()
    return sorted({f"{name}: {m.group(0)}" for name, text in texts.items() for m in rx.finditer(text)})


FAKE_CLAUDE = r'''
import json, os, sys
from pathlib import Path
out = Path(os.environ["SEEN"])
n = len(list(out.glob("call_*.json")))
cwd = Path.cwd()
args = sys.argv[1:]
(out / f"call_{n}.json").write_text(json.dumps({
    "prompt": sys.stdin.read(), "args": args, "cwd": str(cwd),
    "files": {str(p.relative_to(cwd)): p.read_text(errors="replace")
              for p in cwd.rglob("*") if p.is_file()},
    "env": {k: v for k, v in os.environ.items() if k.startswith(("CASEFILE_", "CLAUDE_CODE_"))},
    "mcp": json.loads(Path(args[args.index("--mcp-config") + 1]).read_text()),
}))
print("x" * 200)
if n:                       # first reply is unfinished, to draw out the retry prompt
    print("TASK_COMPLETE")  # no findings recorded, to draw out the correction prompt
'''


def _ralph(tmp_path, case_files=()):
    repo, case, stub, seen = (tmp_path / n for n in ("repo", "case", "stub", "seen"))
    for name in ("scripts", "mcp_server", ".claude"):
        shutil.copytree(ROOT / name, repo / name, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("ralph.sh", "CLAUDE.md", "prd-blind.json", "prd.json"):
        shutil.copy(ROOT / name, repo / name)
    for d in (case, stub, seen):
        d.mkdir()
    for name in case_files:
        (case / name).write_text("madeup", encoding="utf-8")
    (stub / "fake.py").write_text(FAKE_CLAUDE, encoding="utf-8")
    claude = stub / "claude"
    claude.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{stub}/fake.py" "$@"\n', encoding="utf-8")
    claude.chmod(0o755)
    env = {**os.environ, "HOME": str(tmp_path), "SEEN": str(seen), "CASEFILE_BLIND": "1",
           "CASEFILE_CASE_DIR": str(case), "CASEFILE_CASE_ROOT": str(case),
           "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"}
    run = subprocess.run(["bash", str(repo / "ralph.sh"), str(case)],
                         env=env, capture_output=True, text=True, timeout=180)
    calls = [json.loads((seen / f"call_{i}.json").read_text(encoding="utf-8"))
             for i in range(len(list(seen.glob("call_*.json"))))]
    return repo, run, calls


needs_jq = pytest.mark.skipif(not shutil.which("jq"), reason="ralph.sh needs jq")


@pytest.fixture(scope="module")
def blind(tmp_path_factory):
    return _ralph(tmp_path_factory.mktemp("blind"))


@needs_jq
def test_every_prompt_of_a_blind_run_is_free_of_answers(blind):
    _, run, calls = blind
    assert len(calls) == 5, run.stdout[-3000:]        # first, retry, three corrections
    assert "attention" in calls[1]["prompt"] and "CORRECTION REQUIRED" in calls[2]["prompt"]
    assert _leaks({f"prompt {i}": c["prompt"] for i, c in enumerate(calls)}) == []
    assert all("iocs.md" not in c["prompt"] for c in calls)


@needs_jq
def test_blind_agent_is_kept_away_from_the_repository(blind):
    repo, _, calls = blind
    first = calls[0]
    assert sorted(first["files"]) == [".claude/settings.json", ".mcp.json", "CLAUDE.md", "prd-blind.json"]
    assert not Path(first["cwd"]).is_relative_to(repo)
    deny = json.loads(first["files"][".claude/settings.json"])["permissions"]["deny"]
    assert f"Read(/{repo}/**)" in deny
    assert "Bash,WebFetch,WebSearch,Task" in first["args"] and "--strict-mcp-config" in first["args"]
    assert first["env"]["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert first["mcp"]["mcpServers"]["casefile"]["env"]["CASEFILE_BLIND"] == "1"


def test_tool_descriptions_and_knowledge_are_free_of_answers():
    from mcp_server import server
    texts = {"server instructions": server.mcp.instructions}
    texts.update({fn.__name__: fn.__doc__ or "" for fn, _ in server._TOOL_DEFS})
    texts["forensic_knowledge.json"] = (ROOT / "mcp_server/data/forensic_knowledge.json").read_text(encoding="utf-8")
    assert _leaks(texts) == []


def test_blind_todo_list_has_no_answers():
    blind_list = (ROOT / "prd-blind.json").read_text(encoding="utf-8")
    assert _leaks({"prd-blind.json": blind_list}) == []
    assert not {"known_iocs", "suspicious_patterns"} & set(json.loads(blind_list))


def test_rulebook_is_free_of_answers():
    assert _leaks({"CLAUDE.md": (ROOT / "CLAUDE.md").read_text(encoding="utf-8")}) == []


def test_parsers_load_no_case_indicators_in_a_blind_run(tmp_path, monkeypatch):
    from mcp_server.tools._shared import _load_case_iocs
    (tmp_path / "prd.json").write_text('{"known_iocs": ["madeup.exe"]}', encoding="utf-8")
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(tmp_path))
    assert _load_case_iocs()[0] == ["madeup.exe"]
    monkeypatch.setenv("CASEFILE_BLIND", "1")
    assert _load_case_iocs() == ([], [])


@needs_jq
@pytest.mark.parametrize("leftover", ["iocs.md", "CASE.md", "prd.json", "findings.json", "CLAUDE.md"])
def test_blind_run_refuses_a_case_folder_with_earlier_material(tmp_path, leftover):
    _, run, calls = _ralph(tmp_path, case_files=[leftover])
    assert run.returncode == 1 and "blind run refused" in run.stdout
    assert calls == []
