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
import json, os, re, sys
from pathlib import Path
out = Path(os.environ["SEEN"])
if "--version" in sys.argv:
    sys.exit("fake")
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
transcripts = Path(os.environ["HOME"]) / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(cwd))
transcripts.mkdir(parents=True, exist_ok=True)
(transcripts / f"{n}.jsonl").write_text(json.dumps({"message": {"id": f"m{n}", "model": "claude-test-9"}}))
print("x" * 200)
if n and not os.environ.get("NEVER_FINISH"):                       # first reply is unfinished, to draw out the retry prompt
    print("TASK_COMPLETE")  # no findings recorded, to draw out the correction prompt
'''


def _ralph(tmp_path, case_files=(), extra_env=None):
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
    subprocess.run("git init -q && git add -A && git -c user.name=t -c user.email=t@example.invalid "
                   "-c commit.gpgsign=false commit -qm x", shell=True, cwd=repo, check=True)
    env = {**os.environ, "HOME": str(tmp_path), "SEEN": str(seen), "CASEFILE_BLIND": "1",
           "CASEFILE_CASE_DIR": str(case), "CASEFILE_CASE_ROOT": str(case),
           "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", **(extra_env or {})}
    run = subprocess.run(["bash", str(repo / "ralph.sh"), str(case)],
                         env=env, capture_output=True, text=True, timeout=180)
    calls = [json.loads((seen / f"call_{i}.json").read_text(encoding="utf-8"))
             for i in range(len(list(seen.glob("call_*.json"))))]
    return repo, run, calls


def args_of(call):
    return dict(zip(call["args"], call["args"][1:]))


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
    permissions = json.loads(first["files"][".claude/settings.json"])["permissions"]
    case = Path(first["cwd"]).parent
    slug = re.sub(r"[^A-Za-z0-9]", "-", first["cwd"])
    assert [r for r in permissions["allow"] if r.startswith(("Read", "Bash", "Grep", "Glob"))] == [
        f"Read(/{case}/**)", f"Read(/{repo.parent}/.claude/projects/{slug}/**)"]
    assert set(permissions) == {"allow", "deny"}          # no inherited defaultMode
    assert args_of(first)["--permission-mode"] == "dontAsk"
    assert "SRL-2018" not in first["files"]["CLAUDE.md"]
    assert str(case) in first["prompt"]
    assert first["mcp"]["mcpServers"]["casefile"]["env"]["CASEFILE_CASE_ROOT"] == str(case)
    deny = permissions["deny"]
    assert f"Read(/{repo}/**)" in deny
    args = first["args"]
    assert args[args.index("--tools") + 1] == "Read,Glob,Grep,Write,Edit,ToolSearch"
    assert args[args.index("--settings") + 1] == f"{first['cwd']}/.claude/settings.json"
    assert "--strict-mcp-config" in args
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


def test_server_instructions_name_real_parameters():
    import inspect
    from mcp_server import server
    tools = {fn.__name__: fn for fn, _ in server._TOOL_DEFS}
    for name, args in re.findall(r"- (parse_\w+)\(([^)]*)\)", server.mcp.instructions):
        named = set(re.findall(r"(\w+)=", args))
        assert named <= set(inspect.signature(tools[name]).parameters), name


def test_log_clearing_is_collected_by_default():
    from mcp_server.tools.event_logs import DEFAULT_EVENT_IDS
    assert {1102, 104} <= set(DEFAULT_EVENT_IDS)


@needs_jq
def test_limit_and_run_record(tmp_path):
    repo, run, calls = _ralph(tmp_path, extra_env={"CASEFILE_MAX_ITER": "2", "NEVER_FINISH": "1",
                                                   "ANTHROPIC_MODEL": "claude-test-9"})
    assert len(calls) == 2 and run.returncode == 1, run.stdout[-2000:]
    (record,) = (tmp_path / "case" / "analysis").glob("run_manifest_*.json")
    record = json.loads(record.read_text(encoding="utf-8"))
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    assert record["commit"] == head and record["max_iterations"] == "2" and record["blind"] is True
    assert record["models_used"] == ["claude-test-9"] and record["model_replies"] == 2
    assert (tmp_path / "case" / "analysis" / "claim_accuracy_report.json").exists()
