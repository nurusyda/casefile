"""What monster_check.py and review.sh would send off this machine.

Both scripts run for real against a throwaway repo, with the OpenAI client and
curl replaced by local stubs that record the payload. The proxy variables point
at a closed port, so a stub that failed to load could not reach the network.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"

# A push must not run the review scripts, so these only run locally.
pytestmark = pytest.mark.skipif(
    os.environ.get("GITHUB_ACTIONS") == "true",
    reason="review scripts are not executed on GitHub",
)

SENT = [
    "mcp_server/tools/a.py",
    "scripts/b.sh",
    "tests/test_c.py",
    "ralph.sh",
    "verify.sh",
]
HELD_BACK = [
    "README.md",
    "CLAUDE.md",
    "prd.json",
    "setup.sh",
    "docs/walkthrough.md",
    "mcp_server/data/knowledge.json",
    "scripts/output.csv",
    "tests/audit.jsonl",
    "tests/fixtures/memory/cmdline.txt",
    "tests/fixtures/helper.py",
    "reports/findings.py",
    "results/run.py",
    "fixtures/case.py",
]


def _marker(path: str) -> str:
    return "MARK_" + "".join(c if c.isalnum() else "_" for c in path)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "commit", "-q", "--allow-empty", "-m", "base")
    for name in SENT + HELD_BACK:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# {_marker(name)}\n", encoding="utf-8")
    (root / "scripts" / "link.py").symlink_to("../README.md")
    shutil.copy(SCRIPTS / "review.sh", root / "scripts" / "review.sh")
    _git(root, "add", "-f", "-A")
    return root


def _env(tmp_path, **extra):
    closed = "http://127.0.0.1:9"
    return {
        **os.environ,
        "DEEPSEEK_API_KEY": "not-a-real-key",
        "HTTP_PROXY": closed, "HTTPS_PROXY": closed, "ALL_PROXY": closed,
        "http_proxy": closed, "https_proxy": closed, "all_proxy": closed,
        "CAPTURE": str(tmp_path / "payload.txt"),
        **extra,
    }


def _assert_only_code(payload: str) -> None:
    for name in SENT:
        assert _marker(name) in payload, f"{name} should be sent"
    for name in HELD_BACK:
        assert _marker(name) not in payload, f"{name} must not be sent"


def test_monster_check_payload_is_code_only(repo, tmp_path):
    stub = tmp_path / "stub"
    stub.mkdir()
    (stub / "openai.py").write_text(
        "import json, os\n"
        "class OpenAI:\n"
        "    def __init__(self, **kw):\n"
        "        self.chat = self.completions = self\n"
        "    def create(self, **kw):\n"
        "        with open(os.environ['CAPTURE'], 'a') as fh:\n"
        "            fh.write(json.dumps(kw['messages']))\n"
        "        raise SystemExit(0)\n",
        encoding="utf-8",
    )
    env = _env(tmp_path, PYTHONPATH=str(stub))
    subprocess.run(
        [sys.executable, str(SCRIPTS / "monster_check.py")],
        cwd=repo, env=env, check=True, capture_output=True, timeout=120,
    )
    _assert_only_code(Path(env["CAPTURE"]).read_text(encoding="utf-8"))


@pytest.mark.skipif(not shutil.which("jq"), reason="review.sh needs jq")
def test_review_sh_payload_is_code_only(repo, tmp_path):
    stub = tmp_path / "stub"
    stub.mkdir()
    curl = stub / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$@" >> "$CAPTURE"\n'
        "echo '{\"choices\":[{\"message\":{\"content\":"
        "\"{\\\\\"severity\\\\\":\\\\\"CLEAN\\\\\"}\"}}]}'\n",
        encoding="utf-8",
    )
    curl.chmod(0o755)
    env = _env(tmp_path, PATH=f"{stub}{os.pathsep}{os.environ['PATH']}")
    # Name every file outright, plus paths that try to dress up a held-back one.
    tricks = ["scripts/link.py", "tests/../README.md", str(repo / "results/run.py")]
    subprocess.run(
        ["bash", "scripts/review.sh", *SENT, *HELD_BACK, *tricks],
        cwd=repo, env=env, check=True, capture_output=True, timeout=120,
    )
    _assert_only_code(Path(env["CAPTURE"]).read_text(encoding="utf-8"))


def test_list_option_matches_and_needs_no_key(repo, tmp_path):
    env = _env(tmp_path)
    del env["DEEPSEEK_API_KEY"]
    expected = sorted([*SENT, "scripts/review.sh"])
    for command in (
        [sys.executable, str(SCRIPTS / "monster_check.py"), "--list"],
        ["bash", "scripts/review.sh", "--list", *SENT, "scripts/review.sh", *HELD_BACK],
    ):
        out = subprocess.run(
            command, cwd=repo, env=env, check=True,
            capture_output=True, text=True, timeout=120,
        ).stdout
        assert sorted(out.split()) == expected
    assert not Path(env["CAPTURE"]).exists()
