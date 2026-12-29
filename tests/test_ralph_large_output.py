"""ralph.sh must cope with model output larger than one environment variable."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(not shutil.which("jq"), reason="ralph.sh needs jq")
def test_output_over_128kb_is_summarised(tmp_path):
    repo, case, stub, tmpdir = (tmp_path / n for n in ("repo", "case", "stub", "tmp"))
    for name in ("scripts", "mcp_server"):
        shutil.copytree(ROOT / name, repo / name,
                        ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "ralph.sh", repo / "ralph.sh")
    case.mkdir()
    stub.mkdir()
    tmpdir.mkdir()
    (case / "prd.json").write_text("{}", encoding="utf-8")
    claude = stub / "claude"
    claude.write_text(
        '#!/bin/sh\n[ "$1" = "--version" ] && exit 0\ncat >/dev/null\n'
        # one unquoted INFERRED finding, so verification has something to pass
        'mkdir -p "$CASEFILE_CASE_DIR/audit"\n'
        'echo \'{"invocation_id":"i1","tool":"x"}\' > "$CASEFILE_CASE_DIR/audit/mcp.jsonl"\n'
        'echo \'[{"id":"F-1","confidence":"INFERRED"}]\' > "$CASEFILE_CASE_DIR/findings.json"\n'
        "head -c 300000 /dev/zero | tr '\\0' x\n"
        "printf '\\nTASK_COMPLETE\\nconfirmed_findings: 7\\n'\n",
        encoding="utf-8",
    )
    claude.chmod(0o755)
    env = {**os.environ, "HOME": str(tmp_path), "TMPDIR": str(tmpdir),
           "CASEFILE_CASE_DIR": str(case), "CASEFILE_CASE_ROOT": str(case),
           "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"}
    run = subprocess.run(["bash", str(repo / "ralph.sh"), str(case)],
                         env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
    assert "CONFIRMED findings : 7" in run.stdout
    assert list(tmpdir.iterdir()) == [], "temp file left behind"
