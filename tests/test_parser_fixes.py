"""Regressions found by running the parsers on a real image.

The forensic tools are stubbed, so these run anywhere. Like the real tools, the
stub writes its output under exactly the name it was given with --csvf.
"""
import shlex
import subprocess
from pathlib import Path

import pytest

from mcp_server.tools import amcache, jumplists, lnk, mft, registry
from mcp_server.tools.grounding import _verify_exact_value_in_csv


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "case"
    root.mkdir()
    monkeypatch.setenv("CASEFILE_CASE_ROOT", str(root))
    monkeypatch.setenv("CASEFILE_CASE_DIR", str(root))
    monkeypatch.setattr("mcp_server.tools._shared.AUDIT_FILE", root / "audit.jsonl")
    return root


def _capture(monkeypatch, module, rows="A,B\n1,2\n", stdout=""):
    seen = []

    def fake(cmd, timeout=0):
        args = shlex.split(cmd)
        seen.append(args)
        out = Path(args[args.index("--csv") + 1])
        (out / args[args.index("--csvf") + 1]).write_text(rows, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    monkeypatch.setattr(module, "run_tool", fake)
    return seen


@pytest.mark.parametrize("module, tool, filename", [
    (amcache, "parse_amcache", "Amcache.hve"),
    (mft, "parse_mft", "MFT"),
    (lnk, "parse_lnk", "one.lnk"),
    (jumplists, "parse_jumplists", "a.automaticDestinations-ms"),
])
def test_output_name_has_the_csv_extension(case, monkeypatch, module, tool, filename):
    seen = _capture(monkeypatch, module)
    (case / filename).write_bytes(b"x")
    getattr(module, tool)(str(case / filename), output_dir=str(case / "out"))
    assert seen[0][seen[0].index("--csvf") + 1].endswith(".csv")


def test_registry_runs_confined_and_survives_nul_characters(case, tmp_path, monkeypatch):
    builtin = tmp_path / "builtin.reb"          # outside the case folder, like /opt
    builtin.write_text("x", encoding="utf-8")
    monkeypatch.setattr(registry, "KROLL_BATCH_FILE", str(builtin))
    _capture(monkeypatch, registry,
             rows="HivePath,Category,ValueName,ValueData,LastWriteTimestamp\n"
                  "h,Autoruns,madeup,C:\\\\x\x00.exe,2020-01-01 00:00:00\n",
             stdout="Processing hive /a/SYSTEM\nRegistry hive is dirty. Aborting!!\n")
    (case / "hives").mkdir()
    result = registry.parse_registry(str(case / "hives"), output_dir=str(case / "out"))
    assert result["error"] is None and result["total_entries"] == 1
    assert result["skipped_hives"] == ["SYSTEM"] and "not read: SYSTEM" in result["analyst_note"]


def test_registry_still_confines_a_batch_file_named_by_the_caller(case, tmp_path):
    theirs = tmp_path / "theirs.reb"
    theirs.write_text("x", encoding="utf-8")
    (case / "hives").mkdir()
    result = registry.parse_registry(str(case / "hives"), batch_file=str(theirs))
    assert "escapes case root" in result["error"]


def test_verifier_reads_a_csv_holding_nul_characters(case):
    path = case / "a.csv"
    path.write_text("ValueName,ValueData\nmadeup,x\x00y\n", encoding="utf-8")
    found, _, any_read = _verify_exact_value_in_csv([str(path)], "madeup")
    assert found and any_read
