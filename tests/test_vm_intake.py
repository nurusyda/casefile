"""The test-VM intake must refuse bad input and keep a blind case clean."""
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


@pytest.mark.parametrize("name", ["ingest.sh", "vm_intake.sh"])
def test_script_parses(name):
    subprocess.run(["bash", "-n", str(SCRIPTS / name)], check=True)


@pytest.mark.parametrize("case_name, message", [
    ("../elsewhere", "case name"), ("TAKEN", "already exists"),
])
def test_intake_refuses(tmp_path, case_name, message):
    (tmp_path / "cases" / "TAKEN").mkdir(parents=True)
    disk, memory = tmp_path / "d.vdi", tmp_path / "m.elf"
    disk.write_bytes(b"x")
    memory.write_bytes(b"x")
    run = subprocess.run(
        ["bash", str(SCRIPTS / "vm_intake.sh"), str(disk), str(memory), case_name],
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
    assert run.returncode == 1
    assert message in run.stdout
    assert not (tmp_path / "vmtest").exists()


def test_sector_numbers_are_read_as_decimal():
    text = (SCRIPTS / "ingest.sh").read_text(encoding="utf-8")
    assert "SECTOR=$((10#${SECTOR}))" in text
