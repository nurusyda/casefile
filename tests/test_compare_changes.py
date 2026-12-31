"""What changed between two lists, and what computers share."""
import csv
import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "compare_changes", Path(__file__).resolve().parent.parent / "scripts" / "compare_changes.py")
compare = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(compare)


def _row(name, runs="", account="", kind="service installed", time="2020-01-02 03:00:00"):
    return {"time_utc": time, "kind": kind, "name": name, "account": account, "runs": runs}


def test_diff_shows_only_what_changed():
    before = [_row("Old"), _row("Helper_1a2b3"), _row("Removed")]
    after = [_row("Old"), _row("Helper_9f8e7"), _row("New", "C:\\x\\new.exe")]
    new, gone = compare.diff(before, after)
    assert [r["name"] for r in new] == ["New"]
    assert [r["name"] for r in gone] == ["Removed"]


def test_link_finds_what_two_computers_share_and_skips_the_ordinary():
    one = [_row("demo", "C:\\x\\tool.exe -s 192.0.2.10", "dom\\alice"),
           _row("a", "C:\\Windows\\System32\\svchost.exe", "LocalSystem")]
    two = [_row("other", "tool.exe 192.0.2.10", "dom\\alice"),
           _row("b", "svchost.exe 127.0.0.1", "LocalSystem")]
    shared = {(kind, value) for kind, value, _ in compare.link({"pc1": one, "pc2": two})}
    assert shared == {("address", "192.0.2.10"), ("program", "tool.exe"), ("account", "alice")}


def test_reads_the_newest_list_of_a_case(tmp_path, capsys):
    folder = tmp_path / "case" / "analysis" / "changes_out"
    folder.mkdir(parents=True)
    with (folder / "changes_1.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(_row("x")))
        writer.writeheader()
        writer.writerow(_row("demo"))
    assert compare.main(["diff", str(tmp_path / "case"), str(folder / "changes_1.csv")]) == 0
    assert "NEW: 0" in capsys.readouterr().out
    assert compare.main(["diff", str(tmp_path), str(tmp_path)]) == 1
