#!/usr/bin/env python3
"""Record what a ralph.sh run was made with.

  run_manifest.py start MANIFEST REPO     commit, settings and limits
  run_manifest.py models MANIFEST CWD     model names from Claude's transcripts
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def _output(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=True,
                              stdin=subprocess.DEVNULL).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "missing"


def start(manifest: Path, repo: Path) -> None:
    status = _output("git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no")
    blind = os.environ.get("CASEFILE_BLIND") == "1"
    record = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "started_epoch": datetime.now(timezone.utc).timestamp(),
        "commit": _output("git", "-C", str(repo), "rev-parse", "HEAD"),
        "uncommitted_files": [] if status == "unknown" else [line.split()[-1] for line in status.splitlines()],
        "claude_version": _output("claude", "--version"),
        "requested_model": os.environ.get("ANTHROPIC_MODEL", "default"),
        "blind": blind,
        "max_iterations": os.environ.get("MAX_ITER"),
        "sha256": {
            "settings": _sha256(repo / ".claude" / "settings.json"),
            "CLAUDE.md": _sha256(repo / "CLAUDE.md"),
            "todo_list": _sha256(Path(os.environ.get("PRD_FILE", ""))),
        },
        "models_used": [],
        "model_replies": 0,
    }
    manifest.write_text(json.dumps(record, indent=2), encoding="utf-8")


def models(manifest: Path, cwd: str) -> None:
    record = json.loads(manifest.read_text(encoding="utf-8"))
    folder = Path.home() / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", cwd)
    used, replies = set(), set()
    for transcript in folder.rglob("*.jsonl") if folder.is_dir() else []:
        if transcript.stat().st_mtime < record["started_epoch"]:
            continue
        for line in transcript.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                message = json.loads(line).get("message") or {}
            except (ValueError, AttributeError):
                continue
            name = message.get("model") if isinstance(message, dict) else None
            if name and not name.startswith("<"):
                used.add(name)
                replies.add(message.get("id"))
    record["models_used"], record["model_replies"] = sorted(used), len(replies)
    manifest.write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(", ".join(record["models_used"]) or "not found in any transcript")


if __name__ == "__main__":
    command, path, argument = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    start(path, Path(argument)) if command == "start" else models(path, argument)
