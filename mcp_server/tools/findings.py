"""
mcp_server/tools/findings.py — Investigation state machine for CaseFile.
"""
import hashlib
import hmac
import json
import getpass
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from mcp_server.tools._shared import _audit_file, audit_log
from mcp_server.tools.grounding import (
    GroundingError,
    GroundingSchemaError,
    validate_evidence_quotes,
)
from mcp_server.tools.wording import refusal, unbacked_words, unchecked_words

# ── GAP-2 closure: BLOCKED_COMMANDS enforcement ────────────────────────────
# Commands that must NEVER be registered as MCP tools.
# Enforcement: assert_blocked_commands_not_registered() is called at startup
# by server.py before the MCP server accepts any connections.
BLOCKED_COMMANDS: frozenset[str] = frozenset({
    "approve_finding",   # human-only gate — architectural exclusion
    "rm",
    "del",
    "shred",
    "wipe",
    "format",
    "dd",
    "mkfs",
    "fdisk",
})


def assert_blocked_commands_not_registered(registered_tool_names: list[str]) -> None:
    """Raise RuntimeError if any BLOCKED_COMMANDS name appears in registered tools.

    Call this from server.py BEFORE mcp.run() — makes the constraint
    architectural (startup-time) rather than documentation-only.

    Args:
        registered_tool_names: List of tool names returned by mcp.list_tools()
            or equivalent after all mcp.tool() registrations are complete.

    Raises:
        RuntimeError: If any blocked command is registered as a tool.

    Security note: This check runs in the server process before accepting
    any MCP connections.  It cannot be bypassed by prompt injection.
    """
    violations = BLOCKED_COMMANDS & set(registered_tool_names)
    if violations:
        raise RuntimeError(
            f"SECURITY VIOLATION: Blocked command(s) registered as MCP tools: "
            f"{sorted(violations)}. CaseFile cannot start. "
            f"Remove these registrations from server.py."
        )



def _case_dir() -> Path:
    raw = os.environ.get("CASEFILE_CASE_DIR", str(Path.home() / "cases" / "active"))
    p = Path(raw).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _examiner() -> str:
    return os.environ.get("CASEFILE_EXAMINER", "casefile")


def _next_finding_id(case_dir: Path) -> str:
    findings_file = case_dir / "findings.json"
    if findings_file.exists():
        try:
            data = json.loads(findings_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data = data.get("findings", [])
            n = len(data) + 1
        except (json.JSONDecodeError, ValueError, TypeError):
            n = 1
    else:
        n = 1
    return f"F-{_examiner()}-{n:03d}"


def _next_timeline_id(case_dir: Path) -> str:
    tl_file = case_dir / "timeline.json"
    if tl_file.exists():
        try:
            data = json.loads(tl_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data = data.get("timeline", data.get("events", []))
            n = len(data) + 1
        except (json.JSONDecodeError, ValueError, TypeError):
            n = 1
    else:
        n = 1
    return f"T-{_examiner()}-{n:03d}"


def _write_json(path: Path, data: list) -> None:
    """Atomic write — temp file + rename prevents corruption on crash."""
    import shutil
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    shutil.move(str(tmp), str(path))


def _refuse_unsearched(tool: str, texts: list, quotes: list) -> None:
    """Raise ValueError when words about all records have no search behind them."""
    words = unchecked_words(*(t for t in texts if isinstance(t, str)))
    if not words:
        return
    try:
        lines = _audit_file().read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    missing = unbacked_words(words, quotes, lines)
    if not missing:
        return
    message = refusal(missing)
    audit_log(tool=tool, invocation_id=str(uuid.uuid4()), cmd=f"{tool} (refused wording)",
              returncode=1, stdout_lines=0, stderr_excerpt=message[:500], parsed_record_count=0,
              duration_ms=0, extra={"validation_error": "UnsearchedWording"})
    raise ValueError(message)


def record_finding(
    title: str,
    observation: str,
    interpretation: str,
    confidence: str,
    artifact_source: str,
    supporting_tool: str,
    mitre_technique: Optional[str] = None,
    evidence_quotes: Optional[list] = None,
    supersedes: Optional[str] = None,
) -> dict:
    """Stage a forensic finding as DRAFT.

    evidence_quotes: dicts with tool, claim, invocation_id, and exact_value
    (one CSV cell). Use exact_values (a list of two or more cells that are on
    one CSV row) when the claim links facts, such as a process name and its PID.
    A quote whose only values are times or empty labels is not counted as
    grounded. Every file name, address, domain or hash in the claim must be on
    the quoted row. contains: a word inside a long cell of that row.

    "first", "earliest", "latest", "only", "never" and "always" are refused
    unless a cited call searched all the records (parse_event_logs with
    contains). Otherwise write "first one seen", "not seen".

    supersedes: finding_id of a DRAFT finding this one corrects. The old finding
    stays in findings.json marked SUPERSEDED and is no longer verified.
    """
    # CLAUDE.md LAW 4 defines three labels and the reports in reports/ use all
    # three, so the state machine stores all three.  An unrecognised value is
    # still downgraded to INFERRED (losing the finding would be worse), but the
    # downgrade is now recorded instead of happening silently — quietly
    # rewriting an examiner's epistemic claim is the class of thing this
    # project exists to prevent.
    _VALID_CONFIDENCE = ("CONFIRMED", "INFERRED", "HYPOTHESIS")
    _confidence_coerced_from: str | None = None
    if confidence not in _VALID_CONFIDENCE:
        _confidence_coerced_from = str(confidence)
        confidence = "INFERRED"

    # ATT&CK technique validation — warn but do not block the finding
    _mitre_warning: str | None = None
    if mitre_technique is not None:
        import json as _json
        from pathlib import Path as _Path
        _attack_path = _Path(__file__).parent.parent.parent / "data" / "attack_v15.json"
        if _attack_path.exists():
            try:
                _known = _json.loads(_attack_path.read_text())
            except (ValueError, OSError):
                _known = {}
                _mitre_warning = (
                    f"ATT&CK data file unreadable — technique {mitre_technique!r} "
                    f"not validated. Finding recorded."
                )
            else:
                if mitre_technique not in _known:
                    _mitre_warning = (
                        f"Unknown ATT&CK technique ID {mitre_technique!r} — "
                        f"not in data/attack_v15.json. Finding recorded with warning."
                    )

    # Validate evidence_quotes before touching disk.
    _eq = evidence_quotes if evidence_quotes is not None else []
    if not isinstance(_eq, list):
        _schema_err = GroundingSchemaError(
            f"evidence_quotes must be a list, got {type(evidence_quotes).__name__!r}"
        )
        audit_log(
            tool="record_finding",
            invocation_id=str(uuid.uuid4()),
            cmd="record_finding (validation failed)",
            returncode=1,
            stdout_lines=0,
            stderr_excerpt=str(_schema_err)[:500],
            parsed_record_count=0,
            duration_ms=0,
            extra={
                "finding_id": None,
                "confidence": confidence,
                "evidence_quotes_count": 0,
                "validation_error": "GroundingSchemaError",
            },
        )
        raise _schema_err
    _grounding_warning: str = ""
    try:
        validate_evidence_quotes({
            "finding_id": "F-dummy-000",
            "confidence": confidence,
            "evidence_quotes": _eq,
        })
    except GroundingSchemaError as _gse:
        try:
            audit_log(
                tool="record_finding",
                invocation_id=str(uuid.uuid4()),
                cmd="record_finding (validation failed)",
                returncode=1,
                stdout_lines=0,
                stderr_excerpt=str(_gse)[:500],
                parsed_record_count=0,
                duration_ms=0,
                extra={
                    "finding_id": None,
                    "confidence": confidence,
                    "evidence_quotes_count": len(_eq),
                    "validation_error": "GroundingSchemaError",
                },
            )
        except Exception as _audit_exc:
            print(f"[findings] audit_log failed during schema error: {_audit_exc}", flush=True)
        raise  # malformed quote fields — always re-raise
    except GroundingError as _ge:
        # CONFIRMED without quotes — warning only until ralph.sh
        # is updated to supply evidence_quotes in Phase 2.
        _grounding_warning = str(_ge)

    _refuse_unsearched(
        "record_finding",
        [title, observation, interpretation, *(q.get("claim") for q in _eq if isinstance(q, dict))],
        [q for q in _eq if isinstance(q, dict)],
    )

    # Gap 6: aggregate claim confidence from evidence_quotes
    def _agg(quotes: list) -> str:
        if not quotes:
            return "UNSCORED"
        levels = [q.get("confidence") or "MEDIUM" for q in quotes]
        if any(lv == "LOW" for lv in levels):
            return "LOW"
        if all(lv == "HIGH" for lv in levels):
            return "HIGH"
        return "MEDIUM"
    _claim_confidence = _agg(_eq)

    case_dir = _case_dir()
    findings_file = case_dir / "findings.json"
    findings: list = []
    if findings_file.exists():
        try:
            findings = json.loads(findings_file.read_text(encoding="utf-8"))
            if isinstance(findings, dict):
                findings = findings.get("findings", [])
        except Exception:
            findings = []

    _replaced: Optional[dict] = None
    if supersedes is not None:
        _replaced = next(
            (x for x in findings if x.get("id") == supersedes and x.get("status") == "DRAFT"),
            None,
        )
        if _replaced is None:
            raise ValueError(f"supersedes={supersedes!r} is not a DRAFT finding in this case")

    finding_id = _next_finding_id(case_dir)
    invocation_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    record = {
        "id": finding_id,
        "status": "DRAFT",
        "title": title,
        "observation": observation,
        "interpretation": interpretation,
        "confidence": confidence,
        "artifact_source": artifact_source,
        "supporting_tool": supporting_tool,
        "mitre_technique": mitre_technique,
        "mitre_warning": _mitre_warning,
        "examiner": _examiner(),
        "created_at": now,
        "approved_at": None,
        "approved_by": None,
        "evidence_quotes": _eq,
        "claim_confidence": _claim_confidence,
        "confidence_coerced_from": _confidence_coerced_from,
        "supersedes": supersedes,
    }

    if _replaced is not None:
        _replaced.update(status="SUPERSEDED", superseded_by=finding_id, superseded_at=now)
    findings.append(record)
    _write_json(findings_file, findings)

    # Gap 8: append provenance tag records via audit_log() (append-only, Law 1 compliant)
    for _q in _eq:
        _ref_inv = _q.get("invocation_id")
        if _ref_inv:
            try:
                audit_log(
                    tool="provenance_tag",
                    invocation_id=str(uuid.uuid4()),
                    cmd="link_finding",
                    returncode=0,
                    stdout_lines=0,
                    stderr_excerpt="",
                    parsed_record_count=0,
                    duration_ms=0,
                    extra={"finding_id": finding_id, "tagged_invocation_id": _ref_inv},
                )
            except (OSError, IOError, json.JSONDecodeError) as _ptag_exc:
                import logging
                logging.warning("Provenance tag failed for %s: %s", finding_id, _ptag_exc)

    audit_log(
        tool="record_finding",
        invocation_id=invocation_id,
        cmd="record_finding (in-process)",
        returncode=0,
        stdout_lines=1,
        stderr_excerpt="",
        parsed_record_count=1,
        duration_ms=0,
        extra={
            "finding_id": finding_id,
            "status": "DRAFT",
            "confidence": confidence,
            "evidence_quotes_count": len(_eq),
            "grounding_warning": _grounding_warning,
            "confidence_coerced_from": _confidence_coerced_from,
            "supersedes": supersedes,
        },
    )

    return {
        "finding_id": finding_id,
        "status": "DRAFT",
        "message": f"Finding staged as DRAFT. Run `casefile-approve {finding_id}` to approve.",
        "record": record,
        "claim_confidence": _claim_confidence,
        "grounding_warning": _grounding_warning or None,
        "confidence_warning": (
            f"confidence={_confidence_coerced_from!r} is not one of "
            f"{list(_VALID_CONFIDENCE)} — recorded as INFERRED."
            if _confidence_coerced_from else None
        ),
    }


def get_findings(
    status: Optional[str] = None,
    limit: int = 50,
) -> dict:
    """Retrieve staged findings from the active case."""
    case_dir = _case_dir()
    findings_file = case_dir / "findings.json"
    findings: list = []
    if findings_file.exists():
        try:
            findings = json.loads(findings_file.read_text(encoding="utf-8"))
            if isinstance(findings, dict):
                findings = findings.get("findings", [])
        except Exception:
            findings = []

    limit = min(limit, 1000)  # hard cap to prevent unbounded memory use

    if status:
        filtered = [f for f in findings if f.get("status") == status.upper()]
    else:
        filtered = findings

    total_draft = sum(1 for f in findings if f.get("status") == "DRAFT")
    total_approved = sum(1 for f in findings if f.get("status") == "APPROVED")

    return {
        "total": len(findings),
        "total_draft": total_draft,
        "total_approved": total_approved,
        "returned": min(len(filtered), limit),
        "findings": filtered[:limit],
    }


def record_timeline_event(
    timestamp: str,
    description: str,
    artifact_source: str,
    event_type: str,
    supporting_tool: str,
    confidence: Optional[str] = "CONFIRMED",
) -> dict:
    """Stage a timeline event as DRAFT.

    It has no quotes, so write "first one seen", not "first".
    """
    _refuse_unsearched("record_timeline_event", [description], [])
    # Same three-label set as record_finding() — see the note there.
    if confidence not in ("CONFIRMED", "INFERRED", "HYPOTHESIS"):
        confidence = "INFERRED"

    case_dir = _case_dir()
    tl_file = case_dir / "timeline.json"
    events: list = []
    if tl_file.exists():
        try:
            events = json.loads(tl_file.read_text(encoding="utf-8"))
            if isinstance(events, dict):
                events = events.get("timeline", events.get("events", []))
        except Exception:
            events = []

    event_id = _next_timeline_id(case_dir)
    invocation_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    record = {
        "id": event_id,
        "status": "DRAFT",
        "timestamp": timestamp,
        "description": description,
        "artifact_source": artifact_source,
        "event_type": event_type,
        "supporting_tool": supporting_tool,
        "confidence": confidence,
        "examiner": _examiner(),
        "created_at": now,
    }

    events.append(record)
    _write_json(tl_file, events)

    audit_log(
        tool="record_timeline_event",
        invocation_id=invocation_id,
        cmd="record_timeline_event (in-process)",
        returncode=0,
        stdout_lines=1,
        stderr_excerpt="",
        parsed_record_count=1,
        duration_ms=0,
        extra={
            "finding_id": event_id,
            "event_type": event_type,
            "timestamp": timestamp,
        },
    )

    return {
        "event_id": event_id,
        "status": "DRAFT",
        "message": f"Timeline event staged as DRAFT. Run `casefile approve {event_id}` to approve.",
        "record": record,
    }


def approve_finding(finding_id: str, approval_gate: str = "presence_only") -> dict:
    """Approve a DRAFT finding — HUMAN-ONLY gate.

    approval_gate records how the human was authenticated:
      "passphrase_verified" — entry matched CASEFILE_APPROVAL_HASH
      "presence_only"       — a TTY was required but no secret was checked
    It is stored on the record and in approvals.jsonl so a reader can tell
    which guarantee a given approval actually carries.

    This function is intentionally excluded from the agent's callable tools
    via BLOCKED_COMMANDS. It must only be invoked by a human examiner.

    Looks up finding_id in findings.json, flips status DRAFT -> APPROVED,
    stamps approved_at / approved_by from CASEFILE_EXAMINER, computes a
    SHA-256 content hash for chain-of-custody, appends a record to
    approvals.jsonl, and writes an audit log entry on EVERY code path
    (success and failure) for full invocation traceability.

    Returns the updated finding record on success, or an error dict.
    """
    invocation_id = str(uuid.uuid4())
    examiner = _examiner()

    def _audit(returncode: int, error: str = "") -> None:
        audit_log(
            tool="approve_finding",
            invocation_id=invocation_id,
            cmd="approve_finding (in-process)",
            returncode=returncode,
            stdout_lines=0 if returncode != 0 else 1,
            stderr_excerpt=error[:500],
            parsed_record_count=0 if returncode != 0 else 1,
            duration_ms=0,
            extra={"finding_id": finding_id},
        )

    case_dir = _case_dir()
    findings_file = case_dir / "findings.json"

    if not findings_file.exists():
        err = f"No findings file found. Finding {finding_id!r} does not exist."
        _audit(1, err)
        return {"error": err, "finding_id": finding_id}

    try:
        raw = json.loads(findings_file.read_text(encoding="utf-8"))
        data: list = raw.get("findings", []) if isinstance(raw, dict) else raw
    except Exception as exc:
        err = f"Failed to read findings.json: {exc}"
        _audit(1, err)
        return {"error": err, "finding_id": finding_id}

    match = next((f for f in data if f.get("id") == finding_id), None)
    if match is None:
        err = f"Finding {finding_id!r} not found."
        _audit(1, err)
        return {"error": err, "finding_id": finding_id}

    if match.get("status") == "APPROVED":
        err = f"Finding {finding_id!r} is already APPROVED."
        _audit(1, err)
        return {"error": err, "finding_id": finding_id, "record": match}

    if match.get("status") != "DRAFT":
        err = f"Finding {finding_id!r} has unexpected status {match.get('status')!r}. Expected DRAFT."
        _audit(1, err)
        return {"error": err, "finding_id": finding_id}

    now = datetime.now(timezone.utc).isoformat()
    match["status"] = "APPROVED"
    match["approved_at"] = now
    match["approved_by"] = examiner
    match["approval_gate"] = approval_gate

    content_hash = hashlib.sha256(
        json.dumps(match, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    match["content_hash"] = content_hash

    _write_json(findings_file, data)

    approvals_file = case_dir / "approvals.jsonl"
    with approvals_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "ts": now,
            "finding_id": finding_id,
            "approved_by": examiner,
            "approval_gate": approval_gate,
            "content_hash": content_hash,
        }) + "\n")

    _audit(0)

    return {
        "finding_id": finding_id,
        "status": "APPROVED",
        "approved_by": examiner,
        "approved_at": now,
        "approval_gate": approval_gate,
        "content_hash": content_hash,
        "message": f"Finding {finding_id} approved by {examiner}.",
        "record": match,
    }


def cli_approve(argv=None) -> None:
    """CLI entrypoint: casefile-approve <finding_id>
    Called only from a human terminal — getpass() + isatty() ensure the AI
    cannot supply the password. This is the structural human-in-the-loop gate.
    """
    import sys

    # TTY gate: must fire BEFORE any business logic (argument parsing,
    # finding lookup, etc.).  getpass() alone is insufficient — when
    # stdin is /dev/null it returns an empty string instead of raising
    # EOFError, so we guard with an explicit isatty() check first.
    if not sys.stdin.isatty():
        print("ERROR: No TTY available. Run from a real terminal.", file=sys.stderr)
        sys.exit(1)

    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print("Usage: casefile-approve <finding_id>", file=sys.stderr)
        print("Exactly one argument required — extra arguments are not accepted.", file=sys.stderr)
        sys.exit(1)
    finding_id = args[0]
    try:
        _entered = getpass.getpass(f"Examiner passphrase to approve {finding_id}: ")
    except (EOFError, OSError):
        print("ERROR: No TTY available. Run from a real terminal.", file=sys.stderr)
        sys.exit(1)

    # The passphrase used to be prompted for and then discarded, which made the
    # prompt theatre: the real control was the isatty() check above (an MCP tool
    # call has no terminal, so the agent cannot reach this path either way).
    # Now the entry is actually checked when a hash is configured, and when it
    # is not the operator is told plainly what the gate does and does not prove.
    expected_hash = os.environ.get("CASEFILE_APPROVAL_HASH", "").strip().lower()
    if expected_hash:
        entered_hash = hashlib.sha256(_entered.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(entered_hash, expected_hash):
            print("ERROR: passphrase does not match CASEFILE_APPROVAL_HASH.", file=sys.stderr)
            sys.exit(1)
        gate = "passphrase_verified"
    else:
        gate = "presence_only"
        print(
            "WARNING: CASEFILE_APPROVAL_HASH is not set — this gate proves a human "
            "was at a terminal, not which human. approved_by is taken from "
            "CASEFILE_EXAMINER and is self-asserted. Set CASEFILE_APPROVAL_HASH to "
            "the sha256 of an approval passphrase to bind approvals to a secret.",
            file=sys.stderr,
        )

    result = approve_finding(finding_id, approval_gate=gate)
    if "error" in result:
        print(f"FAILED: {result['error']}", file=sys.stderr)
        sys.exit(1)
    print(f"APPROVED  {result['finding_id']}")
    print(f"hash      {result['content_hash'][:16]}...{result['content_hash'][-8:]}")
    print(f"by        {result['approved_by']}  at  {result['approved_at']}")
    print(f"gate      {result.get('approval_gate', 'presence_only')}")
