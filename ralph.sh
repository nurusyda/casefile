#!/usr/bin/env bash
# ralph.sh — Ralph Wiggum Self-Correction Loop
# Runs Claude Code in a loop, checking prd.json acceptance criteria each iteration.
# Named after the character who keeps trying until something works.
#
# Usage:
#   bash ralph.sh [case_dir]
#   CASEFILE_CASE_ROOT env var used if no arg given
#
# Requirements:
#   - claude (Claude Code CLI) in PATH
#   - prd.json in working directory
#   - MCP server running (or started by this script)
#
# The loop runs until:
#   1. Claude outputs <promise>TASK_COMPLETE</promise>, OR
#   2. All tasks in prd.json have PASSED status, OR
#   3. max_iterations is reached (default: 25)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${SCRIPT_DIR}/ralph.log"
log() {
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "[${ts}] $*" | tee -a "${LOG_FILE}"
}

# ─── CONFIG ────────────────────────────────────────────────────────────────────
CASE_DIR="${1:-${CASEFILE_CASE_ROOT:-.}}"
CASEFILE_CASE_DIR="${CASEFILE_CASE_DIR:-${CASE_DIR}}"
CASEFILE_CASE_DIR="$(realpath "${CASEFILE_CASE_DIR}")"
[ -d "${CASEFILE_CASE_DIR}" ] || { log "ERROR: CASEFILE_CASE_DIR is not a directory: ${CASEFILE_CASE_DIR}"; exit 1; }
cd "${SCRIPT_DIR}" || { log "ERROR: Cannot cd to ${SCRIPT_DIR}"; exit 1; }
# Every run, not only a blind one, may touch nothing outside the case folder.
export CASEFILE_CASE_ROOT="${CASEFILE_CASE_ROOT:-${CASEFILE_CASE_DIR}}"

# ── Dependency check ──
command -v jq >/dev/null 2>&1 || { log "ERROR: jq is required but not installed. Run: sudo apt-get install jq"; exit 1; }

# ── Token tracking ──
CASE_NAME=$(basename "${CASE_DIR}")
SESSION_TOKENS_FILE="${SCRIPT_DIR}/results/${CASE_NAME}_session_tokens.json"
mkdir -p "${SCRIPT_DIR}/results"

# Initialize or load session tokens file
_init_session_tokens() {
    if [ ! -f "${SESSION_TOKENS_FILE}" ]; then
        jq -n --arg case "${CASE_NAME}" '{
          "case": $case,
          "captured_from": "claude_code_ralph_loop",
          "note": "Token usage captured via ralph.sh Claude Code loop.",
          "iterations": [],
          "totals": {}
        }' > "${SESSION_TOKENS_FILE}"
    fi
}

# Append a single iteration's token data to session_tokens.json
_capture_tokens() {
    local iter_num="$1"
    local correction_flag="${2:-}"
    local capture_args=("${CASE_NAME}" "${iter_num}")
    if [ -n "${correction_flag}" ]; then
        capture_args+=("--correction" "${correction_flag}")
    fi
    local token_entry
    # capture_tokens finds the transcript by working folder, so look from Claude's.
    token_entry=$(cd "${AGENT_DIR}" && python3 "${SCRIPT_DIR}/scripts/capture_tokens.py" "${capture_args[@]}" 2>/dev/null) || true
    if [ -z "${token_entry}" ]; then
        log "Token capture: no transcript found for iteration ${iter_num}"
        return 0
    fi
    # Guard against error entries (e.g. {"error": "no_transcript_found"})
    if ! echo "$token_entry" | jq -e '.input_tokens != null' >/dev/null 2>&1; then
        log "Token capture produced error entry, skipping append"
        return 0
    fi
    # Append to iterations array and recompute totals atomically
    python3 "${SCRIPT_DIR}/scripts/append_session_tokens.py" \
        "$token_entry" "$SESSION_TOKENS_FILE"
    log "Token usage captured for iteration ${iter_num}"
}

# Copy the current claim report and findings into this run's history folder.
save_grounding_snapshot() {
    local label="$1"
    local report="${CASE_DIR}/analysis/claim_accuracy_report.json"
    local findings="${CASEFILE_CASE_DIR}/findings.json"
    if [ -f "${report}" ]; then cp "${report}" "${HISTORY_DIR}/${label}_report.json"; fi
    if [ -f "${findings}" ]; then cp "${findings}" "${HISTORY_DIR}/${label}_findings.json"; fi
}

# Every run ends with one readable report in the same place. A failure here
# must not change the result of the run.
build_report() {
    local py="${SCRIPT_DIR}/venv/bin/python3"
    [ -x "${py}" ] || py=python3
    # Only then: in a normal run AGENT_DIR is the repository itself.
    if [ "${CASEFILE_BLIND:-0}" = "1" ] && [ -d "${AGENT_DIR}/reports" ]; then
        # A blind run writes its own notes in a temporary folder; keep them.
        mkdir -p "${CASEFILE_CASE_DIR}/reports"
        cp -r "${AGENT_DIR}/reports/." "${CASEFILE_CASE_DIR}/reports/" 2>/dev/null || true
    fi
    # The AI answers for every group on the code-made lists; code asks again for
    # any it skips, and the report shows what is still unanswered.
    if [ "${CASEFILE_GROUP_ANSWERS:-1}" != "0" ]; then
        CASEFILE_CASE_DIR="${CASEFILE_CASE_DIR}" "${py}" "${SCRIPT_DIR}/scripts/group_answers.py" \
            || log "WARNING: the lists were not answered."
    fi
    # A second AI argues against each finding. It costs one more model call.
    if [ "${CASEFILE_SECOND_OPINION:-1}" != "0" ]; then
        CASEFILE_CASE_DIR="${CASEFILE_CASE_DIR}" "${py}" "${SCRIPT_DIR}/scripts/second_opinion.py" \
            || log "WARNING: no second opinion was obtained."
    fi
    CASEFILE_CASE_DIR="${CASEFILE_CASE_DIR}" \
    CLAIM_REPORT="${CASE_DIR}/analysis/claim_accuracy_report.json" \
    "${py}" "${SCRIPT_DIR}/scripts/generate_html_report.py" \
        || log "WARNING: the HTML report could not be written."
}

# A CONFIRMED label with nothing checked behind it must be seen by the examiner.
warn_unproven() {
    local ids
    ids=$(jq -r '.confirmed_without_grounded_ids // [] | join(", ")' \
        "${CASE_DIR}/analysis/claim_accuracy_report.json" 2>/dev/null) || return 0
    [ -z "${ids}" ] || log "WARNING: labelled CONFIRMED with no grounded claim: ${ids}"
}

# ── Generate .mcp.json with correct CASEFILE_CASE_DIR (jq avoids shell injection) ──
generate_mcp_json() {
    jq -n         --arg case_dir "${CASEFILE_CASE_DIR}"         --arg examiner "${CASEFILE_EXAMINER:-casefile}"         --arg script_dir "${SCRIPT_DIR}"         --arg blind "${CASEFILE_BLIND:-0}"         --arg root "${CASEFILE_CASE_ROOT}"         '{
            mcpServers: {
                casefile: {
                    type: "stdio",
                    # One call may read gigabytes of logs; without this Claude
                    # Code drops a silent call after 30 minutes. Milliseconds.
                    timeout: 14400000,
                    command: "\($script_dir)/venv/bin/python3",
                    args: ["-m", "mcp_server.server"],
                    cwd: $script_dir,
                    env: {
                        CASEFILE_CASE_DIR: $case_dir,
                        CASEFILE_CASE_ROOT: $root,
                        CASEFILE_EXAMINER: $examiner,
                        PYTHONPATH: $script_dir
                    }
                }
            }
        }
        | if $blind == "1" then .mcpServers.casefile.env += {CASEFILE_BLIND: "1", CASEFILE_CASE_ROOT: $case_dir} else . end' > "${MCP_CONFIG}" \
    || { log "ERROR: Failed to write ${MCP_CONFIG}"; exit 1; }
}

# Start Claude from AGENT_DIR with the prompt on stdin.
record_models() {
    local used
    used=$(python3 "${SCRIPT_DIR}/scripts/run_manifest.py" models "${MANIFEST}" "${AGENT_DIR}" 2>/dev/null) || used="unknown"
    log "Models used so far: ${used}"
}

run_claude() {
    printf '%s' "$1" | (cd "${AGENT_DIR}" && claude -p --mcp-config "${MCP_CONFIG}" "${CLAUDE_ARGS[@]}" 2>&1) || true
}

# A blind run gets a fresh folder holding only the rulebook, the open to-do list
# and the settings, so no earlier findings or reports are within reach.
setup_blind_run() {
    local found name parent own
    for name in iocs.md CASE.md prd.json findings.json; do
        [ ! -e "${CASE_DIR}/${name}" ] && [ ! -e "${CASEFILE_CASE_DIR}/${name}" ] \
            || { log "ERROR: blind run refused, the case folder already has ${name}"; exit 1; }
    done
    found=$(find "${CASEFILE_CASE_DIR}" -maxdepth 3 \( -name 'ground_truth*' -o -path '*/reports/*' \) -print -quit)
    [ -z "${found}" ] || { log "ERROR: blind run refused, the case folder already has ${found}"; exit 1; }
    parent="${CASEFILE_CASE_DIR}"
    while [ "${parent}" != "/" ]; do
        [ ! -e "${parent}/CLAUDE.md" ] || { log "ERROR: blind run refused, Claude would load ${parent}/CLAUDE.md"; exit 1; }
        parent=$(dirname "${parent}")
    done

    AGENT_DIR=$(mktemp -d "${CASEFILE_CASE_DIR}/agent-workspace-XXXXXX")
    mkdir -p "${AGENT_DIR}/.claude" "${AGENT_DIR}/analysis" "${AGENT_DIR}/reports"
    cp "${SCRIPT_DIR}/prd-blind.json" "${AGENT_DIR}/"
    # The rulebook's path examples name the real case folder; the copy must not.
    sed 's/SRL-2018/CASE-000/g' "${SCRIPT_DIR}/CLAUDE.md" > "${AGENT_DIR}/CLAUDE.md"
    # Claude saves oversized tool results under this session's own project folder.
    own="${HOME}/.claude/projects/$(printf '%s' "${AGENT_DIR}" | sed 's/[^A-Za-z0-9]/-/g')"
    jq --arg repo "Read(/${SCRIPT_DIR}/**)" --arg memory "Read(/${HOME}/.claude/projects/*/memory/**)" \
        --arg own "Read(/${own}/**)" \
        --arg case "Read(/${CASEFILE_CASE_DIR}/**)" \
        '{permissions: {
            allow: ([.permissions.allow[] | select(. != "Read" and (startswith("Bash") | not))] + [$case, $own]),
            deny: (.permissions.deny + [$repo, $memory])}}' \
        "${SCRIPT_DIR}/.claude/settings.json" > "${AGENT_DIR}/.claude/settings.json"
    MCP_CONFIG="${AGENT_DIR}/.mcp.json"
    PRD_FILE="${SCRIPT_DIR}/prd-blind.json"
    # Claude Code also loads CLAUDE.md from every parent of its working folder.
    # ~/.claude/CLAUDE.md is one of those for any case under the home folder, and
    # --setting-sources does not stop it.  So load none, and pass the run's own
    # rulebook as a system prompt instead.
    # A new folder is not "trusted", so allow rules in its .claude/ are ignored
    # unless passed with --settings.  --tools leaves only what the run needs:
    # no shell, web, sub-agents, scheduling or messaging other sessions.
    # dontAsk refuses whatever is not allowed above; "auto" would approve reads.
    CLAUDE_ARGS=(--strict-mcp-config --setting-sources project --permission-mode dontAsk
                 --settings "${AGENT_DIR}/.claude/settings.json"
                 --tools "Read,Glob,Grep,Write,Edit,ToolSearch"
                 --append-system-prompt "The case rulebook (CLAUDE.md) follows.

$(cat "${AGENT_DIR}/CLAUDE.md")")
    # Confines every parser to this case folder.
    export CASEFILE_BLIND=1 CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 CASEFILE_CASE_ROOT="${CASEFILE_CASE_DIR}"
    export CLAUDE_CODE_DISABLE_CLAUDE_MDS=1
    log "BLIND RUN: agent works in ${AGENT_DIR}"
}
PRD_FILE="${CASE_DIR}/prd.json"
PROGRESS_FILE="${CASE_DIR}/analysis/progress.txt"
LOG_FILE="${CASE_DIR}/analysis/ralph.log"
MAX_ITER=$(python3 scripts/read_max_iter.py "$PRD_FILE" 2>/dev/null || echo 25)
COMPLETION_SIGNAL="TASK_COMPLETE"
RALPH_JSONL="${CASE_DIR}/audit/ralph.jsonl"

# ─── SETUP ─────────────────────────────────────────────────────────────────────
mkdir -p "${CASE_DIR}/analysis" "${CASE_DIR}/reports" "${CASE_DIR}/audit"

log() {
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "[${ts}] $*" | tee -a "${LOG_FILE}"
}

log "=== RALPH WIGGUM LOOP START ==="
AGENT_DIR="${SCRIPT_DIR}"
MCP_CONFIG="${SCRIPT_DIR}/.mcp.json"
CLAUDE_ARGS=()
if [ "${CASEFILE_BLIND:-0}" = "1" ]; then
    setup_blind_run
    MAX_ITER=$(python3 scripts/read_max_iter.py "$PRD_FILE" 2>/dev/null || echo 25)
    PROMPT_INTRO="Read CLAUDE.md and prd-blind.json. This is a blind run: do not look for indicator files, earlier findings or earlier reports. The evidence is in ${CASEFILE_CASE_DIR}: extracted disk artifacts are in its analysis/ folder, and a memory image, if there is one, is directly inside it."
else
    PROMPT_INTRO="Read CLAUDE.md and prd.json. Read ${CASEFILE_CASE_DIR}/iocs.md if it exists — these are IOCs propagated from a prior host investigation, cross-reference all findings against them. Write all tool output under ${CASEFILE_CASE_DIR}/analysis/; paths outside the case folder are refused."
fi
log "Case dir: ${CASE_DIR}"
log "Max iterations: ${MAX_ITER}"
log "PRD file: ${PRD_FILE}"

# CASEFILE_MAX_ITER overrides the to-do list's limit for one run.
MAX_ITER="${CASEFILE_MAX_ITER:-${MAX_ITER}}"
[[ "${MAX_ITER}" =~ ^[1-9][0-9]*$ ]] || { log "ERROR: CASEFILE_MAX_ITER must be a positive number"; exit 1; }
log "Iteration limit: ${MAX_ITER}"
MANIFEST="${CASE_DIR}/analysis/run_manifest_$(date -u +%Y%m%dT%H%M%SZ).json"
MAX_ITER="${MAX_ITER}" PRD_FILE="${PRD_FILE}" python3 "${SCRIPT_DIR}/scripts/run_manifest.py" start "${MANIFEST}" "${SCRIPT_DIR}" \
    || log "WARNING: could not write the run record"

# ─── ITERATION LOOP ────────────────────────────────────────────────────────────
iteration=0
last_output=""
_init_session_tokens

while [ "${iteration}" -lt "${MAX_ITER}" ]; do
    iteration=$((iteration + 1))
    log "--- Iteration ${iteration}/${MAX_ITER} ---"

    # Build the prompt for this iteration
    if [ "${iteration}" -eq 1 ]; then
        PROMPT=$(cat <<PROMPT_EOF
${PROMPT_INTRO} Begin the investigation of the current case. Work through the OODA loop. Call MCP tools. Document all findings with CONFIRMED/INFERRED/HYPOTHESIS labels.

EVIDENCE GROUNDING REQUIREMENT (mandatory — not optional):
Every call to record_finding() MUST include evidence_quotes as a list of dicts.
Each dict MUST have exactly these keys:
  tool         : the canonical MCP tool name — MUST match the audit log exactly.
                 Use ONLY these names (not the logical wrapper names):
                   parse_prefetch   ->  pyscca
                   parse_memory     ->  Volatility3
                   parse_event_logs ->  EvtxECmd
                   parse_registry   ->  RECmd
                   parse_amcache    ->  AmcacheParser
                   parse_mft        ->  MFTECmd
                   correlate_evidence stays as: correlate_evidence
  claim        : short claim text grounded by this tool output
  invocation_id: the invocation_id from the audit log entry for that tool call
Optional keys:
  audit_field  : exact audit field path to validate (e.g. path, pid)
  audit_expected: expected value or comparison (e.g. ">0", "True")
  exact_value  : verbatim value from tool output for Tier-2 CSV verification
  exact_values : list of 2+ values that are on one CSV row; use it when the claim
                 links facts, such as a process name and its PID

A quote whose only values are dates or times is NOT counted as grounded: a time
does not show what happened. Add another value from the same CSV row, using
exact_values.

Quote values for correlate_evidence too, or the quote is not checked. Use
exact_values with the verdict and at least one value that a source returned in
the result, such as memory.pid, prefetch.source_file or mft.full_path. Quote only
what a source returned, not the name you asked about.

RECORD EVERYTHING SUSPICIOUS (mandatory):
Call record_finding() for every suspicious thing you notice, including things you
cannot yet explain or prove (label those INFERRED or HYPOTHESIS). Something that
appears only in your messages, notes or report is not a finding.

Example (correct):
  evidence_quotes=[
    {"tool": "parse_amcache", "claim": "example.exe present in Amcache", "invocation_id": "inv_abc123", "exact_value": "C:\\\\Windows\\\\Temp\\\\example.exe"},
    {"tool": "parse_memory", "claim": "example.exe running in memory (PID 1234)", "invocation_id": "inv_def456", "exact_values": ["example.exe", "1234"]},
    {"tool": "correlate_evidence", "claim": "example.exe running, PID 1234", "invocation_id": "correlation_abc789", "exact_values": ["CONFIRMED_RUNNING", "1234"]}
  ]

If you do not have an exact value from a tool output, do NOT invent one. Label the finding INFERRED and explain the reasoning in interpretation.

Output the <promise>TASK_COMPLETE</promise> block when done.
PROMPT_EOF
        )
    else
        # Feed progress back to Claude with specific failures
        # shellcheck disable=SC2016  # Python heredoc single-quoted literals are intentional
        if [ -f "${PRD_FILE}" ]; then
            FAILED_TASKS=$(PRD_FILE="${PRD_FILE}" CASEFILE_CASE_DIR="${CASEFILE_CASE_DIR}" python3 scripts/extract_failed_tasks.py)
        else
            FAILED_TASKS="This case has no to-do list."
        fi
        PROMPT="Iteration ${iteration}. Previous run incomplete. Review ./analysis/progress.txt for what was found. The following tasks need attention:\n\n${FAILED_TASKS}\n\nContinue the investigation. Fix the gaps. Re-output <promise>TASK_COMPLETE</promise> when all criteria are met."
    fi

    # Run Claude Code (non-interactive, pipe prompt)
    # Regenerate .mcp.json with current CASEFILE_CASE_DIR so MCP server inherits it
    generate_mcp_json
    log "Running Claude Code..."
    CLAUDE_OUTPUT=$(run_claude "${PROMPT}")
    record_models
    if [ "${#CLAUDE_OUTPUT}" -lt 100 ]; then
        log "Output too short (${#CLAUDE_OUTPUT} chars) — likely rate limit. Exiting."
        exit 1
    fi
    last_output="${CLAUDE_OUTPUT}"

    # Capture token usage for this iteration
    _capture_tokens "${iteration}"

    # Log output summary
    log "Claude output length: ${#CLAUDE_OUTPUT} chars"

    # Append to progress file
    {
        echo "=== Iteration ${iteration} — $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
        echo "${CLAUDE_OUTPUT}" | tail -50
        echo ""
    } >> "${PROGRESS_FILE}"

    # Check for completion signal
    if echo "${CLAUDE_OUTPUT}" | grep -q "${COMPLETION_SIGNAL}"; then
        log "COMPLETION SIGNAL DETECTED — Task complete."

        # Extract promise block
        PROMISE=$(echo "${CLAUDE_OUTPUT}" | sed -n '/<promise>/,/<\/promise>/p')
        log "Promise block: ${PROMISE}"

        # Summarise against prd.json checkpoints.
        # NOTE: the counts below are SELF-REPORTED by the model (scraped from its
        # own <promise> block) and the checkpoint list is a checklist, not a
        # score — nothing here evaluates pass/fail. The authoritative numbers
        # come from scripts/grounding_verify.py in PHASE 2 below, which computes
        # them from findings.json and the audit log.
        log "=== MODEL SELF-REPORT (not verified — see PHASE 2 for measured results) ==="
        # CLAUDE_OUTPUT is untrusted model text, so it is never interpolated into
        # Python source (quoted heredoc). It goes through a temp file because one
        # environment variable is limited to about 128 KB.
        OUTPUT_TMP=$(mktemp)
        trap 'rm -f "${OUTPUT_TMP}"' EXIT
        printf '%s' "${CLAUDE_OUTPUT}" > "${OUTPUT_TMP}"
        OUTPUT_FILE="${OUTPUT_TMP}" PRD_FILE="${PRD_FILE}" ITERATION="${iteration}" \
        python3 - <<'PYEOF'
import json, os, re

prd = json.load(open(os.environ['PRD_FILE']))
output = open(os.environ['OUTPUT_FILE'], encoding='utf-8', errors='replace').read()

UNIVERSAL_CHECKPOINTS = [
    {"id": "CP1", "tactic": "TA0001",
     "question": "Initial access vector identified and attributed to artifact?"},
    {"id": "CP2", "tactic": "TA0003",
     "question": "Persistence mechanism identified (service/task/registry run key)?"},
    {"id": "CP3", "tactic": "TA0004/TA0006",
     "question": "Privilege escalation or credential access identified?"},
    {"id": "CP4", "tactic": "TA0008",
     "question": "Lateral movement path traced with source and destination hosts?"},
    {"id": "CP5", "tactic": "TA0005",
     "question": "Defense evasion or anti-forensics activity detected?"},
    {"id": "CP6", "tactic": "TA0011/TA0010",
     "question": "Command & control or exfiltration activity identified?"},
    {"id": "CP7", "tactic": "meta",
     "question": "Timeline complete with CONFIRMED/INFERRED labels on every finding?"},
    {"id": "CP8", "tactic": "meta",
     "question": "All findings traceable to invocation_id in audit/mcp.jsonl?"},
]

confirmed = re.search(r'confirmed_findings:\s*\[?(\d+)\]?', output)
inferred  = re.search(r'inferred_findings:\s*\[?(\d+)\]?',  output)
hypo      = re.search(r'hypothesis:\s*\[?(\d+)\]?',         output)
self_corr = re.search(r'self_corrections:\s*\[?(\d+)\]?',   output)

print("  (self-reported by the model — not independently verified)")
print(f"  CONFIRMED findings : {confirmed.group(1) if confirmed else '?'}")
print(f"  INFERRED findings  : {inferred.group(1)  if inferred  else '?'}")
print(f"  HYPOTHESES         : {hypo.group(1)      if hypo      else '?'}")
print(f"  Self-corrections   : {self_corr.group(1) if self_corr else '?'}")
print(f"  Iterations used    : {os.environ.get('ITERATION', '?')}")
print()
print("Checkpoint CHECKLIST (questions only — this loop does not score them;")
print("assess each against findings.json before quoting any pass rate):")
checkpoints = prd.get('scoring', {}).get('checkpoints', UNIVERSAL_CHECKPOINTS)
for cp in checkpoints:
    tactic = f" [{cp.get('tactic', '')}]" if cp.get('tactic') else ""
    print(f"  [ ] {cp['id']}{tactic}: {cp['question']}")
PYEOF

        log "=== RALPH LOOP COMPLETE after ${iteration} iterations ==="

        # ── PHASE 2: GROUNDING VERIFICATION ─────────────────────────────────
        log "Running post-completion grounding verification..."
        rm -f "${CASE_DIR}/analysis/claim_accuracy_report.json"
        set +e
        CASE_DIR="${CASE_DIR}" \
        AUDIT_LOG="${CASEFILE_CASE_DIR}/audit/mcp.jsonl" \
        FINDINGS_FILE="${CASEFILE_CASE_DIR}/findings.json" \
        CLAIM_REPORT="${CASE_DIR}/analysis/claim_accuracy_report.json" \
        PYTHONPATH="${SCRIPT_DIR}" \
        python3 scripts/grounding_verify.py
        GROUNDING_EXIT=$?
        set -e
        log "Grounding verify exit: ${GROUNDING_EXIT}"

        if [ "${GROUNDING_EXIT}" -eq 1 ]; then
            log "ERROR: grounding_verify.py failed to import grounding module (exit 1). Halting."
            exit 1
        fi

        if [ "${GROUNDING_EXIT}" -eq 2 ] || [ "${GROUNDING_EXIT}" -eq 4 ]; then
            log "GROUNDING: claims that are wrong (exit 2) or not proven (exit 4): exit ${GROUNDING_EXIT}."
            log "Feeding correction prompt back to Claude (max 3 correction iterations)..."

            # Keep what was checked before and after each correction, so a
            # claim of self-correction can be verified later.
            mkdir -p "${CASE_DIR}/analysis/grounding_history"
            HISTORY_DIR=$(mktemp -d "${CASE_DIR}/analysis/grounding_history/$(date -u +%Y%m%dT%H%M%SZ)-XXXX")
            log "Grounding history: ${HISTORY_DIR}"

            CORRECTION_ITER=0
            # Wrong claims get up to 3 rounds; merely unproven ones get 1.
            while { [ "${GROUNDING_EXIT}" -eq 2 ] && [ "${CORRECTION_ITER}" -lt 3 ]; } \
                  || { [ "${GROUNDING_EXIT}" -eq 4 ] && [ "${CORRECTION_ITER}" -lt 1 ]; }; do
                CORRECTION_ITER=$((CORRECTION_ITER + 1))
                log "Correction iteration ${CORRECTION_ITER}/3..."
                save_grounding_snapshot "correction_${CORRECTION_ITER}_before"

                if ! CORRECTION_PROMPT=$(CASE_DIR="${CASE_DIR}" AUDIT_LOG="${CASEFILE_CASE_DIR}/audit/mcp.jsonl" FINDINGS_FILE="${CASEFILE_CASE_DIR}/findings.json" PYTHONPATH="${SCRIPT_DIR}" python3 scripts/grounding_correction_prompt.py); then
                    log "ERROR: grounding_correction_prompt.py failed"
                    exit 1
                fi
                # Regenerate .mcp.json with current CASEFILE_CASE_DIR for correction run
                generate_mcp_json
                CLAUDE_OUTPUT=$(run_claude "${CORRECTION_PROMPT}")
                record_models
                log "Correction ${CORRECTION_ITER} output length: ${#CLAUDE_OUTPUT} chars"

                # Capture token usage for this correction iteration
                _capture_tokens "${iteration}" "${CORRECTION_ITER}"

                # A stale report must not be saved as this round's "after".
                rm -f "${CASE_DIR}/analysis/claim_accuracy_report.json"
                set +e
                CASE_DIR="${CASE_DIR}" \
                AUDIT_LOG="${CASEFILE_CASE_DIR}/audit/mcp.jsonl" \
                FINDINGS_FILE="${CASEFILE_CASE_DIR}/findings.json" \
                CLAIM_REPORT="${CASE_DIR}/analysis/claim_accuracy_report.json" \
                PYTHONPATH="${SCRIPT_DIR}" \
                python3 scripts/grounding_recheck.py
                GROUNDING_EXIT=$?
                set -e
                log "Grounding re-check exit: ${GROUNDING_EXIT}"
                save_grounding_snapshot "correction_${CORRECTION_ITER}_after"
            done

            set +e
            CLAIM_REPORT="${CASE_DIR}/analysis/claim_accuracy_report.json" PYTHONPATH="${SCRIPT_DIR}" \
            python3 scripts/grounding_compare.py "${HISTORY_DIR}"
            COMPARE_EXIT=$?
            set -e

            if [ "${GROUNDING_EXIT}" -eq 1 ]; then
                log "ERROR: grounding_recheck.py import failure (exit 1). Halting."
                exit 1
            elif [ "${GROUNDING_EXIT}" -eq 2 ]; then
                log "FAILURE: unresolved claims remain after 3 correction iterations."
                log "Human review required. Findings are NOT certified."
                warn_unproven
                build_report
                log "=== GROUNDING VERIFICATION INCOMPLETE ==="
                # Exit non-zero: a run that could not ground its own claims has
                # not succeeded, and a caller reading only the exit code must
                # not be told otherwise. Findings are left on disk for review.
                exit 3
            elif [ "${COMPARE_EXIT}" -ne 0 ]; then
                log "WARNING: the recheck passed, but claims were WEAKENED rather than corrected."
                log "This is not a clean self-correction. See ${HISTORY_DIR}/comparison.json"
            elif [ "${GROUNDING_EXIT}" -eq 4 ]; then
                log "No claim is wrong, but some are still NOT PROVEN. The report marks them."
            else
                log "Grounding correction successful after ${CORRECTION_ITER} iteration(s). ✓"
            fi
        fi

        warn_unproven
        build_report
        log "=== GROUNDING VERIFICATION COMPLETE ==="
        exit 0
    fi

    log "No completion signal. Continuing..."

    # Write self-correction record to audit/ralph.jsonl
    RALPH_JSONL="${RALPH_JSONL}" CASE_DIR="${CASE_DIR}" ITERATION="${iteration}" MAX_ITER="${MAX_ITER}" python3 - <<'PYEOF2'
import json, datetime, os
record = {
    "timestamp_utc": datetime.datetime.utcnow().isoformat() + "Z",
    "iteration": int(os.environ["ITERATION"]),
    "max_iterations": int(os.environ["MAX_ITER"]),
    "event": "self_correction",
    "action": "retry",
    "case_dir": os.environ["CASE_DIR"]
}
with open(os.environ["RALPH_JSONL"], "a", encoding="utf-8") as f:
    f.write(json.dumps(record) + "\n")
PYEOF2

    # RAM check between iterations (CLAUDE.md LAW 3 heartbeat).
    # Reported in MB as well as human form so the threshold is actually
    # testable — previously this only logged a string and never acted on it.
    FREE_RAM=$(free -h | awk '/^Mem:/ {print $4}')
    FREE_RAM_MB=$(free -m | awk '/^Mem:/ {print $7 == "" ? $4 : $7}')
    log "Available RAM: ${FREE_RAM} (${FREE_RAM_MB} MB available)"
    if [ "${FREE_RAM_MB:-9999}" -lt 1024 ]; then
        log "WARNING: under 1 GB RAM available. Volatility and EZ Tools must not run"
        log "         concurrently; narrow scope with filename_filter if the next"
        log "         iteration parses \$MFT or a memory image."
    fi

    # Brief pause between iterations (avoid hammering the API)
    sleep 5
done

# ─── MAX ITERATIONS REACHED ────────────────────────────────────────────────────
log "ERROR: Max iterations (${MAX_ITER}) reached without completion signal."
# Verify whatever was recorded, so a run stopped at its limit can still be scored.
CASE_DIR="${CASE_DIR}" AUDIT_LOG="${CASEFILE_CASE_DIR}/audit/mcp.jsonl" \
    FINDINGS_FILE="${CASEFILE_CASE_DIR}/findings.json" \
    CLAIM_REPORT="${CASE_DIR}/analysis/claim_accuracy_report.json" \
    PYTHONPATH="${SCRIPT_DIR}" python3 "${SCRIPT_DIR}/scripts/grounding_verify.py" || true
warn_unproven
build_report
log "Last output tail:"
echo "${last_output}" | tail -20 | tee -a "${LOG_FILE}"
log "Check ${PROGRESS_FILE} for accumulated findings."
log "Check ${CASE_DIR}/audit/mcp.jsonl for tool call history."
exit 1
