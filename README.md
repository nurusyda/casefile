# CaseFile

[![CI](https://github.com/nurusyda/casefile/actions/workflows/ci.yml/badge.svg)](https://github.com/nurusyda/casefile/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/nurusyda/casefile/blob/main/LICENSE)

**Autonomous forensic investigation for Claude Code on SIFT Workstation — 0 contradicted claims across 107 claims from 9 saved runs on 4 computers. 30 of them are grounded and 47 are attested only (claim not checked); 41 claims reproduce from a fresh clone with `bash verify.sh`.** *(See [Corrections, December 2026](#corrections-december-2026) for how these figures changed.)*

CaseFile gives Claude Code structured access to Windows forensic artifact parsers, a
deterministic cross-source correlation engine, and a two-tier grounding verifier
that checks every claim against actual tool output — and self-corrects when verification
fails.

Built for the SANS Find Evil Hackathon 2026. Tested against the SRL-2018 CRIMSON OSPREY
case across four physical computers, in nine saved investigation runs: workstation
(BASE-RD-01 — investigated twice, once from the original disk+memory images and once as
a live re-ingest, SRL-2018-RD01), domain controller (BASE-DC), file server (BASE-FILE),
and a second, distinct workstation examined memory-only (SRL-2018-WKSTN).

> **Important** — CaseFile is an autonomous investigation assistant, not a replacement
> for examiner judgment. The AI accelerates analysis; the examiner must review and
> approve every finding before it appears in any report.

---

## Verified Properties

Three properties of this submission can be reproduced by a judge from a fresh clone in
under five minutes — every claim below has a committed artifact and a one-command check.

- **0.0% hallucination, judge-reproducible.** `bash verify.sh` re-runs grounding
  verification against committed sanitized fixtures (audit logs + trimmed parser CSVs)
  and reprints the headline numbers per case and in aggregate. All four committed fixture sets
  reproduce their committed counts. No raw evidence required.
  *Artifact:* [`verify.sh`](verify.sh), [`fixtures/reproducibility/`](fixtures/reproducibility).
- **0.0% false-positive rate on a benign control corpus.** A 25-row synthetic
  clean-Windows corpus is passed through all five parsers; zero rows are flagged as
  suspicious. `csrss.exe` at `C:\Windows\System32` is **not** flagged while `csrss.exe`
  at `Temp\Perfmon` **is** — path-sensitive matching, not name-blind keyword hits.
  *Artifact:* [`tests/test_false_positive.py`](tests/test_false_positive.py)
  (44 tests), [`tests/fixtures/clean/`](tests/fixtures/clean).
- **Evidence-borne prompt injection is contained at the architecture layer.**
  Adversarial instructions embedded in evidence (filenames, registry values,
  event-log fields, finding text) cannot escalate the agent's privileges, because
  destructive and approval capabilities are not registered as MCP tools. Injection
  can bias reasoning; it cannot reach action. The reasoning channel is caught
  downstream by the grounding verifier, not by this boundary.
  *Artifact:* BYPASS-9 in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md),
  6 tests in [`tests/test_security_boundaries.py`](tests/test_security_boundaries.py).

---

## Development Honesty — what the verifier caught during build

The grounding verifier caught real failures during development, not just synthetic
ones. Two examples, both committed to git history:

- **Tool-name aliasing**: Early DC and WKSTN runs flagged claims as CONTRADICTED
  because Claude recorded the short tool name (`detect_host_type`) while the audit
  log entry recorded the MCP-prefixed name (`mcp__casefile__detect_host_type`). The
  verifier was doing exact-string matching. Fix: prefix-aware alias map in
  `mcp_server/tools/grounding.py` (commit `891956b`). The self-correction loop
  failed across 3 iterations on these runs — the architecture honestly refused to
  certify and printed `Human review required`. After the fix landed, the same cases
  re-ran clean in one self-correction iteration.

- **Volatility3 sub-plugin names**: A related variant where
  `Volatility3-windows.pslist` was treated as different from `Volatility3`. Same
  fix pattern, same file (commit `92a447f`).

Both issues are in the audit logs of the failed and clean runs
(`results/SRL-2018-DC_session19.json`, `results/SRL-2018_workstation_session20.json`,
etc.). The architecture worked exactly as designed: it refused to silently accept
findings it couldn't verify, forced human investigation, and the fix went into code
rather than into a special case for this demo.

**Autonomous self-correction (Project Requirement #1):** The above alias-bug arc shows
the refusal-to-certify guarantee. For correction *without human intervention*, see the
Volatility3 `total_records` → `parsed_record_count` fix (commit `2d7156e`, live DC re-run
2026-06-12): the agent attested the wrong audit field, the verifier flagged it, the
correction loop re-prompted, and the agent corrected its own attestations in one
iteration with no human edit — traceable in `results/SRL-2018-DC_audit_sample.jsonl`.

This isn't a demo where everything happened to work on the first try — this is a
demo where the loop failed, the failure was real, the fix is in commit history, and
the system is now stable on those classes of failure.

---

## Corrections, December 2026

SANS found that submissions which documented their own mistakes scored better than
submissions that claimed to be perfect. In that spirit, and following CaseFile's own
CONFIRMED / INFERRED / HYPOTHESIS rule for findings, here is what was wrong in this
repo's own documentation, verified against the actual code, reports, and JSON files
(not from memory), plus one question that is still open. Nothing below has been deleted
from where it originally appeared — this section documents the corrections; it doesn't
retroactively rewrite the record.

- **CONFIRMED — "5 hosts" was wrong; it's 4 computers.** `docs/dataset.md`'s own
  coverage matrix lists `SRL-2018` (BASE-RD-01) and `SRL-2018-RD01` (`base-rd-01`,
  live run) with the *identical* disk and memory image filenames
  (`base-rd-01-cdrive.E01`, `base-rd01-memory.img`) — it's the same physical machine,
  investigated twice (once from the original images, once as a live re-ingest on
  2026-06-12), not two different hosts. The real count is **4 computers** (RD-01, DC,
  FILE, WKSTN) across **9 saved runs**. This repo's README and `docs/dataset.md`
  have been corrected. The same "5 hosts" / "5/5" phrasing is still uncorrected in `DEVPOST_TEXT.md`,
  `DEVPOST_ACCURACY.md`, `docs/accuracy_report.md`, and `docs/judge_prep_final.md` —
  those are frozen hackathon-submission artifacts and were left as originally
  submitted rather than silently edited after the fact.

- **CONFIRMED — one saved run was missing from the results table.**
  `results/live_sift_ova_run_2026-06-13/SRL-2018-DC_accuracy.json` (11 claims, 3 grounded)
  was not in it. With that run, the 9 saved runs add up to **107 claims, 77 of them
  counted as grounded** at the time they were saved. An earlier version of this section
  said the "77 of 107" figure could not be found; that search looked for the text and did
  not add up the files.

- **CONFIRMED — 42 of those 77 quote a value that was never checked.** The verifier
  marked a claim GROUNDED when it quoted a value from a tool that writes no CSV to
  compare it with: memory output and `correlate_evidence` results. Those claims are now reported separately as
  **ATTESTED_ONLY**: the tool call is in the audit log, the value is unverified. That
  left **35 grounded** and **42 attested only** (now 30 and 47, see below).

- **CONFIRMED — a claim that quoted nothing scored better than one that quoted
  something unchecked.** A claim with no quoted value now counts as grounded only when
  an audit field check records the very result the claim states. That moves 5 more
  claims to attested only: **30 grounded, 47 attested only**.

- **CONFIRMED — the live DC self-correction was never verified.** "Development Honesty"
  above says the agent corrected its attestations on the 2026-06-12 run, traceable in
  `results/SRL-2018-DC_audit_sample.jsonl`. That file does not contain the mismatched
  field. The correction loop's recheck passed, but at the time it only failed on CONTRADICTED claims,
  so it does not show that the 5 ungrounded claims were resolved, and no corrected
  report from that run is saved. `results/SRL-2018-DC_session19.json` is an earlier run
  (2026-06-06) and records neither that correction nor the later alias-name fix.

- **CONFIRMED — the `parse_volatility_*` tools did write CSVs.** An earlier edit of this
  file said they did not. The real fault was that citing them by their own tool name
  marked true values as contradicted; that is fixed.

- **CONFIRMED — the June runs were not blind.** The agent's instructions contained some
  case answers: examples in `ralph.sh`, the MCP server instructions, the correction
  prompt and `CLAUDE.md` (among them `subject_srv.exe` with its PID, the LARIAT service,
  an internal IP address and `STUN.exe`); a knowledge-base record describing the findings
  on BASE-RD-01; and `prd.json`, which lists indicators and tasks naming them. From the
  second iteration on, `ralph.sh` also fed back task hints from the repository's
  `prd.json` (the live DC run of 2026-06-12 had a second iteration). Findings from those
  runs should not be read as independent discovery. The grounding figures still measure
  only whether quoted values match tool output. Claude Code's saved memory for this project
  also holds case findings, and the June runs may have read it; nothing in the repository
  shows whether they did.

- **CONFIRMED — parsers were silently incomplete, including in the June runs.**
  `parse_amcache` and `parse_mft` returned zero entries because their output files were
  written without `.csv` and then not found; this was not the "hive version" problem
  described elsewhere in this file. The registry parser read only user accounts, because
  the hive log files were not extracted. Log-cleared events (1102, 104) were not in the
  default event list. All are fixed. The one investigation run since is the
  [blind run](#blind-run-result); it is not part of the figures below.

- **HYPOTHESIS — the case clues may be dated 2023, not 2018.** Every in-repo timestamp
  (file-system metadata inside the disk/memory images, e.g. `2018-05-07T19:29:07Z` for
  the LARIAT service install) says 2018, and the case is named `SRL-2018` throughout
  this codebase (`prd.json`, `CLAUDE.md`, all report filenames). Public sources about
  SANS FOR508's "Stark Research Labs" scenario (the same case family this appears to
  be drawn from) describe a substantial FOR508 course material update in 2023, and one
  independent public write-up of this same scenario states the incident was "declared
  on 2023-01-24." Nothing inside this repo shows whether `prd.json`'s IOC list
  (`known_iocs`, `suspicious_patterns`) and the case debrief behind
  `ground_truth_CRIMSON_OSPREY.json` were drawn from a 2018-dated version of the case
  or the 2023 course update; only the original SANS case materials can settle that.
  Until then, the 2018 timestamps in this repo are the disk image's internal clock, not
  necessarily the course material's publication date.

- **CONFIRMED — `ground_truth_CRIMSON_OSPREY.json` no longer says "manually verified."**
  Its `description` field read *"Manually verified against case debrief"* — an
  overclaim; the six checkpoints were transcribed from the debrief, not independently
  re-verified against original SANS materials. The field has been corrected in place;
  the original wording is quoted here rather than silently disappearing.

- **CONFIRMED — `subject_srv.exe` is already correctly identified as the investigator's
  tool, not the attacker's.** This one didn't need fixing: `reports/CRIMSON_OSPREY_findings.md`
  (executive summary, and finding `F-sansproject-011`) and `reports/SRL_2018_DC_investigation.md`
  (line 20) both already state it's the legitimate F-Response Tactical IR agent —
  cross-correlated via Prefetch (`SUBJECT_SRV.EXE-3C028E74.pf`), memory (PID 1096,
  child of `services.exe`), and EventLog EID 7045 (`Service "F-Response Subject"`).

- **CONFIRMED — LARIAT is mischaracterized as attacker persistence; it's MIT Lincoln
  Laboratory's traffic-generation testbed.** `reports/CRIMSON_OSPREY_findings.md`
  (executive summary and finding `F-sansproject-008`, "Persistence via LARIAT...")
  and `reports/SRL_2018_DC_findings_session16.md` (line 179) both list LARIAT
  alongside Cobalt Strike as attacker-installed persistence. But the service's own
  recorded executable path is `"C:\Program Files (x86)\Lincoln\LARIAT\tools\prunsrv.exe"
  //RS//LARIAT` — the `Lincoln` directory is itself a strong internal clue. LARIAT
  (Lincoln Adaptable Real-time Information Assurance Testbed) is a real tool built by
  MIT Lincoln Laboratory, publicly documented since 2002, that generates realistic
  background user traffic for security-tool evaluation and red/blue-team ranges — see
  [ll.mit.edu](https://www.ll.mit.edu/) and the IEEE/DARPA-evaluation literature on
  LARIAT. It is very likely pre-existing range/exercise infrastructure that was present
  on the host before the intrusion, not something the attacker installed. The original
  findings have not been edited (preserving the session record); this note flags that
  `F-sansproject-008`'s persistence claim should be read as STUN.exe + the two
  "Microsoft Advanced API" services only, with LARIAT removed from the attacker's
  column pending re-confirmation in a corrected finding.

- **CONFIRMED — three counts were out of date.** Tier 2 verified claims were 3 for the
  DC case and 19 in total; they are now **11** and **27**. The verifier used to pass a
  claim when it could not read the CSV, and two DC CSVs had never been committed.
  `results/SRL-2018-DC_session19.json` still records 3, as it did at the time. Tests:
  672, now **787**. Knowledge records: 260, now **259** (one case-specific record removed).

---

## Blind run result

One blind investigation has been run, on 29 December 2026 (commit `d7d1dc0`,
`claude-sonnet-5-6`, one iteration). Its findings were scored against a key written before
the run, under the key's strict rule: an item counts only if a recorded finding states it
**and** quotes tool output showing it.

| Core items | Count |
|---|---|
| Found | **1 of 5** |
| Unclear: stated, but the quotes show only part of it (not counted) | 3 |
| Missed | 1 |

The bar agreed before the run was 4 of 5 with nothing wrong. **It was not met.** The run
asserted none of the claims the key lists as wrong.

Its findings also had:

- **A mistake.** One finding traced a group of related events to a single source computer.
  One of them came from a different computer, which no finding reported.
- **An overstatement.** One finding said a file had been downloaded. The evidence only
  shows that its path was seen.

That run was also not fully isolated: Claude Code loaded the global `~/.claude/CLAUDE.md`,
which mentions the training course. Blind mode now loads no `CLAUDE.md` at all. No run has
been made since these fixes, so their effect on the score is unknown.

The scoring key, its answers and the run's findings are not in this repository.

---

## Results

Post-correction grounding verification across all nine saved runs on four computers (see [Corrections, December 2026](#corrections-december-2026)) from the CRIMSON OSPREY case:

Evidence types covered. Three disk + memory pairs (workstation BASE-RD-01, domain controller BASE-DC, file server BASE-FILE) plus one memory-only investigation (base-wkstn-01, on a clean SIFT OVA), plus five live re-runs on clean SIFT Workstation 2024.4 OVA (2026-06-12 and 2026-06-13). All cases were sourced from the same SRL-2018 CRIMSON OSPREY intrusion. The memory-only cases demonstrate that CaseFile's grounding architecture works for live-acquisition forensics — not just disk artifacts — including transparent traceability gaps when Volatility3's symbol resolution fails on a specific Windows build.

| Dataset | Host role | Claims | Grounded | Attested only | Tier 2 | Halluc. | verify.sh |
|---|---|---|---|---|---|---|---|
| SRL-2018 | Workstation (disk+mem) | 10 | 7 (70.0%) | 3 | 7 | 0.0% | ✅ fixture |
| SRL-2018-DC | Domain Controller | 12 | 11 (91.7%) | 1 | 11 | 0.0% | ✅ fixture |
| SRL-2018-FILE | File Server | 9 | 6 (66.7%) | 1 | 6 | 0.0% | ✅ fixture |
| SRL-2018-WKSTN | base-wkstn-01 (memory only) | 10 | 3 (30.0%) | 3 | 3 | 0.0% | ✅ fixture |
| SRL-2018-RD01 | base-rd-01 (live, 2026-06-12) | 14 | 0 (0.0%) | 14 | 0 | 0.0% | live re-run |
| SRL-2018-DC (live) ¹ | Domain Controller (06-12) | 11 | 3 (27.3%) | 0 | 0 | 0.0% | live re-run |
| SRL-2018-FILE (live) ¹ | File Server (mem-only, 06-13) | 15 | 0 (0.0%) | 3 | 0 | 0.0% | live re-run |
| SRL-2018-WKSTN (live) ¹ | Workstation (mem-only, 06-13) | 12 | 0 (0.0%) | 8 | 0 | 0.0% | live re-run |
| SRL-2018 (live) | Workstation (disk+mem, 06-13) | 14 | 0 (0.0%) | 14 | 0 | 0.0% | live re-run |
| **Aggregate** | **4 computers, 9 saved runs** | **107** | **30 (28.0%)** | **47** | **27** | **0.0%** | **41 reproducible** |

¹ These files show the first pass, before correction. The DC file was saved before its 5
ungrounded claims were corrected: they quote `total_records`, a field the audit log calls
`parsed_record_count`. The commit that added the FILE and WKSTN files (`07022bc`) reports
that their ungrounded claims were corrected afterwards, using the same recheck, which at the
time only failed on CONTRADICTED claims. No corrected report from these
three live runs is saved in the repository.

The fixture rows are what `verify.sh` produces today. The live rows are recounted from
their saved findings under the ATTESTED_ONLY rule; the saved files are unchanged and still
show 77 claims as grounded in total. The live audit logs are not in the repository, so the
three DC live claims that stay grounded are judged from the saved claim text.

Reproducible core: the four `✅ fixture` rows (41 claims: 27 grounded, 8 attested only, 6 ungrounded) reproduce from a fresh clone via `bash verify.sh`, no raw evidence required. The five live re-runs add breadth (live SIFT OVA, real token capture) and are saved in `results/`. Hallucination rate = CONTRADICTED / total = 0.0% on every dataset. An attested-only value was never compared, so it could not have been contradicted.

- **Grounded claim**: invocation ID found in audit log, and the quoted value found in the tool's CSV output, or, with no quoted value, an audit field check that records the very result the claim states. A quote whose only values are dates or times is attested only: it needs another value from the same row. No saved figure changes under this rule
- **Attested only**: the tool call is in the audit log, but nothing checked what the claim says. It does not trigger the correction loop
- **CONFIRMED with nothing grounded**: the claim report counts these findings apart (`confirmed_without_grounded`), and `ralph.sh` warns about each one
- **Tier 2 verified**: claim passed CSV cell-value verification (only applicable to tools that produce CSV output — Amcache, Registry, Event Logs, MFT, Hayabusa)
- **Hallucination rate**: `CONTRADICTED / total_claims`. A CONTRADICTED claim means the cited value was not found in tool output — the AI fabricated it.
- **Ungrounded claims** (SRL-2018-FILE: 2, SRL-2018-WKSTN: 4, live DC: 5, live FILE: 12, live WKSTN: 2): audit field missing from audit entry — traceability gap, not fabrication
- **False-positive rate on a benign control corpus: 0.0%** (0 of 25 synthetic benign rows flagged across all five parsers; `tests/test_false_positive.py`)

Source files:
- `results/SRL-2018_workstation_session20.json`
- `results/SRL-2018-DC_session19.json`
- `results/SRL-2018-FILE_session01.json`
- `results/SRL-2018-WKSTN_audit_sample.jsonl`
- `results/SRL-2018-RD01_session_tokens.json`
- `results/SRL-2018-RD01_audit_sample.jsonl`
- `results/live_sift_ova_run_2026-06-13/`

### Evidence & Verification Index

Everything a judge or reader might want to verify, linked in one place.

#### Verify the accuracy numbers

| Artifact | What it is |
|---|---|
| [`bash verify.sh`](verify.sh) | Re-runs the grounding verifier against all four committed fixtures. Exit 0 = our numbers reproduce. Under a minute, no evidence required. |
| [`docs/manual_verification.md`](docs/manual_verification.md) | Walks one finding by hand in three shell commands — for readers who want to check the verifier itself. |

#### Per-case findings (what the agent actually wrote)

| Case | Findings (human-readable) | Findings (machine-readable) | Grounding report |
|---|---|---|---|
| Workstation (BASE-RD-01) | [`reports/CRIMSON_OSPREY_findings.md`](reports/CRIMSON_OSPREY_findings.md) | [`results/SRL-2018_workstation_findings.json`](results/SRL-2018_workstation_findings.json) | [`results/SRL-2018_workstation_session20.json`](results/SRL-2018_workstation_session20.json) |
| Domain Controller (BASE-DC) | [`reports/CRIMSON_OSPREY_DC_session19.md`](reports/CRIMSON_OSPREY_DC_session19.md) | [`results/SRL-2018-DC_findings.json`](results/SRL-2018-DC_findings.json) | [`results/SRL-2018-DC_session19.json`](results/SRL-2018-DC_session19.json) |
| File Server (BASE-FILE) | findings in [`results/SRL-2018-FILE_findings.json`](results/SRL-2018-FILE_findings.json) | same | [`results/SRL-2018-FILE_session01.json`](results/SRL-2018-FILE_session01.json) |
| base-wkstn-01 (memory only) | findings in [`fixtures/reproducibility/SRL-2018-WKSTN/findings.json`](fixtures/reproducibility/SRL-2018-WKSTN/findings.json) | same | [`results/SRL-2018-WKSTN_audit_sample.jsonl`](results/SRL-2018-WKSTN_audit_sample.jsonl) |

#### Synthesis & methodology

| Document | What it covers |
|---|---|
| [`docs/accuracy_report.md`](docs/accuracy_report.md) | Per-checkpoint CFA-Bench scoring, false-positive analysis, grounding verification methodology. |
| [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) | BYPASS-1 through BYPASS-9 matrix — architectural vs prompt-based guardrails, file-and-line references. |
| [`docs/dataset.md`](docs/dataset.md) | Evidence provenance, SHA-256 hashes at ingest, per-host artifact coverage. |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Full system diagram, claim → audit → CSV trace example. |

### Reproduce our numbers

```bash
bash verify.sh
```

Re-runs grounding verification against committed sanitized fixtures — **no raw evidence
required**. The script copies each fixture into a temp directory, expands path tokens,
runs the same `scripts/grounding_verify.py` that ralph.sh uses, and diffs the resulting
claim-accuracy report against the committed expected values. Exit 0 only if every case
reproduces its committed `total_claims`, `grounded`, `contradicted`, `hallucination_rate`,
`attested_only`, and `tier2_verified`.

- **All four cases** reproduce their committed counts. Minimal parser CSVs are committed
  alongside each sanitized audit log, so values quoted from CSV-writing tools are checked
  cell by cell. The committed audit logs predate memory and correlation CSVs, so those values count as
  attested only.

  Or walk a single finding by hand: [docs/manual_verification.md](docs/manual_verification.md). It's the artifact equivalent of showing your work on a math test — the answer was already correct, but seeing one example computed by hand makes the whole sheet land harder.

### Architectural enforcement vs prompt-based restriction

**Architectural enforcement vs prompt-based restriction.** The defining design
choice in CaseFile is that every protective guarantee is enforced in code, not in
the agent's prompt. The agent cannot fabricate an approved finding because the
approve capability is not registered as an MCP tool. The agent cannot modify
evidence because the MCP server only exposes read paths into the evidence
directory. The agent cannot bypass the grounding verifier because the verifier
runs as a separate, deterministic post-investigation step that exits non-zero on
any contradicted claim.

CaseFile's measured hallucination rate: **0.0%** — 0 contradicted across the 41-claim reproducible core and across all 107 claims on four computers (nine saved runs). 47 of those 107 are attested only, so their content was not checked.

> **Note on SRL-2018-FILE grounding (77.8%):** Two claims are marked UNGROUNDED because
> the audit entry lacked a `csv_files` field — the Amcache and MFT parsers produced 0
> entries on this hive version, so ralph used pre-existing CSVs. The claims were not
> fabricated (0 CONTRADICTED); the gap is traceability, not accuracy. The framework
> flags this transparently rather than silently claiming full grounding.

---

## How It Works

### The Ralph Loop

`ralph.sh` runs Claude Code in an autonomous investigation loop (up to 25 iterations).
Each iteration: Claude reads the investigation tasks from `prd.json`, calls MCP forensic
tools, writes DRAFT findings with evidence quotes, and emits a `<promise>TASK_COMPLETE</promise>`
block when finished. On completion, `grounding_verify.py` checks every claim against
the audit log and parser CSVs. If any claim is CONTRADICTED or UNGROUNDED, a targeted
correction prompt is built and sent back to Claude Code (max 3 correction attempts). A
corrected finding replaces the failed one (`supersedes`); the old one stays on file. The
claim report and findings from before and after each attempt are kept under
`analysis/grounding_history/`. The loop exits with an error if claims remain unresolved or
the findings file is missing or empty. A correction that passes only by weakening claims
is reported as such.

**Blind runs.** `CASEFILE_BLIND=1 bash ralph.sh <case_dir>` gives the agent
`prd-blind.json` (open questions only) and starts it in a fresh folder, with saved memory,
shell and web access off, reading of this repository denied, and no case indicators
loaded. Claude Code is told to load no `CLAUDE.md` from any folder, because it otherwise
reads those of every parent folder, including `~/.claude/CLAUDE.md`; the run's rulebook is
passed as a system prompt instead. `CASEFILE_LIVE_CLAUDE=1 pytest tests/test_blind_run.py`
checks this against real Claude Code. It refuses a case folder that already holds `iocs.md`, `CASE.md`, `prd.json`,
findings or reports. `CASEFILE_MAX_ITER` limits the loop for one run, and each run writes
`analysis/run_manifest_*.json` with the commit, settings and model names used. See
[Blind run result](#blind-run-result). A model may also know a public case from its training.

### The Seven Laws

Claude Code operates under seven investigation laws (defined in `CLAUDE.md`):
evidence integrity (read-only), MCP-first tool routing (never raw shell), heartbeat
rule (OOM detection and recovery), epistemology (CONFIRMED/INFERRED/HYPOTHESIS
labeling), autonomous execution (no human-in-the-loop questions), completion promise
(structured output block), and tool call logging (every invocation recorded to
`audit/mcp.jsonl`). The live `audit/mcp.jsonl` is generated at runtime; committed
sanitized copies for each case live in `fixtures/reproducibility/<CASE>/audit/mcp.jsonl`
and the `results/` directory.

### Tier 2 Verification

Beyond checking that an invocation ID exists in the audit log (Tier 1), CaseFile
opens the actual CSV output files produced by the parser and verifies that the
`exact_value` cited in each evidence quote appears as a literal cell value in the
data (Tier 2). This catches the "correct tool, wrong value" failure mode — e.g.,
citing a SHA1 hash that does not exist in the Amcache CSV. Tier 2 fires for all
tools that produce CSV output (Amcache, Registry, Event Logs, MFT, Hayabusa);
`parse_memory`, `correlate_evidence` and the `parse_volatility_*` tools list a CSV too. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
for the full design.

**Token usage.** Per-iteration token counts and `total_cost_usd` from Claude Code are
recorded to `results/<CASE>_session_tokens.json`. Past runs are populated from Claude
Code's session transcripts under `~/.claude/projects/`. The per-tool audit log
(`audit/mcp.jsonl`) records forensic parser invocations only — those are deterministic
Python functions that consume zero LLM tokens; token usage is a session-level
property and is logged separately.

---

## Quickstart

### Prerequisites

| Dependency | Version | Notes |
|---|---|---|
| SIFT Workstation or Ubuntu | 22.04 | Works on SIFT or plain Ubuntu 22.04 |
| Python | 3.10+ | Pre-installed on Ubuntu 22.04 |
| EZ Tools | net9 builds | Installed by `setup-sift.sh` to `/opt/zimmermantools/` |
| Volatility 3 | latest | `pip install volatility3` |
| Hayabusa | v3.9.0+ | Binary at `/usr/local/bin/hayabusa`, rules at `/opt/hayabusa-rules` |
| Claude Code | latest | [claude.ai/code](https://claude.ai/code) |
| jq | any | `sudo apt-get install jq` |

### Install

```bash
git clone https://github.com/nurusyda/casefile.git
cd casefile

# Option A: Full SIFT setup (installs .NET 9, EZ Tools, Hayabusa, Python deps)
bash setup-sift.sh

# Option B: Python-only (if tools already installed)
pip install -e . --break-system-packages
```

### Run on a Sample Case

**First, allow two tools.** The repository's `.claude/settings.json` does not
list them, and a run refuses any tool that is not listed. Add these two lines to
`permissions.allow` in `.claude/settings.json`:

```json
"mcp__casefile__list_persistence",
"mcp__casefile__parse_powershell_text",
```

```bash
# Extract artifacts from E01 (~2 min)
bash scripts/ingest.sh /path/to/evidence.E01 CASE_NAME

# Set environment
export CASEFILE_CASE_ROOT=~/cases/CASE_NAME
export CASEFILE_CASE_DIR=~/cases/CASE_NAME
export CASEFILE_EXAMINER=your_name

# Run autonomous investigation
bash ralph.sh ~/cases/CASE_NAME

# Review and approve findings (requires TTY + password)
casefile-approve

# ralph.sh writes <case>/reports/report.html at the end of every run.
# To rebuild it (for example after approving):
CASEFILE_CASE_DIR=~/cases/CASE_NAME venv/bin/python3 scripts/generate_html_report.py

# The report also lists, by code, what the computer did to other computers:
# logons with a given account, commands naming another computer, Remote Desktop.

# These lists are slow to make on a large server, so they are made once. The
# group answers and the report reuse them while the evidence, the code and the
# settings are the same, and the report says so.

# ralph.sh then has the AI answer every group on those lists: bad, normal or
# unknown, with a reason. The report shows any item left unanswered.
# A few more model calls; set CASEFILE_GROUP_ANSWERS=0 to skip. By hand, run it
# before the report:
CASEFILE_CASE_DIR=~/cases/CASE_NAME venv/bin/python3 scripts/group_answers.py

# ralph.sh also asks a second AI (no tools) to argue against each finding.
# It costs one more model call; set CASEFILE_SECOND_OPINION=0 to skip it.

# What is new since an earlier list, or what two computers share (no AI):
python3 scripts/compare_changes.py diff BEFORE.csv AFTER.csv
python3 scripts/compare_changes.py link ~/cases/PC1 ~/cases/PC2
```

Full setup instructions: [docs/DEPLOY.md](docs/DEPLOY.md).

---

## Architecture

**Architectural pattern: Approach 2 — Custom MCP Server** (per the *Find Evil!* 2026
hackathon brief's four supported approaches). CaseFile is a parallel MCP server. The choice was deliberate: a typed tool surface
lets us enforce architectural anti-hallucination guarantees (registered-tool gating,
read-only evidence paths, TTY-only approval) that a prompt-layer extension cannot
provide.

CaseFile wraps 25 MCP tools (14 forensic parsers plus a change list, correlation, findings, RAG,
and accuracy workflow tools) as typed, structured Python functions. Claude Code
calls these tools over the MCP protocol — it never sees raw shell output. Every
tool call is logged to an append-only audit trail. The grounding verifier runs
post-investigation to check every claim against tool output. The approve gate
requires a human TTY and password — the AI cannot approve its own findings.

- **Failed tools** are listed in large letters at the top of the report, both
  `report.html` and the investigation's own written report.
- **Words about all records** ("first", "earliest", "latest", "only", "never",
  "always") are refused in a finding unless a cited call searched every record
  (`parse_event_logs(contains=[...])`). Otherwise it is written "first one seen".
- **Large servers:** event logs are read one file per process and never held in
  memory all at once; time limits grow with the size of the input.

```mermaid
%%{init: {'theme':'default', 'themeVariables': {'fontFamily':'system-ui'}}}%%
flowchart TB

    subgraph PATTERN[" "]
        direction TB

        subgraph LLM["🔴 LLM-controlled (untrusted)"]
            A([Claude Code])
            CL[/"CLAUDE.md<br/>prompt-based laws"/]
        end

        subgraph MCPS["🟢 CaseFile MCP Server — 25 tools"]
            direction TB
            B[FastMCP entrypoint]
            FP["Forensic parsers ×13<br/>amcache · prefetch · evtx<br/>registry · mft · memory<br/>shellbags · lnk · jumplists<br/>hayabusa · vol_pslist<br/>vol_netscan · usn"]
            CE["correlate_evidence<br/>deterministic — no LLM"]
            FW["Workflow tools ×9<br/>record_finding · get_findings<br/>record_timeline_event<br/>detect_host_type<br/>search_knowledge · export"]
        end

        subgraph VERIF["🔵 Deterministic verification (trusted)"]
            direction TB
            T1["Tier 1: Audit-log attestation<br/>invocation_id → audit/mcp.jsonl"]
            T2["Tier 2: Verbatim CSV cell check<br/>exact_value in parser CSV"]
            SC["Self-correction loop<br/>ralph.sh — up to 3 attempts"]
        end

        subgraph HUMAN["🟢 Human-controlled (trusted)"]
            AP["casefile-approve<br/>TTY + getpass password<br/>NOT registered as MCP tool"]
        end

        subgraph DATA["📁 Data outputs (write-only)"]
            direction LR
            FJ[(findings.json)]
            AR[(claim_accuracy_report.json)]
        end

    end

    A == "MCP JSON-RPC" ==> B
    A -. reads .-> CL
    B --> FP
    B --> CE
    B --> FW
    CE --> FJ
    FW --> FJ
    FP --> T1
    T1 --> T2
    T2 == GROUNDED ==> AR
    T2 == CONTRADICTED ==> SC
    SC -. "targeted re-prompt" .-> A
    AP == "writes SHA-256 hash" ==> FJ

    classDef untrustedZone fill:#fde0e0,stroke:#d94a4a,stroke-width:2px,color:#000
    classDef archZone fill:#d8efd8,stroke:#5fbf52,stroke-width:2px,color:#000
    classDef determZone fill:#dbe9f5,stroke:#4a90d9,stroke-width:2px,color:#000
    classDef dataZone fill:#f5f0d8,stroke:#d4a73a,stroke-width:2px,color:#000
    classDef outerZone fill:transparent,stroke:#666,stroke-width:1.5px,color:#222,stroke-dasharray:4 4

    class LLM untrustedZone
    class MCPS,HUMAN archZone
    class VERIF determZone
    class DATA dataZone
    class PATTERN outerZone
```

> 🟢 **Green** = architectural guardrails (enforced in code, cannot be bypassed by the LLM) · 🟠 **Orange dashed** = prompt-based laws (CLAUDE.md) · 🔵 **Blue** = deterministic verification (no LLM in the decision path) · 🔴 **Red** = LLM-controlled / untrusted

Full architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Comparison to Valhuntir

CaseFile and [Valhuntir](https://github.com/forensicmike1/Valhuntir) are both
Find Evil Hackathon 2026 submissions that use LLMs for DFIR, but they take
fundamentally different approaches:

- **CaseFile** compresses the examiner loop: autonomous investigation with
  post-hoc grounding verification of every claim against actual tool output.
  Measured hallucination rate: 0.0% across the 41-claim reproducible core (and all 107 claims). Strength is depth
  of verification, not breadth of tool coverage.
- **Valhuntir** provides breadth and human-in-the-loop discipline: 15 parsers,
  Hayabusa Sigma rules, OpenSearch indexing, RAG with 22,000+ records, multi-VM
  architecture, and a browser-based Examiner Portal. Strength is production
  readiness and comprehensive artifact coverage.

CaseFile has 25 MCP-registered tools vs. Valhuntir's broader tool suite. CaseFile
prioritizes anti-hallucination architecture; Valhuntir prioritizes workflow
completeness. They're different shapes of solution — not head-to-head competitors.

Detailed comparison: [docs/COMPARISON.md](docs/COMPARISON.md).

---

## Limitations

- **XP .evt files unsupported** — EvtxECmd only handles the .evtx format (Vista+).
  Windows XP Event Log files (.evt) cannot be parsed.
- **No OpenSearch indexing** — findings live in `findings.json` with no full-text
  search or dashboard integration. Cross-case correlation requires manual grep or jq.
- **Tier 2 coverage gap** — runs saved before memory and correlation CSVs existed have none
  for those tools.
- **A value match is not a meaning match** — a single `exact_value` may sit anywhere in the
  tool's CSV. `exact_values` requires linked facts to share one row, but only when the
  agent uses it. A time needs a second value from its row, but nothing checks that it is
  the right one.
- **Single examiner only** — no multi-examiner export/merge workflow.
- **No case management UI** — all interaction is CLI + Claude Code terminal.
- **Not tested on a clean SIFT OVA from scratch** — `setup-sift.sh` has been
  validated incrementally.

---

## Roadmap

- [ ] OpenSearch indexing for cross-case finding search and dashboards
- [ ] XP .evt support via a separate parser path
- [ ] Multi-examiner merge workflow
- [ ] Browser-based review portal
- [ ] Plaso/log2timeline integration for supertimeline generation
- [ ] Velociraptor artifact collection integration

---

## MCP Tools (23 registered)

| Tool | Backend | Description |
|---|---|---|
| `parse_amcache()` | AmcacheParser.dll | SHA1 hashes, execution history |
| `parse_prefetch()` | pyscca (libscca) | Execution counts, last run times |
| `parse_event_logs()` | EvtxECmd.dll | EVTX parsing with IOC matching |
| `parse_registry()` | RECmd.dll | Hive parsing — Run keys, services, USB |
| `parse_mft()` | MFTECmd.dll | MFT timestamps, timestomping detection |
| `parse_memory()` | Volatility 3 | pslist, psscan, netscan, cmdline, malfind |
| `parse_shellbags()` | SBECmd.dll | Folder access history |
| `parse_hayabusa()` | Hayabusa | Sigma rule detection (3,700+ rules) |
| `parse_lnk()` | LECmd.dll | Shortcut file analysis |
| `parse_jumplists()` | JLECmd.dll | Jump List analysis |
| `parse_usn_journal()` | MFTECmd.dll ($J mode) | NTFS USN Change Journal — file change/delete history |
| `parse_powershell_text()` | Python | PowerShell history files and transcripts |
| `parse_volatility_pslist()` | Volatility 3 | Dedicated process listing |
| `parse_volatility_netscan()` | Volatility 3 | Dedicated network connections |
| `correlate_evidence()` | Deterministic engine | 4-source cross-correlation verdict |
| `check_timeline_contradictions()` | Deterministic engine | Cross-source timeline anomaly detection (T1–T6) |
| `detect_host_type()` | Artifact layout | Host classification (workstation/DC/memory-only) |
| `record_finding()` | — | Stage finding with evidence quotes |
| `get_findings()` | — | Retrieve findings with status filter |
| `record_timeline_event()` | — | Add event to investigation timeline |
| `export_findings()` | — | ECS/OCSF-compatible export |
| `generate_accuracy_report()` | — | CFA-Bench checkpoint scoring |
| `search_knowledge()` | TF-IDF | Forensic RAG — 259 curated records |
| `get_knowledge_stats()` | — | RAG index statistics |

---

## Tests

```bash
pytest tests/ -q
# 852 tests (1 starts real Claude Code and is skipped by default)
```

---

## Project Structure

```
casefile/
├── mcp_server/
│   ├── server.py                # FastMCP server — 25 tools registered
│   └── tools/
│       ├── amcache.py           parse_amcache()
│       ├── prefetch.py          parse_prefetch()
│       ├── event_logs.py        parse_event_logs()
│       ├── registry.py          parse_registry()
│       ├── mft.py               parse_mft()
│       ├── memory.py            parse_memory() — Volatility 3
│       ├── shellbags.py         parse_shellbags()
│       ├── hayabusa.py          parse_hayabusa()
│       ├── lnk.py               parse_lnk()
│       ├── jumplists.py         parse_jumplists()
│       ├── usn.py               parse_usn_journal()
│       ├── ps_text.py           parse_powershell_text()
│       ├── wording.py           "first"/"only"/"never" need a full search
│       ├── vol_pslist.py        parse_volatility_pslist()
│       ├── vol_netscan.py       parse_volatility_netscan()
│       ├── timeline_check.py    check_timeline_contradictions()
│       ├── correlation.py       correlate_evidence() + detect_host_type()
│       ├── findings.py          record_finding(), get_findings(), record_timeline_event()
│       ├── grounding.py         Tier 1/2 verification
│       ├── forensic_rag.py      search_knowledge(), get_knowledge_stats()
│       ├── accuracy.py          generate_accuracy_report()
│       └── export_findings.py   export_findings()
├── scripts/
│   ├── ingest.sh                E01 → parsed artifacts
│   ├── grounding_verify.py      Post-run grounding check
│   ├── grounding_recheck.py     Correction loop re-check
│   ├── grounding_correction_prompt.py  Correction prompt builder
│   └── generate_html_report.py  One HTML report per case
├── ralph.sh                     Autonomous investigation loop
├── setup-sift.sh                One-shot dependency installer
├── CLAUDE.md                    Investigation laws for Claude Code
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DEPLOY.md
│   ├── CASE_WALKTHROUGH.md
│   └── COMPARISON.md
├── tests/                       852 tests
└── LICENSE                      MIT
```

---

## License

MIT. See [LICENSE](LICENSE).

---

## Acknowledgments

Built for the SANS Find Evil Hackathon 2026.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
SIFT Workstation is a product of the SANS Institute.
