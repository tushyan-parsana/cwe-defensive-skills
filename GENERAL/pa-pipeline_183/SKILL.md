---
name: pa-pipeline
description: Full pentest pipeline orchestrator
category: orchestration
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user asks to run the complete pipeline: scope → recon → fingerprint → hunt → verify → report"
  - "a new engagement needs to be driven end-to-end from an empty workspace"
  - "an existing engagement is partially complete and needs to be resumed to a reportable state"
requires:
  - "an active engagement recorded in `.active` (one engagement name per run)"
  - "`engagements/<name>/scope.txt` with at least one in-scope host"
  - "`engagements/<name>/recon/<host>.surface.md` for every in-scope host"
  - "`engagements/<name>/plan/coverage-matrix.csv` with every skill × host row answered"
  - "`.claude/skills/bh-hunt-*` skills present on disk"
  - "the target reachable from the engagement egress"
skip_if:
  - "no `engagements/` workspace exists at all (run scripts/new-engagement.sh first)"
  - "no active engagement and the user did not supply a target"
  - "scope.txt present but empty after comments"
  - "every applicable matrix row already has status tested|not-vulnerable|finding"
related_skills:
  - "pa-fullscan: coverage-driven sibling orchestrator (waves + matrix exhaustion contract)"
  - "pa-hunt: single-class manual hunting, used when the pipeline stalls on one bug class"
  - "bh-hunt-dispatch: fingerprints the stack and selects the applicable hunter set (node 3)"
  - "pa-report: consumes VERIFIED findings exposed by node 8"
  - "validator: adversarial review applied per finding between nodes 6 and 7"

## GRAPH

contract:
  - "This skill never attacks. Node `run:` blocks are bookkeeping only: existence gates, matrix queries, dispatch-list computation, evidence aggregation. Every probe — every byte sent at the target — is owned by a dispatched `bh-hunt-*` skill, which carries its own payloads and its own validation section."
  - "Real tooling only: shell builtins plus `cat`, `ls`, `grep`, `awk`, `jq`, and `curl`/`httpx` for liveness checks. No invented helper scripts are invoked."
  - "One dispatch = one skill = one matrix row. A dispatched skill writes its own evidence; the pipeline records only the row status and the finding pointer."
  - "Never dispatch against an unmapped endpoint. `recon/<host>.surface.md` is the allowlist."
  - "State lives on disk, never in context. Each node re-reads `.active`, `scope.txt`, `plan/coverage-matrix.csv`, and `findings/*.md`."
  - "Findings start UNVERIFIED. Only `finding-verifier` promotes a lead to `VERIFIED` or demotes it to `REJECTED`. The report is built from VERIFIED only."

### 1. VALIDATE_ENGAGEMENT
type: gate
action: Check engagement exists and scope is set
run: |
  ENG=$(cat .active 2>/dev/null)
  [ -f "engagements/$ENG/scope.txt" ] && echo PASS || echo FAIL
pass: engagement ready → 2
fail: no engagement → SKIP

note: |
  `cat .active` yields the directory name under `engagements/`. The gate only asserts the
  folder and its `scope.txt` exist; node 2 asserts real content. If `.active` is missing or
  the folder has no scope file, the pipeline stops and reports which command was expected
  (`scripts/new-engagement.sh <name>`, then fill `scope.txt`). Do not create the workspace
  implicitly — an engagement without an authored scope is an unauthorized engagement.

### 2. RECON_SURFACE
type: gate
action: Verify recon surface files exist for all in-scope hosts
run: |
  ENG=$(cat .active)
  ls engagements/$ENG/recon/*.surface.md 2>/dev/null | wc -l
pass: surfaces exist → 3
fail: no recon → SKIP (run scripts/recon.sh first)

note: |
  A surface file is the per-host map of live endpoints and parameters produced by recon. The
  count must be ≥ the number of host lines in `scope.txt` (comments and blank lines excluded):

  ```
  ENG=$(cat .active)
  HOSTS=$(grep -vcE '^\s*(#|$)' engagements/$ENG/scope.txt)
  SURFACES=$(ls engagements/$ENG/recon/*.surface.md 2>/dev/null | wc -l)
  [ "$SURFACES" -ge "$HOSTS" ] && echo PASS || echo FAIL
  ```

  Recon is a separate, non-attacking phase (`scripts/recon.sh <host>`). If it has not run,
  the correct outcome is SKIP with the reason "no recon surface", never an improvised probe.
  A surface file for a host that is not in `scope.txt` is ignored, not tested.

### 3. FINGERPRINT
type: dispatch
skill: bh-hunt-dispatch
args: --target $TARGET
on_complete: → 4
on_fail: → 4

note: |
  `bh-hunt-dispatch` reads the surface files, fingerprints the stack (server, framework,
  language, auth model, API style, exposed docs), and returns the ranked set of applicable
  `bh-hunt-*` skills. Its output is advisory input to node 4 — it never attacks, and its
  failure is non-fatal: the pipeline continues with whatever the coverage matrix already says.
  If it fails, record `fingerprint: unavailable` in the run notes so the report explains why
  the applicable set was not machine-derived.

### 4. MATRIX_GATE
type: gate
action: Check coverage matrix is filled
run: |
  ENG=$(cat .active); grep -c 'applicable' engagements/$ENG/plan/coverage-matrix.csv 2>/dev/null
pass: matrix filled → 5
fail: matrix empty → SKIP

note: |
  `scripts/matrix.sh` writes one row per skill per in-scope host. "Filled" means every row
  carries both `applicable` and `reason`; a header-only file or a file with blank `reason`
  cells is not filled and the pipeline stops so the operator authors it. Count real decisions,
  not the header:

  ```
  ENG=$(cat .active)
  TOTAL=$(grep -vcE '^\s*(#|$)' engagements/$ENG/plan/coverage-matrix.csv)
  DECIDED=$(awk -F, 'NR>1 && $NF!="" && $0 !~ /^\s*#/' \
    engagements/$ENG/plan/coverage-matrix.csv | grep -c 'yes\|no')
  [ "$DECIDED" -ge "$TOTAL" ] && echo PASS || echo "FAIL $DECIDED/$TOTAL"
  ```

  Column order may vary between engagements; adapt the awk field index to the actual header
  rather than assuming position N.

### 5. HUNT_LOOP
type: loop
over: skills from coverage matrix where applicable=yes
body: |
  For each applicable skill, dispatch it against the target endpoints from the recon surface
until: all applicable skills executed
→ 6

note: |
  Each iteration is one `bh-hunt-*` dispatch, run against only the endpoints that skill's
  row names in the surface file. The loop is bounded by `pipeline_config.max_parallel_skills`
  concurrent dispatches (default 4) — parallel only when the skills do not share state on the
  same endpoint (avoid two writers racing the same session).

  Termination per iteration:
  - `finding` → append the finding file to `engagements/<ENG>/findings/`, mark the row
    `finding`, move on.
  - `not-vulnerable` → mark the row, move on.
  - `blocked` (WAF/429/503/egress) → record the status and reason; if
    `skip_if_waf_blocked` is set, mark `not-tested:blocked` and continue rather than looping.
  - `error` → retry at most `verify_max_cycles` times, then leave the row
    `not-tested:error` with the reason; never fabricate a result.

  The loop exits when every `applicable=yes` row has a terminal status. It does not loop
  forever on a single defended row — a stuck row is recorded and surfaced in the report.

### 6. AGGREGATE_FINDINGS
type: aggregate
action: Collect all findings from hunt loop
from: 5
→ 7

note: |
  Sum the finding files produced by node 5 into one deduplicated list. A finding emitted by
  two skills (the same object-ID read reachable via both `bh-hunt-idor` and
  `bh-hunt-spa-api`) is one entry with both witnesses attached, not two.

  ```
  ENG=$(cat .active)
  ls engagements/$ENG/findings/*.md 2>/dev/null
  grep -l 'status: UNVERIFIED\|status: VERIFIED\|status: REJECTED' \
    engagements/$ENG/findings/*.md 2>/dev/null
  ```

  Each aggregated entry must carry: skill that produced it, endpoint, parameter, evidence
  pointer, and current status. Entries missing evidence are carried to node 7 flagged
  `no-evidence` so the verifier can reject them with a recorded reason.

### 7. VERIFY_GATE
type: gate
action: Run finding-verifier on each finding
run: |
  ENG=$(cat .active); ls engagements/$ENG/findings/*.md 2>/dev/null | wc -l
pass: findings exist → 8
fail: no findings → NOT_VULNERABLE

note: |
  The read-only `finding-verifier` subagent reads each aggregated finding and sets
  `status: VERIFIED` or `status: REJECTED` with a reason. The pipeline does not verify
  inline — the verifier is independent of the skill that produced the lead.

  `pass` here means "findings exist to hand to the report builder", not "findings are
  confirmed". Node 8 filters to VERIFIED; a run where every finding is REJECTED ends at
  NOT_VULNERABLE with the rejection reasons preserved in the workspace.

### 8. REPORT_HANDOFF
type: act
action: Hand verified findings to report builder
run: |
  ENG=$(cat .active); echo "Pipeline complete. Verified findings:"; grep -l 'VERIFIED' engagements/$ENG/findings/*.md 2>/dev/null
→ WRITE_FINDING

note: |
  Hand off the VERIFIED set to `pa-report` / the report builder, one file per finding, with
  the evidence pointer intact. Do not summarise findings into prose here — that rewriting
  belongs to `bh-report-writing`, which owns the report body. Do not author a report from a
  REJECTED or UNVERIFIED finding under any circumstance.

## PAYLOADS

### pipeline_config
context: Pipeline execution parameters
values:
  - max_parallel_skills: 4
  - verify_max_cycles: 2
  - skip_if_waf_blocked: true

### skill_priority
context: Skill execution order by risk
values:
  - critical: bh-hunt-sqli, bh-hunt-rce, bh-hunt-auth-bypass, bh-hunt-ssrf
  - high: bh-hunt-idor, bh-hunt-xss, bh-hunt-csrf, bh-hunt-jwt-crypto
  - medium: bh-hunt-cors, bh-hunt-open-redirect, bh-hunt-session
  - low: bh-hunt-clickjacking, bh-hunt-host-header

## VALIDATION

1. Did every applicable skill from the matrix get dispatched?
2. Were all findings run through the finding-verifier?
3. Is there evidence captured for each verified finding?

## CHAINS

| From | Chain to | Impact |
|------|----------|--------|
| Auth bypass (bh-hunt-auth-bypass) | IDOR (bh-hunt-idor) | Unauth data access |
| SSRF (bh-hunt-ssrf) | Cloud misconfig (bh-hunt-cloud-misconfig) | Internal service access |
| XSS (bh-hunt-xss) | Session hijack (bh-hunt-session) | Account takeover |
| SQLi (bh-hunt-sqli) | RCE (bh-hunt-rce) | Full system compromise |

## REFERENCES

- OWASP Testing Guide v4.2
- Bug Bounty Bootcamp (Vickie Li)
- Real-World Bug Hunting (Peter Yaworski)
