---
name: remember
description: "Log a finding, dead end, or technique pattern to persistent engagement memory. Auto-fills from session context, then dispatches the owning bh-hunt-* skill when the entry is still an unproven lead. Usage: /remember"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /remember"
  - "a bh-hunt-* skill just returned a lead, a dead end, or a reusable technique"
  - "a platform triager answered and the lesson must survive the session"
requires:
  - "an active engagement resolvable via: find engagements -maxdepth 2 -name .active"
  - "engagements/<name>/evidence/ exists and is writable"
  - "for a finding record: evidence/<id>/req.txt + resp.txt already captured by scripts/capture.sh"
skip_if:
  - "no active engagement and the user did not name one"
  - "the same id already exists in evidence/_finding_bus.jsonl (dedup check in node 1)"
  - "the record would only restate recon output already present in recon/<host>.surface.md"
related_skills:
  bh-hunt-dispatch: "classifies the vuln class and picks the owning bh-hunt-* skill"
  bh-hunt-idor: "object-level authz leads"
  bh-hunt-ato: "leads that end in account takeover"
  bh-hunt-sqli: "injection leads"
  bh-hunt-ssrf: "server-side fetch leads"
  bh-hunt-xss: "script execution leads"
  bh-hunt-auth-bypass: "auth/authz bypass leads"
  bh-hunt-business-logic: "financial/flow-abuse leads"
  bh-hunt-cors: "cross-origin read leads"
  bh-hunt-csrf: "state-change leads"
  bh-hunt-file-upload: "upload leads"
  bh-hunt-graphql: "GraphQL leads"
  bh-hunt-jwt-crypto: "token-forgery leads"
  bh-hunt-oauth: "OAuth/OIDC leads"
  bh-hunt-saml: "SAML/SSO leads"
  bh-hunt-mfa-bypass: "second-factor leads"
  bh-hunt-session: "session-lifecycle leads"
  bh-hunt-subdomain: "takeover leads"
  bh-hunt-race-condition: "concurrency leads"
  bh-hunt-llm-ai: "LLM/prompt-injection leads"
  pa-brain: "reads the same brain state this skill writes"
  pa-learn: "turns a platform response into a rule this skill stores"
  pa-triage: "consumes the UNVERIFIED queue this skill appends"

## CONTEXT

- `/remember` is a MEMORY WRITER, not a verifier. It never sets `status: VERIFIED`.
  Only the read-only `finding-verifier` subagent promotes or rejects a finding.
- Unproven leads are not findings. They are dispatched to the owning `bh-hunt-*` skill
  and only enter `_finding_bus.jsonl` after node 6 proves evidence exists on disk.
- State lives on disk under `engagements/<name>/`, never in conversation memory.
  A cold agent must be able to resume from `MEMORY.md` + the three JSONL ledgers alone.
- During an engagement, out-of-repo writes are blocked. The technique ledger therefore
  lives in-repo at `engagements/<name>/evidence/_techniques.jsonl`.
- `jq` is the writer for every ledger; `awk`/`sed`/`grep` handle the matrix and lookups.
  Nothing here depends on a helper script outside `scripts/` or the standard Kali toolset.

## GRAPH

### 1. RESOLVE_ENGAGEMENT
type: act
action: "Locate the active engagement and dedup the requested record id"
run: |
  ENG=$(find engagements -maxdepth 2 -name .active -printf '%h\n' 2>/dev/null | head -1)
  [ -z "$ENG" ] && { echo "no active engagement — name one explicitly" >&2; exit 2; }
  echo "ENG=$ENG phase=$(cat "$ENG/.phase" 2>/dev/null)"
  # Dedup guard before any append (skip_if condition)
  if [ -n "${FINDING_ID:-}" ] && \
     jq -e --arg id "$FINDING_ID" 'select(.id==$id)' "$ENG/evidence/_finding_bus.jsonl" >/dev/null 2>&1; then
    echo "DUP: $FINDING_ID already recorded"; exit 3
  fi
pass: "ENG resolved and id is new" → 2. AUTO_DETECT
fail: "no engagement, or duplicate id" → 13. REPORT
note: "Never guess the engagement from cwd — the .active marker is authoritative"

### 2. AUTO_DETECT
type: act
action: "Read current session context from disk — target, endpoint, class, latest evidence"
run: |
  # Last recorded items
  tail -n 5 "$ENG/evidence/_finding_bus.jsonl" 2>/dev/null
  tail -n 5 "$ENG/evidence/_exhausted.jsonl" 2>/dev/null
  # Newest captured request/response pair → most recent surface
  LATEST=$(ls -t "$ENG"/evidence/*/metadata.json 2>/dev/null | head -1)
  [ -n "$LATEST" ] && jq -r '[.method,.url]|@tsv' "$LATEST" 2>/dev/null
  # Which skills already have a matrix verdict for this host
  grep -i "^$TARGET," "$ENG/plan/coverage-matrix.csv" 2>/dev/null | tail -5
  # Existing finding docs (ids only)
  ls -1 "$ENG/findings" 2>/dev/null | sed 's/\.md$//'
note: "Everything here is a file read. Do not recall any of it from memory."
→ 3. CONFIRM

### 3. CONFIRM
type: act
action: "Show the auto-filled draft record and wait for confirm or edit"
run: |
  cat <<EOF
  DRAFT RECORD
  host      : ${TARGET:-<unknown>}
  endpoint  : ${ENDPOINT:-<unknown>}
  vuln_class: ${VULN_CLASS:-<unknown>}
  kind      : ${KIND:-confirmed|lead|dead-end|technique}
  severity  : ${SEVERITY:-<none>}
  evidence  : ${EVIDENCE:-<none>}
  next      : ${NEXT_ACTION:-<none>}
  EOF
  # User confirms or edits any field. Never invent a field the user did not supply.
→ 4. CLASSIFY
note: "If host or endpoint is unknown, stop here — an unusable record is worse than none"

### 4. CLASSIFY
type: decide
action: "Route the confirmed record by kind"
conditions:
  - "'confirmed' → 6. GATE_EVIDENCE"
  - "'lead' or 'pattern not yet proven' → 5. DISPATCH_HUNT"
  - "'dead-end' or 'not vulnerable' → 8. WRITE_EXHAUSTED"
  - "'technique' or 'platform lesson' → 9. WRITE_TECHNIQUE"
  - "'batch' (multiple items supplied) → 12. LOOP_ITEMS"

### 5. DISPATCH_HUNT
type: dispatch
action: "Send the unproven lead to the bh-hunt-* skill that owns the class"
skill: "bh-hunt-<class> resolved from PAYLOADS › vuln_class_to_skill"
args: "target=$TARGET endpoint=$ENDPOINT session_cookie=$SESSION_COOKIE mode=prove-lead class=$VULN_CLASS"
on_complete: → 6. GATE_EVIDENCE
note: "The dispatched skill must run scripts/capture.sh itself. This node never fabricates evidence."
on_fail: → 8. WRITE_EXHAUSTED (reason = what the owning skill tried and why it failed)

### 6. GATE_EVIDENCE
type: gate
action: "Pass only when the finding doc and its raw bytes both exist and status is honest"
checks:
  - "test -s \"$ENG/evidence/$FINDING_ID/req.txt\""
  - "test -s \"$ENG/evidence/$FINDING_ID/resp.txt\""
  - "test -f \"$ENG/findings/$FINDING_ID.md\""
  - "grep -q '^status: UNVERIFIED$' \"$ENG/findings/$FINDING_ID.md\""
  - "grep -q '^evidence_line:' \"$ENG/findings/$FINDING_ID.md\""
  - "if grep -q '^status: VERIFIED$' then grep -q '^verifier_note:'"
run: |
  ok=1
  [ -s "$ENG/evidence/$FINDING_ID/req.txt" ]  || { echo "FAIL no req.txt"; ok=0; }
  [ -s "$ENG/evidence/$FINDING_ID/resp.txt" ] || { echo "FAIL no resp.txt"; ok=0; }
  [ -f "$ENG/findings/$FINDING_ID.md" ]       || { echo "FAIL no finding doc"; ok=0; }
  grep -q '^status: UNVERIFIED$' "$ENG/findings/$FINDING_ID.md" 2>/dev/null \
    || grep -q '^status: VERIFIED$' "$ENG/findings/$FINDING_ID.md" 2>/dev/null \
    || { echo "FAIL status missing/REJECTED"; ok=0; }
  grep -q '^evidence_line:' "$ENG/findings/$FINDING_ID.md" 2>/dev/null \
    || { echo "FAIL no evidence_line"; ok=0; }
  if grep -q '^status: VERIFIED$' "$ENG/findings/$FINDING_ID.md" 2>/dev/null; then
    grep -q '^verifier_note:' "$ENG/findings/$FINDING_ID.md" \
      || { echo "FAIL VERIFIED without verifier_note"; ok=0; }
  fi
  [ "$ok" = 1 ] && echo PASS || exit 1
pass: "all six checks true" → 7. APPEND_FINDING_BUS
fail: "any check false" → 10. REJECT_INCOMPLETE

### 7. APPEND_FINDING_BUS
type: act
action: "Append the finding record to the engagement bus — status always UNVERIFIED"
run: |
  jq -cn \
    --arg id "$FINDING_ID" \
    --arg ts "$(date -u +%FT%TZ)" \
    --arg host "$TARGET" \
    --arg endpoint "$ENDPOINT" \
    --arg skill "${SKILL:-$VULN_CLASS}" \
    --arg severity "${SEVERITY:-none}" \
    --arg evidence "evidence/$FINDING_ID" \
    '{id:$id,timestamp:$ts,host:$host,endpoint:$endpoint,skill:$skill,severity:$severity,status:"UNVERIFIED",evidence_path:$evidence}' \
    >> "$ENG/evidence/_finding_bus.jsonl"
note: "Status is hardcoded UNVERIFIED. Promotion is the finding-verifier's job, not this skill's."
→ 11. AGGREGATE

### 8. WRITE_EXHAUSTED
type: act
action: "Record the dead end with the exact reason so a future agent never retries it blind"
run: |
  jq -cn \
    --arg ts "$(date -u +%FT%TZ)" \
    --arg host "$TARGET" \
    --arg endpoint "$ENDPOINT" \
    --arg skill "${SKILL:-$VULN_CLASS}" \
    --arg reason "$REASON" \
    --arg evidence "${EVIDENCE:-none}" \
    '{timestamp:$ts,host:$host,endpoint:$endpoint,skill:$skill,reason:$reason,evidence_path:$evidence}' \
    >> "$ENG/evidence/_exhausted.jsonl"
  # Keep the matrix honest too (columns: host,skill,applicable,reason,status,finding_id)
  # REASON must not contain commas — awk is comma-delimited here.
  awk -F, -v h="$TARGET" -v s="${SKILL:-$VULN_CLASS}" -v r="$REASON" '
    BEGIN{OFS=","}
    NR==1{print;next}
    $1==h && $2==s {$4=r; $5="not-vulnerable"; print; next}
    {print}
  ' "$ENG/plan/coverage-matrix.csv" > "$ENG/plan/coverage-matrix.csv.tmp" \
    && mv "$ENG/plan/coverage-matrix.csv.tmp" "$ENG/plan/coverage-matrix.csv"
note: "REASON must name what was tried and what was observed — 'no bug' alone is rejected"
→ 11. AGGREGATE

### 9. WRITE_TECHNIQUE
type: act
action: "Persist a reusable technique or platform lesson to the in-repo technique ledger"
run: |
  jq -cn \
    --arg ts "$(date -u +%FT%TZ)" \
    --arg class "$VULN_CLASS" \
    --arg pattern "$PATTERN" \
    --arg proof "${PROOF:-unproven}" \
    --arg source "${SOURCE:-session}" \
    '{timestamp:$ts,vuln_class:$class,pattern:$pattern,proof:$proof,source:$source}' \
    >> "$ENG/evidence/_techniques.jsonl"
note: "proof=unproven is allowed and useful; it flags the pattern as a hypothesis for the next target"
→ 11. AGGREGATE

### 10. REJECT_INCOMPLETE
type: report
severity: none
action: "Do not write a finding record. Print what is missing and the exact command to fix it"
run: |
  echo "NOT RECORDED: $FINDING_ID"
  echo "missing: <the failed gate check from node 6>"
  echo "fix: scripts/capture.sh $FINDING_ID <method> <url> [data]"
  echo "then: write findings/$FINDING_ID.md from engagements/_templates/finding.md with status: UNVERIFIED"
note: "Never downgrade the gate to make a record succeed. Send the operator back to capture."
→ 3. CONFIRM (retry with corrected fields) | terminal if the user abandons the record

### 11. AGGREGATE
type: aggregate
action: "Recompute the engagement memory index from the three ledgers"
run: |
  scripts/findings-summary.sh || true
  {
    echo "# MEMORY — $(basename "$ENG")"
    echo
    echo "updated: $(date -u +%FT%TZ)"
    echo
    echo "## Findings"
    echo "| id | host | endpoint | skill | severity | status |"
    echo "|---|---|---|---|---|---|"
    jq -r '"| \(.id) | \(.host // "-") | \(.endpoint // "-") | \(.skill // "-") | \(.severity // "-") | \(.status // "UNVERIFIED") |"' \
      "$ENG/evidence/_finding_bus.jsonl" 2>/dev/null
    echo
    echo "## Dead ends"
    echo "| host | endpoint | skill | reason |"
    echo "|---|---|---|---|"
    jq -r '"| \(.host // "-") | \(.endpoint // "-") | \(.skill // "-") | \(.reason) |"' \
      "$ENG/evidence/_exhausted.jsonl" 2>/dev/null
    echo
    echo "## Techniques"
    echo "| class | pattern | proof |"
    echo "|---|---|---|"
    jq -r '"| \(.vuln_class) | \(.pattern) | \(.proof) |"' \
      "$ENG/evidence/_techniques.jsonl" 2>/dev/null
  } > "$ENG/MEMORY.md"
note: "jq is the only dependency. No python, no uv, no project tool scripts."
→ 13. REPORT

### 12. LOOP_ITEMS
type: loop
action: "Batch mode — process each supplied item as its own record"
over: "$ARGUMENTS split on newlines/commas, each item 'host|endpoint|class|kind'"
run: |
  printf '%s\n' "$ARGUMENTS" | tr ',' '\n' | while IFS='|' read -r TARGET ENDPOINT VULN_CLASS KIND; do
    [ -z "$VULN_CLASS" ] && continue
    echo "ITEM host=$TARGET endpoint=$ENDPOINT class=$VULN_CLASS kind=${KIND:-lead}"
  done
body: → 4. CLASSIFY (per item; item fields override the auto-detected ones)
on_complete: → 13. REPORT

### 13. REPORT
type: report
severity: none
action: "Print the one-line outcome and the path a cold agent resumes from"
run: |
  echo "remembered: ${FINDING_ID:-${VULN_CLASS:-batch}} -> $ENG/MEMORY.md"
  echo "next_action: ${NEXT_ACTION:-none set}"
note: "If nothing was written, say so explicitly — a silent no-op is the failure mode to avoid"

## PAYLOADS

### vuln_class_to_skill
context: "Resolve the owning bh-hunt-* skill for an unproven lead (node 5)"
values: |
  api-misconfig          → bh-hunt-api-misconfig
  aspnet                 → bh-hunt-aspnet
  ato                    → bh-hunt-ato
  auth-bypass            → bh-hunt-auth-bypass
  brute-force            → bh-hunt-brute-force
  business-logic         → bh-hunt-business-logic
  cache-poison           → bh-hunt-cache-poison
  captcha-bypass         → bh-hunt-captcha-bypass
  cicd                   → bh-hunt-cicd
  clickjacking           → bh-hunt-clickjacking
  cloud-misconfig        → bh-hunt-cloud-misconfig
  cors                   → bh-hunt-cors
  csrf                   → bh-hunt-csrf
  deserialization        → bh-hunt-deserialization
  dom                    → bh-hunt-dom
  exceptional-conditions → bh-hunt-exceptional-conditions
  file-upload            → bh-hunt-file-upload
  fintech-graphql        → bh-hunt-fintech-graphql
  forgot-password        → bh-hunt-forgot-password
  graphql                → bh-hunt-graphql
  grpc                   → bh-hunt-grpc
  host-header            → bh-hunt-host-header
  html-injection         → bh-hunt-html-injection
  http-smuggling         → bh-hunt-http-smuggling
  idor                   → bh-hunt-idor
  jwt-crypto             → bh-hunt-jwt-crypto
  k8s                    → bh-hunt-k8s
  laravel                → bh-hunt-laravel
  ldap                   → bh-hunt-ldap
  lfi                    → bh-hunt-lfi
  llm-ai                 → bh-hunt-llm-ai
  mfa-bypass             → bh-hunt-mfa-bypass
  misc                   → bh-hunt-misc
  nextjs                 → bh-hunt-nextjs
  nodejs                 → bh-hunt-nodejs
  nosqli                 → bh-hunt-nosqli
  ntlm-info              → bh-hunt-ntlm-info
  oauth                  → bh-hunt-oauth
  open-redirect          → bh-hunt-open-redirect
  race-condition         → bh-hunt-race-condition
  rag-vector             → bh-hunt-rag-vector
  rce                    → bh-hunt-rce
  saml                   → bh-hunt-saml
  session                → bh-hunt-session
  shadow-api             → bh-hunt-shadow-api
  sharepoint             → bh-hunt-sharepoint
  source-leak            → bh-hunt-source-leak
  spa-api                → bh-hunt-spa-api
  springboot             → bh-hunt-springboot
  sqli                   → bh-hunt-sqli
  ssrf                   → bh-hunt-ssrf
  ssti                   → bh-hunt-ssti
  subdomain              → bh-hunt-subdomain
  tls-network            → bh-hunt-tls-network
  websocket              → bh-hunt-websocket
  xss                    → bh-hunt-xss
  xxe                    → bh-hunt-xxe

### finding_bus_record
context: "Exact append for a gated finding (node 7)"
values: |
  jq -cn --arg id "$FINDING_ID" --arg ts "$(date -u +%FT%TZ)" \
    --arg host "$TARGET" --arg endpoint "$ENDPOINT" \
    --arg skill "${SKILL:-$VULN_CLASS}" --arg severity "${SEVERITY:-none}" \
    --arg evidence "evidence/$FINDING_ID" \
    '{id:$id,timestamp:$ts,host:$host,endpoint:$endpoint,skill:$skill,severity:$severity,status:"UNVERIFIED",evidence_path:$evidence}' \
    >> "$ENG/evidence/_finding_bus.jsonl"

### exhausted_record
context: "Exact append for a dead end (node 8)"
values: |
  jq -cn --arg ts "$(date -u +%FT%TZ)" --arg host "$TARGET" \
    --arg endpoint "$ENDPOINT" --arg skill "${SKILL:-$VULN_CLASS}" \
    --arg reason "$REASON" --arg evidence "${EVIDENCE:-none}" \
    '{timestamp:$ts,host:$host,endpoint:$endpoint,skill:$skill,reason:$reason,evidence_path:$evidence}' \
    >> "$ENG/evidence/_exhausted.jsonl"

### technique_record
context: "Exact append for a reusable lesson (node 9)"
values: |
  jq -cn --arg ts "$(date -u +%FT%TZ)" --arg class "$VULN_CLASS" \
    --arg pattern "$PATTERN" --arg proof "${PROOF:-unproven}" \
    --arg source "${SOURCE:-session}" \
    '{timestamp:$ts,vuln_class:$class,pattern:$pattern,proof:$proof,source:$source}' \
    >> "$ENG/evidence/_techniques.jsonl"

### record_shape
context: "Field contract every remembered finding must satisfy for a cold agent"
values: |
  target, surface, vuln_class, primitive, accounts_or_roles,
  evidence_path, request_summary, response_marker, impact,
  status (UNVERIFIED|VERIFIED|REJECTED), next_action

### resume_probe
context: "Read-only checks a cold agent runs before trusting the memory index"
values: |
  find engagements -maxdepth 2 -name .active -printf '%h\n'
  cat "$ENG/.phase"
  jq -r 'select(.status=="VERIFIED") | .id' "$ENG/evidence/_finding_bus.jsonl"
  jq -r '.id' "$ENG/evidence/_finding_bus.jsonl" | sort | uniq -d
  grep -c ',yes,' "$ENG/plan/coverage-matrix.csv"
  scripts/findings-summary.sh

## VALIDATION

Before reporting that a record was written, answer ALL three:

1. **Is the surface exact?** Does the record name the host and endpoint exactly as they appear in `recon/<host>.surface.md`, and does `evidence/<id>/` contain the request and response bytes that prove the claim? A record without those bytes is a lead, not a finding — route it to node 5, not node 7.
2. **Is the status honest?** Anything this skill writes is `UNVERIFIED` until the `finding-verifier` subagent says otherwise. If you find yourself wanting to write `VERIFIED` from here, stop: you are bypassing verification, and `gate-check.sh` will fail the engagement.
3. **Can a cold agent resume from this alone?** `next_action` must name a concrete command, file path, or `bh-hunt-*` skill — never "continue hunting". Verify by reading `$ENG/MEMORY.md` back and asking whether it, plus the three ledgers, reconstructs the state without this conversation.

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Unproven lead recorded | bh-hunt-<class> dispatch (node 5) | Lead becomes a gated finding with real evidence |
| Confirmed finding in bus | pa-triage: 7-question gate | Weak findings killed before report time |
| Finding promoted to VERIFIED | pa-report: build from VERIFIED only | Submission-ready report |
| Dead end recorded | pa-brain: brief next target | No re-testing of exhausted surface |
| Technique with proof=unproven | Next target's bh-hunt-* skill | Hypothesis carried across engagements |
| Auth/IDOR lead | bh-hunt-ato / bh-hunt-auth-bypass | Cross-object read escalates to account takeover |
| Dead end on one endpoint | bh-hunt-shadow-api: older API version | Same class may still live on a legacy route |
| CORS/CSRF lead | bh-hunt-csrf → bh-hunt-ato | Credentialed read plus forged state change |
| Platform rejection | pa-learn: extract the killing clause | Never-submit rule stored as technique record |
| Duplicate id detected (node 1) | pa-dupcheck | Duplicate risk flagged before submission |

## REFERENCES

- `ENGAGEMENT_WORKFLOW.md` — phase order, capture-before-write rule, verifier cycle
- `engagements/_templates/finding.md` — finding doc frontmatter (`status: UNVERIFIED`)
- `scripts/capture.sh` — writes `evidence/<id>/req.txt`, `resp.txt`, `metadata.json`
- `scripts/findings-summary.sh` — reads `_finding_bus.jsonl`, `_exhausted.jsonl`, matrix
- `scripts/gate-check.sh` — fails on any finding still `UNVERIFIED`
- `.enforcement/lib.sh` — `enf_active`, `enf_phase` (the `.active` marker contract)
- `.claude/skills/pa-brain/SKILL.md` — reads the same ledgers
- `.claude/skills/pa-triage/SKILL.md` — consumes the UNVERIFIED queue
- `.claude/skills/pa-report/SKILL.md` — builds from VERIFIED findings only
- `.claude/skills/bh-hunt-*/SKILL.md` — the dispatch targets in node 5
- OWASP WSTG v4.2 — reporting and evidence retention
