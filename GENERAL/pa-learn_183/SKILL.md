---
name: learn
description: "Turn a platform response into verified learning. Gates the active engagement, maps the response to the real bh-hunt-* skill that produced the finding, dispatches a scoped re-test over the covered surface, aggregates fresh evidence, applies the VERIFIED/REJECTED verdict through the finding bus, and writes one concrete future-hunting rule. Orchestrates bh-hunt-* skills; never runs attack tools directly. Usage: /learn <report_id> <status> [--bounty 500] [--vuln-type XSS]"
disable-model-invocation: false
report_count: 0
sources: ["ENGAGEMENT_WORKFLOW.md", "scripts/gate-check.sh", "scripts/apply-verdict.sh", "scripts/matrix.sh", "scripts/findings-summary.sh", ".claude/skills/bh-hunt-*"]
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /learn with report_id and status"
  - "a platform response (accepted | duplicate | N/A | informative | severity changed) needs to become a rule, not a note"
  - "the response names a vuln class or a skill, e.g. --vuln-type XSS"
requires:
  - "a single active engagement: engagements/<name>/.active exists"
  - "engagements/<name>/scope.txt populated (one host per line, # AUTH: line)"
  - "recon/<host>.surface.md exists for the host being re-tested (gate 6 enforces)"
  - "engagements/<name>/plan/coverage-matrix.csv exists (scripts/matrix.sh)"
  - "the report id resolves to a finding file findings/<report_id>.md, a finding-bus line evidence/_finding_bus.jsonl, or a matrix row"
skip_if:
  - "no active engagement — /learn is an engagement-phase skill, not a scratchpad"
  - "the response has no report_id and no resolvable skill/matrix row"
  - "the finding is already VERIFIED/REJECTED and no re-test was requested"
related_skills:
  hunt-dispatch: "loads the right skill set for the target before a re-test dispatch"
  hunt-bug-bounty: "decides whether a refuted primitive is still chain-worthy"
  bb-methodology: "re-ranks the surface after an accepted/duplicate signal"
  recon-scope-triage: "re-checks ownership when a response turns on scope, not exploitability"
  report-writing: "re-opens the write-up when severity changes"
  bb-evidence-hygiene: "re-captures evidence without leaking cookies or third-party PII"

## CONTEXT

- /learn is an ORCHESTRATION skill. It dispatches bh-hunt-* skills, gates their preconditions,
  loops over the coverage matrix, and aggregates results. It NEVER fires an attack tool itself.
- The platform response is the input; the output is ONE concrete change: a re-verified finding,
  a REJECTED verdict via scripts/apply-verdict.sh, a chain-todo entry, or a never-submit rule.
- Re-testing happens on the mapped surface only: recon/<host>.surface.md plus matrix rows.
  The require-recon hook blocks anything else; do not route around it.
- Evidence must be fresh: the re-test owns a new evidence/<id>/ folder captured with
  scripts/capture.sh. A platform quote is not reproduction.
- gate-report blocks writes under report/ until scripts/gate-check.sh exits 0.
  Never ask a dispatched skill to write the report; it only produces evidence + matrix status.
- No fleet: block-fleet is active during an engagement. Dispatch skills in-process; do not
  launch mission/consensus/route/economy.mjs or any external CLI implementer.
- Bounty amount and status text are untrusted input: parse them with python3/jq, never eval.

## GRAPH

### 1. GATE_ENGAGEMENT
type: gate
action: "Confirm exactly one active engagement and that /learn args exist"
run: |
  ENG="$(cat .active 2>/dev/null || true)"; ENG="${ENG#engagements/}"; ENG="${ENG%%/*}"
  [ -n "$ENG" ] && [ -d "engagements/$ENG" ] && [ -s "engagements/$ENG/scope.txt" ] \
    && echo "PASS $ENG" || echo "FAIL no-active-engagement"
pass: "PASS — export ENG=engagements/$ENG" → 2. PARSE_RESPONSE
fail: "FAIL — stop and print ENGAGEMENT_WORKFLOW.md section 0" → 14. BLOCKED_OR_SKIP

### 2. PARSE_RESPONSE
type: act
action: "Normalize /learn arguments into a JSON contract with python3 + jq (no phantom trackers)"
run: |
  ARGS_JSON=$(python3 -c '
import json,sys
a=sys.argv[1:]
rid=a[0] if a else ""
st=a[1].strip().lower() if len(a)>1 else ""
kw={"bounty":None,"vuln_type":None}
i=0
for x in a:
    if x=="--bounty" and i+1<len(a): kw["bounty"]=a[i+1]
    if x in ("--vuln-type","--vuln_type") and i+1<len(a): kw["vuln_type"]=a[i+1].strip().lower()
    i+=1
print(json.dumps({"report_id":rid,"status":st,"bounty":kw["bounty"],"vuln_type":kw["vuln_type"]}))
' $ARGUMENTS)
  echo "$ARGS_JSON" > /tmp/opencode/learn-args.json
  jq -e '.report_id|length>0' /tmp/opencode/learn-args.json >/dev/null && echo "PASS $ARGS_JSON"
  REPORT_ID=$(jq -r .report_id /tmp/opencode/learn-args.json)
  STATUS=$(jq -r .status /tmp/opencode/learn-args.json)
  VULN_TYPE=$(jq -r '.vuln_type // ""' /tmp/opencode/learn-args.json)
note: "report_id feeds finding lookup; STATUS and VULN_TYPE drive node 4 mapping"
pass: "valid JSON written" → 3. GATE_FINDING_TRACE
fail: "no report_id" → 14. BLOCKED_OR_SKIP

### 3. GATE_FINDING_TRACE
type: gate
action: "Resolve the report_id to a finding, a bus line, or a mapped matrix row"
run: |
  hit=0
  [ -f "$ENG/findings/$REPORT_ID.md" ] && hit=1
  grep -q "\"id\":\"$REPORT_ID\"" "$ENG/evidence/_finding_bus.jsonl" 2>/dev/null && hit=1
  [ "$VULN_TYPE" != "" ] && grep -qiE "^[^,]+,bh-hunt-$(echo "$VULN_TYPE"|tr ' _' '--')," \
    "$ENG/plan/coverage-matrix.csv" 2>/dev/null && hit=1
  [ "$hit" = 1 ] && echo PASS || echo FAIL
pass: "trace found — set TARGET/ENDPOINT/SKILL_SLUG from finding front matter" → 4. MAP_RESPONSE_TO_SKILL
fail: "untraceable report_id" → 14. BLOCKED_OR_SKIP

### 4. MAP_RESPONSE_TO_SKILL
type: decide
action: "Map status + vuln-type to the real bh-hunt-* skill that must re-test"
conditions:
  - "accepted → re-dispatch the ORIGINATING skill (finding.skill or --vuln-type) to re-capture the decisive proof artifact and confirm the primitive still reproduces on the same endpoint."
  - "duplicate → dispatch the originating skill to find a DIFFERENTIATING vector (new endpoint/param/tenant/role) or a chain skill from CHAINS; no unique vector means the primitive moves to evidence/_exhausted.jsonl."
  - "na | n/a | not-applicable → dispatch the originating skill to test the policy-permitted variant; record the exact triager sentence or scope clause that killed it. Never re-argue the same claim."
  - "informative → dispatch CHAINS-related skills to build the missing impact path; informative without a chain stays informative."
  - "severity changed → re-dispatch the originating skill for the evidence knob that moves severity: auth requirement, scope/tenant reach, data sensitivity, blast radius."
  - "unknown status string → treat as informative and log it verbatim in node 13."
note: "Fallback map when --vuln-type is absent: read skill: from findings/<id>.md, then coverage-matrix.csv row that has finding_id=<id>."
→ 5. DISPATCH_PRIMARY_RETEST

### 5. DISPATCH_PRIMARY_RETEST
type: dispatch
skill: bh-hunt-$SKILL_SLUG
args: "--target $TARGET --endpoint $ENDPOINT --recheck $REPORT_ID --response $STATUS --prior-finding $FINDING_ID"
invoke: 'Skill(skill="hunt-$SKILL_SLUG")'
note: "The dispatched skill owns its own probes, payloads and evidence capture. /learn only supplies scope context and later judges the aggregate. If the skill is not applicable to the endpoint (gate 6), skip cleanly — never force a class."
on_complete: → 6. GATE_SURFACE_COVERAGE
on_fail: → 14. BLOCKED_OR_SKIP

### 6. GATE_SURFACE_COVERAGE
type: gate
action: "Confirm host + endpoint are in the recon surface before any re-test"
run: |
  grep -qF "$ENDPOINT" "$ENG/recon/$TARGET.surface.md" 2>/dev/null && echo PASS || echo FAIL
pass: "endpoint mapped" → 7. LOOP_COVERAGE_RETEST
fail: "endpoint not in surface" → 14. BLOCKED_OR_SKIP
note: "require-recon enforces this too. A re-test outside the surface is an ungated attack — refuse it."

### 7. LOOP_COVERAGE_RETEST
type: loop
over: "rows of plan/coverage-matrix.csv where skill == bh-hunt-$SKILL_SLUG AND applicable == yes AND status not in (tested, not-vulnerable)"
run: |
  awk -F, -v s="bh-hunt-$SKILL_SLUG" 'NR>1 && $2==s && $3=="yes" && $5!="tested" && $5!="not-vulnerable" {print $1","$6}' \
    "$ENG/plan/coverage-matrix.csv" > /tmp/opencode/learn-rows.txt
  wc -l < /tmp/opencode/learn-rows.txt
body: "dispatch bh-hunt-$SKILL_SLUG once per row (host, finding_id) with args from node 5; the skill returns finding_id + status tested|not-vulnerable|finding"
until: "every matched row has status tested | not-vulnerable | finding, and a new evidence/<id>/ folder exists for each finding"
→ 8. GATE_FRESH_EVIDENCE

### 8. GATE_FRESH_EVIDENCE
type: gate
action: "Prove the re-test produced new evidence, not a re-quote"
run: |
  newest=$(ls -1dt "$ENG"/evidence/*/ 2>/dev/null | head -1)
  [ -n "$newest" ] && [ -s "${newest}req.txt" ] && [ -s "${newest}resp.txt" ] \
    && [ "${newest%/}" -nt /tmp/opencode/learn-args.json ] && echo "PASS $newest" || echo FAIL
pass: "fresh req.txt+resp.txt newer than the response parse" → 9. AGGREGATE
fail: "no new capture — the response quote is not reproduction" → 14. BLOCKED_OR_SKIP

### 9. AGGREGATE
type: aggregate
action: "Collect dispatched results, diff against prior state, dedupe, emit one JSON"
from: "loop body results + evidence/ + _finding_bus.jsonl + _exhausted.jsonl"
run: |
  {
    jq -c . /tmp/opencode/learn-args.json
    jq -c --arg id "$REPORT_ID" 'select(.id==$id)' "$ENG/evidence/_finding_bus.jsonl" 2>/dev/null
    awk -F, -v s="bh-hunt-$SKILL_SLUG" 'NR>1 && $2==s {print}' "$ENG/plan/coverage-matrix.csv"
    ls -1dt "$ENG"/evidence/*/ 2>/dev/null | head -3
  } > /tmp/opencode/learn-$REPORT_ID.aggregate.json
  jq -s 'add' /tmp/opencode/learn-$REPORT_ID.aggregate.json >/dev/null && echo PASS
note: "Conflict rule: skill output beats the platform quote; fresh evidence beats both. If a duplicate already exists in _exhausted.jsonl, the aggregate must say so instead of proposing the same primitive."
pass: "aggregate parses and names each row's outcome" → 10. APPLY_VERDICT
fail: "unparsable aggregate" → 14. BLOCKED_OR_SKIP

### 10. APPLY_VERDICT
type: decide
action: "Turn the aggregate into exactly one state change"
conditions:
  - "reproduced with fresh evidence → keep/raise severity, then 11. WRITE_FINDING_UPDATE"
  - "not reproduced → scripts/apply-verdict.sh findings/<id>.md REJECTED '<line that failed>' and set matrix row not-vulnerable"
  - "duplicate with no differentiator → append to evidence/_exhausted.jsonl, matrix row not-vulnerable"
  - "informative and no chain built → leave finding UNVERIFIED, open chain-todo.md unchecked item"
  - "policy kill → apply-verdict REJECTED with the exact clause quoted"
note: "One state change per /learn run. Do not stack a rescan and a rewrite in the same run."
→ 11. WRITE_FINDING_UPDATE

### 11. WRITE_FINDING_UPDATE
type: report
action: "Update the finding file under findings/ with fresh evidence lines, or REJECT it"
guard: "status must be VERIFIED/REJECTED or carry a verifier_note; gate-check fails on a lingering UNVERIFIED finding"
run: |
  scripts/capture.sh "$FINDING_ID" GET "https://$TARGET$ENDPOINT"
  scripts/apply-verdict.sh "$ENG/findings/$FINDING_ID.md" VERIFIED "re-verified after $STATUS: ${newest}"
note: "Only the read-only finding-verifier subagent may set VERIFIED/REJECTED; /learn routes the fresh evidence to it rather than self-certifying."
→ 12. GATE_CHECK

### 12. GATE_CHECK
type: gate
action: "Engagement must still be closable after the learning update"
run: |
  scripts/gate-check.sh >/tmp/opencode/learn-gate.txt 2>&1; echo "exit=$?"
  grep -E '^\s*\[FAIL\]' /tmp/opencode/learn-gate.txt || true
pass: "exit=0 — all findings VERIFIED/REJECTED, matrix filled" → 13. UPDATE_LESSONS
fail: "exit!=0 — print FAIL rows, fix the specific row, never write report/" → 14. BLOCKED_OR_SKIP

### 13. UPDATE_LESSONS
type: act
action: "Write ONE concrete rule and the machine record"
run: |
  printf '%s\n' "{\"report_id\":\"$REPORT_ID\",\"status\":\"$STATUS\",\"bounty\":\"$(jq -r .bounty /tmp/opencode/learn-args.json)\",\"skill\":\"bh-hunt-$SKILL_SLUG\",\"outcome\":\"$(jq -r '.outcome // \"pending\"' /tmp/opencode/learn-$REPORT_ID.aggregate.json 2>/dev/null)\",\"rule\":\"$RULE\",\"ts\":\"$(date -u +%FT%TZ)\"}" \
    >> "$ENG/evidence/_learning.jsonl"
  cat >> "$ENG/plan/learning-rules.md" <<EOF
- [$STATUS] $REPORT_ID / bh-hunt-$SKILL_SLUG — $RULE
EOF
note: "One rule per response class: accepted → the decisive artifact + impact framing that triage agreed with; duplicate → the duplicated primitive + missing uniqueness signal; N/A → the exact killing clause; informative → the missing chain/business impact; severity changed → the evidence knob that moved it."
→ 15. CLOSE_LEARNING

### 14. BLOCKED_OR_SKIP
type: report
severity: none
action: "Name the blocking gate, print the exact FAIL line, and stop. Do not dispatch, do not write findings, do not touch report/."

### 15. CLOSE_LEARNING
type: report
severity: info
action: "Print: response class, skill dispatched, rows re-tested, state change made, and the single new rule. Verification target: the rule must change a future grep/dispatch decision, not restate the bug."

## PAYLOADS

### response_class_map
context: "Platform status → orchestration action (never a direct tool call)"
values: |
  accepted            → originating skill re-test + decisive proof artifact + impact framing
  duplicate           → differentiating-vector hunt (endpoint/param/tenant/role) or chain
  na | n/a            → policy-permitted variant + exact killing clause
  informative         → chain skills from CHAINS section; no chain, no change
  severity changed    → evidence knob: auth requirement, scope, data sensitivity, blast radius

### vuln_type_to_skill
context: "Slug map — dispatch node calls Skill(skill=\"hunt-<slug>\") from .claude/skills/bh-hunt-<slug>/"
values: |
  xss→bh-hunt-xss, sqli→bh-hunt-sqli, nosqli→bh-hunt-nosqli, ssrf→bh-hunt-ssrf,
  idor→bh-hunt-idor, csrf→bh-hunt-csrf, cors→bh-hunt-cors, xxe→bh-hunt-xxe,
  ssti→bh-hunt-ssti, rce→bh-hunt-rce, lfi→bh-hunt-lfi, ldap→bh-hunt-ldap,
  jwt→bh-hunt-jwt-crypto, oauth→bh-hunt-oauth, saml→bh-hunt-saml,
  ato→bh-hunt-ato, auth-bypass→bh-hunt-auth-bypass, mfa→bh-hunt-mfa-bypass,
  session→bh-hunt-session, forgot-password→bh-hunt-forgot-password,
  brute-force→bh-hunt-brute-force, captcha→bh-hunt-captcha-bypass,
  business-logic→bh-hunt-business-logic, race-condition→bh-hunt-race-condition,
  graphql→bh-hunt-graphql, fintech-graphql→bh-hunt-fintech-graphql,
  api-misconfig→bh-hunt-api-misconfig, shadow-api→bh-hunt-shadow-api,
  spa-api→bh-hunt-spa-api, source-leak→bh-hunt-source-leak,
  file-upload→bh-hunt-file-upload, deserialization→bh-hunt-deserialization,
  clickjacking→bh-hunt-clickjacking, csrf-ui→bh-hunt-clickjacking,
  html-injection→bh-hunt-html-injection, open-redirect→bh-hunt-open-redirect,
  host-header→bh-hunt-host-header, cache-poison→bh-hunt-cache-poison,
  http-smuggling→bh-hunt-http-smuggling, websocket→bh-hunt-websocket,
  grpc→bh-hunt-grpc, dom→bh-hunt-dom, llm→bh-hunt-llm-ai, rag→bh-hunt-rag-vector,
  subdomain→bh-hunt-subdomain, tls→bh-hunt-tls-network, cloud→bh-hunt-cloud-misconfig,
  k8s→bh-hunt-k8s, cicd→bh-hunt-cicd, ntlm→bh-hunt-ntlm-info,
  exceptional→bh-hunt-exceptional-conditions, nextjs→bh-hunt-nextjs,
  nodejs→bh-hunt-nodejs, springboot→bh-hunt-springboot, laravel→bh-hunt-laravel,
  aspnet→bh-hunt-aspnet, sharepoint→bh-hunt-sharepoint

### dispatch_roster
context: "The complete real skill fleet /learn may dispatch — no other names are valid"
values: |
  bh-hunt-api-misconfig, bh-hunt-aspnet, bh-hunt-ato, bh-hunt-auth-bypass,
  bh-hunt-brute-force, bh-hunt-business-logic, bh-hunt-cache-poison,
  bh-hunt-captcha-bypass, bh-hunt-cicd, bh-hunt-clickjacking,
  bh-hunt-cloud-misconfig, bh-hunt-cors, bh-hunt-csrf, bh-hunt-deserialization,
  bh-hunt-dispatch, bh-hunt-dom, bh-hunt-exceptional-conditions,
  bh-hunt-file-upload, bh-hunt-fintech-graphql, bh-hunt-forgot-password,
  bh-hunt-graphql, bh-hunt-grpc, bh-hunt-host-header, bh-hunt-html-injection,
  bh-hunt-http-smuggling, bh-hunt-idor, bh-hunt-jwt-crypto, bh-hunt-k8s,
  bh-hunt-laravel, bh-hunt-ldap, bh-hunt-lfi, bh-hunt-llm-ai, bh-hunt-mfa-bypass,
  bh-hunt-misc, bh-hunt-nextjs, bh-hunt-nodejs, bh-hunt-nosqli, bh-hunt-ntlm-info,
  bh-hunt-oauth, bh-hunt-open-redirect, bh-hunt-race-condition, bh-hunt-rag-vector,
  bh-hunt-rce, bh-hunt-saml, bh-hunt-session, bh-hunt-shadow-api,
  bh-hunt-sharepoint, bh-hunt-source-leak, bh-hunt-spa-api, bh-hunt-springboot,
  bh-hunt-sqli, bh-hunt-ssrf, bh-hunt-ssti, bh-hunt-subdomain,
  bh-hunt-tls-network, bh-hunt-websocket, bh-hunt-xss, bh-hunt-xxe

### real_commands_only
context: "The only executables run: blocks may use — every other 'tool' name is invented"
values: |
  bash               — gate/loop/aggregate plumbing
  cat, ls, grep, awk — read real engagement artifacts
  jq                 — parse/merge learn-*.json
  python3 -c '...'   — argument normalization, no imports beyond json/sys
  curl               — only inside dispatched skills, never in /learn nodes
  httpx, nuclei      — only inside dispatched skills, never in /learn nodes

### loop_query
context: "Coverage-matrix loop selector (real CSV header: host,skill,applicable,reason,status,finding_id)"
values: |
  awk -F, -v s="bh-hunt-$SKILL_SLUG" 'NR>1 && $2==s && $3=="yes" && $5!="tested" && $5!="not-vulnerable" {print $1","$6}' "$ENG/plan/coverage-matrix.csv"
  Suggested statuses after body: tested | not-vulnerable | finding (+ finding_id)

## VALIDATION

Before the learning update is accepted, answer ALL:

1. **Trace before dispatch.** report_id must resolve to findings/, _finding_bus.jsonl, or a matrix row. An untraceable response is a note, not a lesson.
2. **Surface gate first.** Endpoint must appear in recon/<host>.surface.md. If require-recon would block it, /learn blocks it — do not bypass by dispatching with a bare curl.
3. **Fresh evidence, not the quote.** node 8 must pass: new evidence/<id>/req.txt + resp.txt newer than the parse. Screenshot of the platform email is not reproduction.
4. **One state change per run.** Refresh OR reject OR chain — not all three. gate-check must exit 0 afterwards.
5. **Verifier, not self-certification.** VERIFIED/REJECTED is set through the finding-verifier subagent + scripts/apply-verdict.sh, never by /learn's own judgment.
6. **Duplicate check before re-hunting.** Query evidence/_exhausted.jsonl; a primitive already there needs a new differentiator, not another run.
7. **No fleet, no ungated writes.** block-fleet stays active; report/ stays blocked until gate-check exits 0; findings/ never gets an .md with UNVERIFIED left behind.
8. **Rule must be actionable.** "XSS accepted" is not a rule. "XSS via GraphQL persisted query id reflected into JSON error → needs cached-response proof, not DOM PoC" is.

## CHAINS

| From this response | Route to | Learned outcome |
|---|---|---|
| accepted (primitive A) | bh-hunt-<A> re-test → capture.sh → verifier | Decisive artifact template for class A |
| accepted, single-shot bug | bh-hunt-misc + hunt-dispatch | Generalize the pattern into the dispatcher's ranking |
| duplicate | bh-hunt-shadow-api / bh-hunt-source-leak / bh-hunt-spa-api | Find the unclaimed surface the first reporter missed |
| duplicate, already exhausted | evidence/_exhausted.jsonl | Never-submit rule, no re-run |
| N/A (policy) | recon-scope-triage / bb-methodology | Scope clause becomes a pre-hunt filter |
| N/A (not exploitable) | bh-hunt-<A> at the policy-permitted variant | Kill claim; re-anchor to permitted impact |
| informative (no impact) | CHAINS section of the originating skill | Open chain-todo item; informative until chain is proven |
| severity changed down | report-writing + bb-evidence-hygiene | Rewrite impact-first, strip unproven clauses |
| severity changed up | bh-hunt-ato / bh-hunt-idor / bh-hunt-auth-bypass | Re-test the chain the triager implicitly valued |
| accepted chain of 2+ bugs | scripts/findings-summary.sh + chain-todo.md | Cross-reference findings; report as one chain |

## REFERENCES

- `ENGAGEMENT_WORKFLOW.md` — phases, matrix fill rules, evidence-at-write-time, verify + gate cycle
- `scripts/gate-check.sh` — master gate: surface depth, matrix completeness, finding status, rescan review
- `scripts/apply-verdict.sh` — the only sanctioned VERIFIED/REJECTED state change (updates finding + bus)
- `scripts/capture.sh` — per-finding evidence capture; the artifact node 8 requires
- `scripts/matrix.sh` — writes plan/coverage-matrix.csv consumed by the loop node
- `scripts/findings-summary.sh` — finding bus / exhausted-surface summary for the close node
- `scripts/recon.sh` — surface producer; never called from /learn, only cited when gate 6 fails
- `engagements/<name>/evidence/_finding_bus.jsonl` and `_exhausted.jsonl` — real state, not memory
- `engagements/<name>/plan/coverage-matrix.csv` — loop source of truth
- `.claude/skills/bh-hunt-*/SKILL.md` — the 58-skill dispatch roster (names inside are `hunt-*`)
- Hook enforcement: `require-recon`, `require-matrix`, `gate-report`, `block-fleet`, `block-live-config`
