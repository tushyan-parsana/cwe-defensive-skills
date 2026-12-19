---
name: new
description: "Create a new engagement workspace, then orchestrate the bh-hunt-* fleet against the authorised surface — workspace gate → scope gate → fingerprint (bh-hunt-dispatch) → recon-surface gate → coverage-matrix loop → finding aggregate → verify gate → handoff. This skill dispatches owning hunter skills by name and never runs attack tooling itself. Usage: /new <platform> <program> [--type web-app|api|mobile|smart-contract]"
disable-model-invocation: false
report_count: 0
sources: internal_workflow
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /new with platform and program"
  - "operator wants a gated engagement folder plus a fleet dispatch plan"
requires:
  - "recon/plan/findings/evidence/report skeleton writable under engagements/ (mkdir -p succeeds)"
  - "scope.txt carries real hosts and a filled AUTH: <who> <when> line before any dispatch fires"
  - "every skill named for dispatch exists as a directory under .claude/skills/ (checked at node 7)"
  - "one active engagement only — no second .active marker while this one is running"
skip_if:
  - "no written authorisation for the platform/program (stop before node 2)"
  - "target is the excluded internal host (beon-dev) — out of scope by policy"
opens:
  - "MODE=wapt|redteam (default wapt) — passed to bh-hunt-dispatch"
  - "BOX=blackbox|greybox (greybox requires SESSION_COOKIE)"
related_skills:
  bh-hunt-dispatch: "node 3 — the only stack-fingerprinting step in this graph"
  bh-hunt-source-leak: "first hunter to run; JS/source maps unlock the rest of the matrix"
  bh-hunt-spa-api: "SPA bundle → backend route map → broken access control"
  bh-hunt-auth-bypass: "authz surface; pairs with session, ato, jwt-crypto, mfa-bypass"

## CONTEXT

- `/new` is an ORCHESTRATOR. It creates state and routes work. It never sends a probe, never runs nuclei/ffuf/sqlmap itself, and never fabricates a finding.
- Every target-touching step is a `type: dispatch` node naming a real skill directory. If the directory is absent, the row is skipped with a recorded reason — never silently dropped.
- Phantom generators are prohibited. Workspace materialisation uses `mkdir`/`cat`/`ls` only. `grep -RnE 'tools/[a-z_]+\.py' .claude/skills/pa-new/` must return nothing.
- Artifact truth lives on disk: `$ENG/scope.txt`, `$ENG/recon/<host>.surface.md`, `$ENG/plan/coverage-matrix.csv`, `$ENG/evidence/_finding_bus.jsonl`. Do not recall any of them from memory.
- Findings are LLM output until a read-only verifier marks them `VERIFIED`. This skill may write `UNVERIFIED` records; it may never self-promote.
- Enforcement hooks are the authority: `require-recon` blocks a hunter with no surface file, `require-matrix` blocks unfilled rows, `gate-check` blocks `report/` writes. If a gate fails, fix the missing artifact — never work around the hook.
- Fleet dispatch is off during an engagement (`block-fleet`) and out-of-repo writes are off (`block-live-config`). Do the orchestration inline.

Variables:
```
$PLATFORM   platform name (hackerone|bugcrowd|intigriti|immunefi|direct|lab)
$PROGRAM    program slug
$ENGAGEMENT sanitised engagement name (default: $PLATFORM-$PROGRAM)
$ENG        ${ENG_DIR:-engagements/$ENGAGEMENT}
$TARGET     in-scope host, no scheme, no path
$ENDPOINT   path under test (default /)
$SESSION_COOKIE  greybox session cookie (never written to a report)
```

## GRAPH

### 1. WORKSPACE_GATE
type: gate
action: "Materialise the engagement skeleton with real file tools — mkdir/cat/ls only, no generator script"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  mkdir -p "$ENG"/{recon/raw,plan,findings,evidence/traffic,evidence/.raw,report}
  [ -f "$ENG/scope.txt" ] || cat > "$ENG/scope.txt" <<'EOF'
  # Scope — one in-scope host per line, no scheme, no path. '#' comments ignored.
  # AUTH: <authorised-by> <date>
  EOF
  [ -f "$ENG/plan/coverage-matrix.csv" ] || \
    echo 'host,skill,applicable,reason,status,finding_id' > "$ENG/plan/coverage-matrix.csv"
  : >> "$ENG/evidence/_finding_bus.jsonl"
  : >> "$ENG/evidence/_exhausted.jsonl"
  : >> "$ENG/trace.log"
  for d in recon plan findings evidence report; do
    ls -1d "$ENG/$d" >/dev/null 2>&1 || echo "MISSING: $d"
  done
  [ -d "$ENG/recon" ] && [ -d "$ENG/plan" ] && [ -d "$ENG/findings" ] \
    && [ -d "$ENG/evidence" ] && [ -d "$ENG/report" ] && echo PASS || echo FAIL
pass: "skeleton + scope.txt + empty matrix + finding bus present" → 2. SCOPE_GATE
fail: "mkdir denied (read-only fs, out-of-repo path)" → HALT — report the exact path; do not write outside the repo

### 2. SCOPE_GATE
type: gate
action: "Require an AUTH line and at least one host before any routing happens"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  [ -f "$ENG/scope.txt" ] || { echo "FAIL: no scope.txt"; exit 0; }
  grep -qE '^[[:space:]]*AUTH:[[:space:]]*[^<[:space:]]+[[:space:]]+[^<[:space:]]+' "$ENG/scope.txt" \
    && echo "AUTH_OK" || echo "AUTH_MISSING"
  grep -vE '^[[:space:]]*#|^[[:space:]]*$|^[[:space:]]*AUTH:' "$ENG/scope.txt" \
    | grep -vE '(:[0-9]+|/|\s)' | head -100
  grep -vcE '^[[:space:]]*#|^[[:space:]]*$|^[[:space:]]*AUTH:' "$ENG/scope.txt"
pass: "AUTH_OK and host count >= 1" → 3. DISPATCH_FINGERPRINT
fail: "AUTH_MISSING or zero hosts" → HALT — ask the operator for authorisation provenance and host list

### 3. DISPATCH_FINGERPRINT
type: dispatch
skill: bh-hunt-dispatch
args: "--target $TARGET --hosts $ENG/scope.txt --mode ${MODE:-wapt} --box ${BOX:-blackbox} --out $ENG/plan/fingerprint.json"
on_complete: → 4. SURFACE_GATE
on_fail: → 4. SURFACE_GATE (fingerprint unknown → every hunter row stays an applicable-candidate; never collapse the matrix on a failed fingerprint)
note: "Only stack-detection step in the graph. /new itself sends zero requests."

### 4. SURFACE_GATE
type: gate
action: "One recon surface file per scoped host must exist before any hunter is dispatched"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  hosts=$(grep -vcE '^[[:space:]]*#|^[[:space:]]*$|^[[:space:]]*AUTH:' "$ENG/scope.txt")
  surfaces=$(ls -1 "$ENG"/recon/*.surface.md 2>/dev/null | wc -l)
  echo "hosts=$hosts surfaces=$surfaces"
  for h in $(grep -vE '^[[:space:]]*#|^[[:space:]]*$|^[[:space:]]*AUTH:' "$ENG/scope.txt"); do
    [ -f "$ENG/recon/$h.surface.md" ] && echo "OK $h" || echo "NO_SURFACE $h"
  done
  [ "$surfaces" -ge 1 ] && [ "$surfaces" -eq "$hosts" ] && echo PASS || echo FAIL
pass: "every scoped host has recon/<host>.surface.md" → 5. MATRIX_GATE
fail: "missing surface → run scripts/recon.sh <host> for each host, then re-enter at 4; require-recon will block hunters anyway"

### 5. MATRIX_GATE
type: gate
action: "Coverage matrix complete: no blank applicable/reason cell, all 58 bh-hunt-* rows present"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  CSV="$ENG/plan/coverage-matrix.csv"
  total=$(grep -c . "$CSV")
  blank=$(grep -c ',,,,' "$CSV")
  aplicable=$(grep -c ',yes,' "$CSV")
  ondisk=$(ls -1 .claude/skills | grep -c '^bh-hunt-')
  echo "rows=$total blank=$blank applicable_yes=$aplicable hunters_on_disk=$ondisk"
  grep ',yes,' "$CSV" | cut -d, -f1,2 | sort -u > "$ENG/plan/dispatch-queue.txt"
  echo "queue=$(wc -l < "$ENG/plan/dispatch-queue.txt")"
  [ "$blank" -eq 0 ] && [ "$ondisk" -ge 58 ] && echo PASS || echo FAIL
pass: "zero blank rows and >= 58 hunter skills on disk" → 6. LOOP_HUNTERS
fail: "blank cells → fill applicable+reason for every row (scripts/matrix.sh rebuilds the grid); no dispatch until clean"

### 6. LOOP_HUNTERS
type: loop
over: "rows in $ENG/plan/coverage-matrix.csv where applicable=yes"
body: "for each (host, skill) in dispatch-queue.txt → 7. SKILL_EXIST_GUARD → 8. DISPATCH_ROW; on row completion append status + findings, then next row"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  grep ',yes,' "$ENG/plan/coverage-matrix.csv" | cut -d, -f1,2 | sort -u \
    > "$ENG/plan/dispatch-queue.txt"
  cut -d, -f2 "$ENG/plan/dispatch-queue.txt" | sort -u | while read -r s; do
    [ -d ".claude/skills/$s" ] || echo "PHANTOM_ROW $s"
  done
  wc -l < "$ENG/plan/dispatch-queue.txt"
until: "dispatch-queue.txt drained AND every dispatched row has status tested|blocked in the CSV AND evidence/_exhausted.jsonl holds one terminal entry per blocked row"
on_complete: → 9. AGGREGATE_FINDINGS
on_fail: "never abandon a row mid-flight — record status=blocked with the gate/error string, then continue the queue"

### 7. SKILL_EXIST_GUARD
type: gate
action: "Verify the row's skill is a real directory on disk before dispatch"
run: |
  [ -n "${SKILL:-}" ] || { echo "FAIL: SKILL unset"; exit 0; }
  if [ -d ".claude/skills/$SKILL" ] && [ -f ".claude/skills/$SKILL/SKILL.md" ]; then
    echo "PASS $SKILL"
    grep -m1 '^name:' ".claude/skills/$SKILL/SKILL.md"
  else
    echo "FAIL phantom-or-missing: $SKILL"
  fi
pass: "directory + SKILL.md exist" → 8. DISPATCH_ROW
fail: "mark row status=blocked reason=skill-not-on-disk; append to evidence/_exhausted.jsonl; → next row"

### 8. DISPATCH_ROW
type: dispatch
skill: "$SKILL"
args: "--target $TARGET --endpoint ${ENDPOINT:-/} ${SESSION_COOKIE:+--session $SESSION_COOKIE}  (adapt by class — see PAYLOADS › dispatch_args_by_class)"
on_complete: "append findings to $ENG/evidence/_finding_bus.jsonl as status=UNVERIFIED; set row status=tested; → next row"
on_fail: "set row status=blocked + reason; append terminal entry to $ENG/evidence/_exhausted.jsonl; → next row (single retry max, never an unbounded loop)"
note: "The dispatched skill owns all tooling and all validation. This node only passes context and records the outcome."

### 9. AGGREGATE_FINDINGS
type: aggregate
action: "Collect every UNVERIFIED finding the loop emitted, dedupe by host|skill|title, hand to verification"
from: "loop body results (rows with status=tested)"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  jq -s '
    map(. + {dupe_key: ((.host // "") + "|" + (.skill // "") + "|" + (.title // ""))})
    | group_by(.dupe_key)
    | map(.[0] + {corroborations: (length)})
  ' "$ENG/evidence/_finding_bus.jsonl" > "$ENG/findings/_dedup.json"
  jq -r '.[] | [.severity // "?", .host // "?", .skill // "?", (.title // "?")] | @tsv' \
    "$ENG/findings/_dedup.json"
  jq 'length' "$ENG/findings/_dedup.json"
→ 10. VERIFY_GATE

### 10. VERIFY_GATE
type: gate
action: "No finding enters the report without a verifier verdict and at least one evidence artifact"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  [ -f "$ENG/findings/_dedup.json" ] || { echo "FAIL: no aggregate"; exit 0; }
  unverified=$(jq '[.[] | select((.status // "") != "VERIFIED" and (.status // "") != "REJECTED")] | length' "$ENG/findings/_dedup.json")
  noevidence=$(jq '[.[] | select(((.evidence // []) | length) == 0)] | length' "$ENG/findings/_dedup.json")
  verified=$(jq '[.[] | select(.status == "VERIFIED")] | length' "$ENG/findings/_dedup.json")
  rejected=$(jq '[.[] | select(.status == "REJECTED")] | length' "$ENG/findings/_dedup.json")
  echo "verified=$verified rejected=$rejected unverified=$unverified no_evidence=$noevidence"
  [ "$unverified" -eq 0 ] && [ "$noevidence" -eq 0 ] && echo PASS || echo FAIL
pass: "every finding VERIFIED or REJECTED, none missing evidence" → 11. HANDOFF
fail: "return to 8 for the owning skill with the exact evidence gap; this node must never flip a status itself"

### 11. HANDOFF
type: aggregate
action: "Emit phase handoff JSON plus next-step routing — report build is /report, not this skill"
from: "VERIFIED findings only"
run: |
  ENG="${ENG_DIR:-engagements/$ENGAGEMENT}"
  jq -c --arg eng "$ENG" '{
    done: ["workspace","scope","fingerprint","surface","matrix","dispatch-loop","aggregate","verify"],
    state: {engagement: $eng, verified: ([.[]|select(.status=="VERIFIED")]|length),
            rejected: ([.[]|select(.status=="REJECTED")]|length)},
    next: (if ([.[]|select(.status=="VERIFIED")]|length) > 0
           then ["/report bounty","scripts/gate-check.sh"]
           else ["/hunt <target> --vuln-class <class>","/resume <target>"] end),
    files: ["scope.txt","plan/coverage-matrix.csv","findings/_dedup.json","evidence/_finding_bus.jsonl"],
    open_q: []
  }' "$ENG/findings/_dedup.json" | tee "$ENG/HANDOFF.json"
note: "Do not write report/ here — gate-report blocks it until scripts/gate-check.sh exits 0."

## PAYLOADS

### workspace_skeleton
context: "Directories and seed files the gate creates — mirrors ENGAGEMENT_WORKFLOW.md, nothing else"
values: |
  engagements/$ENGAGEMENT/{recon/raw,plan,findings,evidence/traffic,evidence/.raw,report}
  scope.txt                     # one host per line + AUTH: <who> <when>
  plan/coverage-matrix.csv      # header: host,skill,applicable,reason,status,finding_id
  plan/dispatch-queue.txt       # host,skill rows where applicable=yes
  plan/fingerprint.json         # written by bh-hunt-dispatch (node 3)
  findings/_dedup.json          # written by aggregate (node 9)
  evidence/_finding_bus.jsonl   # append-only, one JSON object per finding
  evidence/_exhausted.jsonl     # append-only terminal record per blocked row
  trace.log                     # node transitions, one line each
  HANDOFF.json                  # compact single-line handoff

### scope_template
context: "scope.txt contract enforced by nodes 2 and 4 plus the require-recon hook"
values: |
  # Scope — one in-scope host per line, no scheme, no path. '#' comments ignored.
  # AUTH: Jane Roe (security@client.example) 2026-12-07
  app.example.com
  api.example.com
  admin.example.com

### dispatch_args_by_class
context: "Arg adapter used by node 8 — pick the class from the skill name; never pass a cookie to a host-level hunter"
values: |
  authz/PII  bh-hunt-idor bh-hunt-ato bh-hunt-session bh-hunt-auth-bypass bh-hunt-mfa-bypass
             bh-hunt-forgot-password bh-hunt-oauth bh-hunt-saml bh-hunt-jwt-crypto
             → --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE
  API/spec   bh-hunt-graphql bh-hunt-fintech-graphql bh-hunt-spa-api bh-hunt-shadow-api
             bh-hunt-api-misconfig bh-hunt-grpc bh-hunt-websocket
             → --target $TARGET --endpoint ${ENDPOINT:-/graphql}
  host-level bh-hunt-subdomain bh-hunt-tls-network bh-hunt-ntlm-info bh-hunt-cloud-misconfig
             bh-hunt-cicd bh-hunt-k8s bh-hunt-sharepoint
             → --target $TARGET
  injection  bh-hunt-sqli bh-hunt-nosqli bh-hunt-ldap bh-hunt-ssti bh-hunt-xxe bh-hunt-lfi
             bh-hunt-rce bh-hunt-deserialization bh-hunt-http-smuggling bh-hunt-cache-poison
             → --target $TARGET --endpoint $ENDPOINT
  default    everything else → --target $TARGET --endpoint ${ENDPOINT:-/}

### fingerprint_signals
context: "Signal → hunter routing used to fill applicable=yes. Mark no + reason where the signal is absent; never blanket-yes."
values: |
  baseline web     bh-hunt-api-misconfig bh-hunt-business-logic bh-hunt-cache-poison
                   bh-hunt-captcha-bypass bh-hunt-clickjacking bh-hunt-cors bh-hunt-csrf
                   bh-hunt-deserialization bh-hunt-dom bh-hunt-exceptional-conditions
                   bh-hunt-file-upload bh-hunt-host-header bh-hunt-html-injection
                   bh-hunt-http-smuggling bh-hunt-idor bh-hunt-lfi bh-hunt-misc
                   bh-hunt-open-redirect bh-hunt-race-condition bh-hunt-rce
                   bh-hunt-shadow-api bh-hunt-source-leak bh-hunt-spa-api bh-hunt-ssrf
                   bh-hunt-subdomain bh-hunt-ssti bh-hunt-tls-network bh-hunt-websocket
                   bh-hunt-xss bh-hunt-xxe
  auth surface     bh-hunt-ato bh-hunt-auth-bypass bh-hunt-brute-force
                   bh-hunt-forgot-password bh-hunt-jwt-crypto bh-hunt-ldap
                   bh-hunt-mfa-bypass bh-hunt-oauth bh-hunt-saml bh-hunt-session
  data layer       bh-hunt-fintech-graphql bh-hunt-graphql bh-hunt-grpc
                   bh-hunt-nosqli bh-hunt-sqli
  stack-matched    bh-hunt-aspnet bh-hunt-cicd bh-hunt-cloud-misconfig bh-hunt-k8s
                   bh-hunt-laravel bh-hunt-nextjs bh-hunt-nodejs bh-hunt-ntlm-info
                   bh-hunt-sharepoint bh-hunt-springboot
  AI features      bh-hunt-llm-ai bh-hunt-rag-vector

### finding_record_schema
context: "Exact JSON node 8 appends — verifier and aggregate depend on these keys"
values: |
  {"host":"app.example.com","skill":"bh-hunt-idor","title":"IDOR on /api/invoices/{id}",
   "severity":"High","status":"UNVERIFIED","endpoint":"/api/invoices/1042",
   "evidence":["evidence/traffic/idor-1042.txt"],"chain":["bh-hunt-ato"],
   "reported_at":"2026-12-07T10:00:00Z"}

### queue_queries
context: "Read-only queue inspection with grep/cut/jq — no attack tooling"
values: |
  grep ',yes,' "$ENG/plan/coverage-matrix.csv" | cut -d, -f1,2 | sort -u
  cut -d, -f2 "$ENG/plan/dispatch-queue.txt" | sort | uniq -c
  jq -r '.[] | select(.status=="UNVERIFIED") | .skill' "$ENG/findings/_dedup.json"
  grep -c ',yes,' "$ENG/plan/coverage-matrix.csv"

### engagement_type_setup
context: "Extra preconditions keyed by --type; surface them in the node 11 note, do not invent files"
values: |
  web-app      nothing beyond scope + recon
  api          API token(s) or test tenant; ENDPOINT set to a versioned base (/v1)
  mobile       device/emulator + Frida; pair with bh-apk-redteam-pipeline or bh-ios-redteam-pipeline
  smart-contract  chain fork/RPC URL + funded test key; pair with bh-web3-audit
  ai-feature   sandbox LLM account; OOB collector for exfil proofs (bh-hunt-llm-ai)

## VALIDATION

Before the handoff is accepted, answer ALL:

1. **Authorisation is written down.** `scope.txt` has a real `AUTH:` line and hosts with no scheme/path. Missing AUTH → stop at node 2; never infer consent from a program name.
2. **Nothing was dispatched that is not on disk.** Node 7 checks `.claude/skills/$SKILL/SKILL.md` for every row. `grep -Rn 'PHANTOM_ROW' "$ENG/trace.log"` must be empty at handoff.
3. **Matrix is complete, not sampled.** Every row has applicable+reason; `grep -c ',,,,' "$ENG/plan/coverage-matrix.csv"` returns 0. A skipped row without a reason is an incomplete engagement.
4. **The orchestrator sent no traffic.** This skill's run blocks use only `mkdir`, `cat`, `ls`, `grep`, `cut`, `sort`, `jq`, `wc`, `sed`, `tee`. Any probe must come from a dispatched skill. `grep -RnE 'tools/[a-z_]+\.py' .claude/skills/pa-new/` returns nothing.
5. **Findings are evidence-backed and UNVERIFIED until adjudicated.** Every bus record has a non-empty `evidence[]` path that exists on disk (`ls "$ENG/${p}"`). Node 10 counts zero unverified before PASS.
6. **Dedupe kept corroboration counts.** If the same host|skill|title appears twice, `corroborations > 1` — do not present it as two findings.
7. **Handoff is machine-readable.** `HANDOFF.json` parses (`jq . "$ENG/HANDOFF.json"`), is a single line, and carries no secrets — strip `$SESSION_COOKIE` and tokens from any evidence path it references.
8. **Scope boundary held.** No host outside `scope.txt` was queued. Re-check: `cut -d, -f1 "$ENG/plan/dispatch-queue.txt" | sort -u` is a subset of the scope hosts.

## CHAINS

| From this stage | Chain to | Combined impact |
|---|---|---|
| bh-hunt-source-leak finds a JS bundle | bh-hunt-spa-api → bh-hunt-shadow-api | Whole hidden backend route map → unauth/broken-authz API → mass data exposure |
| bh-hunt-fingerprint names a framework | the matching stack hunter (aspnet/laravel/nextjs/springboot/nodejs/sharepoint) | Version-specific CVE path → pre-auth RCE |
| bh-hunt-idor on an object id | bh-hunt-ato (password/email change object) | Cross-tenant object write → account takeover |
| bh-hunt-session shows no regeneration | bh-hunt-csrf + bh-hunt-xss | Fixation/CSRF-modelled cookie theft → persistent ATO |
| bh-hunt-forgot-password token leak | bh-hunt-ato + bh-hunt-host-header | Reset-link poisoning or token replay → ATO without MFA |
| bh-hunt-subdomain dangling CNAME | bh-hunt-oauth redirect_uri / bh-hunt-cache-poison | Auth-code theft or edge-cached poisoning on a trusted origin |
| bh-hunt-graphql introspection open | bh-hunt-fintech-graphql / bh-hunt-idor | Money-movement mutation or cross-tenant query → financial impact |
| bh-hunt-llm-ai tool-use exfil | bh-hunt-rag-vector | Persistent corpus poisoning → cross-session data exfil |
| bh-hunt-cloud-misconfig public bucket | bh-hunt-cicd + bh-hunt-k8s | Build/registry credentials → pipeline compromise → supply chain |
| Two VERIFIED findings on one host | `/chain` orchestrator | Multi-step chain escalated to Critical before reporting |

## REFERENCES

- `ENGAGEMENT_WORKFLOW.md` — phase order recon → matrix → checkpoint → attack → verify → gate → report → close
- `scripts/new-engagement.sh`, `scripts/recon.sh`, `scripts/matrix.sh`, `scripts/gate-check.sh` — the real workspace/recon/matrix/gate mechanics this graph gates on
- `.claude/hooks/` (`require-recon`, `require-matrix`, `gate-report`, `block-fleet`, `block-live-config`) — enforced preconditions
- `.claude/skills/bh-hunt-dispatch/SKILL.md` — fingerprinting contract consumed at node 3
- `.claude/skills/bh-bb-methodology/SKILL.md` — non-linear hunting workflow this orchestrator sequences
- OWASP Web Security Testing Guide v4.2 — test-category coverage used to sanity-check the matrix
- PTES / NIST SP 800-115 — engagement scoping, authorisation and reporting structure
- PortSwigger Web Security Academy + HackTricks + PayloadsAllTheThings — per-hunter technique sources
- HackerOne public hacktivity — calibration for the severity values carried in the finding bus

<!-- orchestration contract: every dispatch names a real .claude/skills/bh-hunt-* directory;
     this file must contain no generator-script invocation and no direct attack tooling. -->
