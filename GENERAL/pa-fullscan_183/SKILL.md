---
name: fullscan
description: "Orchestration-only full security assessment. Reads the engagement scope, coverage matrix and recon surface, then dispatches bh-hunt-* skills in precedence waves, gates on coverage completion, aggregates and verifies findings. NEVER runs attack tools itself — every probe belongs to a dispatched hunter skill."
sources: claude_skills, internal_methodology
report_count: 4
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "target has crown jewels: auth, tenant data, billing, admin, integrations, uploads, webhooks, exports, AI/tool surfaces, source/repo exposure"
  - "an active engagement exists (engagements/<name>/.active) with a filled scope.txt"
  - "recon surface mapped for the target host (recon/<host>.surface.md)"
  - "coverage matrix built and populated (plan/coverage-matrix.csv)"
requires:
  - "target is a host listed in engagements/<active>/scope.txt"
  - "$TARGET exported; $ENDPOINT / $SESSION_COOKIE optional per dispatched skill"
  - "bh-hunt-* skills present on disk under .claude/skills/"
  - "target reachable from the engagement egress (liveness healthy>0)"
skip_if:
  - "target host not in scope.txt"
  - "no surface file and recon cannot produce one"
  - "every applicable=yes matrix row already has status tested|not-vulnerable|finding"
related_skills:
  bh-hunt-dispatch: "Fingerprints the target and selects the applicable hunter set"
  bh-web2-recon: "Produces the surface file this skill gates on (recon only, no attack)"
  pa-hunt: "Single-class manual hunting — fullscan dispatches, pa-hunt drills"
  pa-autopilot: "Autonomous sibling — same hunter fleet, different termination contract"
  pa-report: "Consumes VERIFIED findings aggregated by node 10"
  bh-report-writing: "Owns the written report body once a finding is VERIFIED"
  validator: "Adversarial review gate applied to each aggregated finding"

## ORCHESTRATION CONTRACT

- **This skill never attacks.** No payload is sent from a `run:` block here. Every probe is owned by the dispatched `bh-hunt-*` skill, which carries its own payloads and its own validation section.
- **`run:` blocks do bookkeeping only**: existence gates, matrix queries, dispatch-list computation, evidence aggregation. Allowed tools: `[ ]`, `cat`, `ls`, `grep`, `awk`, `jq`, `curl` (liveness only), `httpx` (liveness only), `nuclei` (never — nuclei output is a lead, not a fullscan artifact), `python3 -c`.
- **One dispatch = one skill = one matrix row.** A dispatched skill writes its own evidence; fullscan records only the row status and the finding pointer.
- **Never dispatch against an unmapped endpoint.** The surface file is the allowlist (enforced by `require-recon`).
- **No citing any tool output that was not produced by a real, installed binary.** If a probe cannot be run, the row is `not-vulnerable` with a reason, never an invented result.
- **Findings are leads until VERIFIED.** Node 11 blocks report assembly until every finding file carries `status: VERIFIED` or `status: REJECTED`.

## GRAPH

### 1. GATE_ENGAGEMENT
type: gate
action: "Confirm exactly one active engagement with a non-empty scope.txt"
run: |
  ACTIVE=$(cat .active 2>/dev/null | tr -d '[:space:]')
  [ -n "$ACTIVE" ] && [ -s "engagements/$ACTIVE/scope.txt" ] && echo PASS || echo FAIL
pass: "engagement dir + scope.txt present" → 2. GATE_TARGET_SCOPE
fail: "no active engagement" → 14. ABORT_NO_ENGAGEMENT
note: "ENG shorthand used below: engagements/$(cat .active)"

### 2. GATE_TARGET_SCOPE
type: gate
action: "Assert $TARGET is a literal line in scope.txt (comment/AUTH lines excluded)"
run: |
  ENG="engagements/$(cat .active)"
  grep -vE '^\s*#|^\s*$|^\s*AUTH:' "$ENG/scope.txt" | grep -qxF "$TARGET" && echo PASS || echo FAIL
pass: "$TARGET is in scope" → 3. GATE_SURFACE_EXISTS
fail: "target out of scope — do not probe" → 15. ABORT_OUT_OF_SCOPE
note: "Never infer scope from neighbours or from a previous run's artifact"

### 3. GATE_SURFACE_EXISTS
type: gate
action: "Check the recon surface this skill must dispatch against exists and is non-trivial"
run: |
  ENG="engagements/$(cat .active)"
  S="$ENG/recon/$TARGET.surface.md"
  [ -s "$S" ] && [ "$(grep -cE '^[-*] |^### ' "$S")" -ge 5 ] && echo PASS || echo FAIL
pass: "surface exists with ≥5 mapped lines" → 5. GATE_MATRIX_EXISTS
fail: "no usable surface" → 4. DISPATCH_RECON
note: "recon/<host>.surface.md is engagement-relative shorthand for $ENG/recon/<host>.surface.md"

### 4. DISPATCH_RECON
type: dispatch
skill: bh-web2-recon
args: "--target $TARGET --surface-only"
run: |
  # Liveness pre-check only — no attack surface is touched before the surface file exists.
  curl -s -o /dev/null -w '%{http_code}\n' --max-time 15 "https://$TARGET/"
on_complete: → 3. GATE_SURFACE_EXISTS  (re-gate; do not fall through on FAIL)
on_fail: → 16. ABORT_NO_SURFACE
note: "bh-web2-recon owns discovery; fullscan only waits for the artifact"

### 5. GATE_MATRIX_EXISTS
type: gate
action: "Confirm the coverage matrix exists and already has rows for $TARGET"
run: |
  ENG="engagements/$(cat .active)"
  C="$ENG/plan/coverage-matrix.csv"
  [ -s "$C" ] && grep -q "^$TARGET," "$C" && echo PASS || echo FAIL
pass: "matrix present with rows for $TARGET" → 7. GATE_MATRIX_POPULATED
fail: "matrix missing for this host" → 6. DISPATCH_SKILL_SELECT
note: "scripts/matrix.sh builds rows per skill per host; nothing here invents rows"

### 6. DISPATCH_SKILL_SELECT
type: dispatch
skill: bh-hunt-dispatch
args: "--target $TARGET --mode ${MODE:-wapt} --surface $ENG/recon/$TARGET.surface.md"
on_complete: → 7. GATE_MATRIX_POPULATED
on_fail: → 16. ABORT_NO_SURFACE
note: "Dispatch decides WHICH hunters apply (platform fingerprint → skill set). It does not test."

### 7. GATE_MATRIX_POPULATED
type: gate
action: "Every matrix row for $TARGET must carry applicable=yes|no AND a reason"
run: |
  ENG="engagements/$(cat .active)"
  python3 -c '
import csv,sys
rows=[r for r in csv.reader(open(sys.argv[1]))][1:]
bad=[r for r in rows if len(r)>=4 and r[0].strip()==sys.argv[2]
     and (r[2].strip()=="" or r[3].strip()=="")]
print("PASS" if not bad else "FAIL")
print("unfilled=%d" % len(bad))
' "$ENG/plan/coverage-matrix.csv" "$TARGET"
pass: "no unfilled rows (prints PASS)" → 8. LOOP_DISPATCH_CLASSES
fail: "unfilled applicable/reason rows" → 16. ABORT_MATRIX
note: "Reason text is the audit trail for every applicable=no decision"

### 8. LOOP_DISPATCH_CLASSES
type: loop
over: "skills from the coverage matrix where applicable=yes for $TARGET"
run: |
  ENG="engagements/$(cat .active)"
  python3 -c '
import csv,sys
rows=[r for r in csv.reader(open(sys.argv[1]))][1:]
for r in rows:
    if len(r)>=5 and r[0].strip()==sys.argv[2] and r[2].strip().lower()=="yes":
        if r[4].strip()=="" :
            print(r[1].strip())
' "$ENG/plan/coverage-matrix.csv" "$TARGET" > /tmp/fullscan-$TARGET.dispatch.txt
  echo "pending=$(wc -l < /tmp/fullscan-$TARGET.dispatch.txt)"
body: |
  Dispatch each pending skill exactly once, in the wave order below, stopping a wave
  when its predecessor wave has no untested applicable rows left. Precedence exists so
  a cheap credential/authz primitive is found before expensive blind injection grinds —
  and so a discovered primitive can be handed to the skills that chain from it.

  W0 — orientation (map before you hit)
    bh-hunt-dispatch        --target $TARGET --mode ${MODE:-wapt}
    bh-hunt-shadow-api      --target $TARGET
    bh-hunt-source-leak     --target $TARGET
    bh-hunt-spa-api         --target $TARGET

  W1 — identity and access (highest impact per probe)
    bh-hunt-auth-bypass     --target $TARGET --endpoint $ENDPOINT
    bh-hunt-ato             --target $TARGET
    bh-hunt-session         --target $TARGET
    bh-hunt-mfa-bypass      --target $TARGET
    bh-hunt-forgot-password --target $TARGET
    bh-hunt-brute-force     --target $TARGET
    bh-hunt-captcha-bypass  --target $TARGET
    bh-hunt-jwt-crypto      --target $TARGET
    bh-hunt-oauth           --target $TARGET
    bh-hunt-saml            --target $TARGET
    bh-hunt-csrf            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-cors            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-clickjacking    --target $TARGET
    bh-hunt-ntlm-info       --target $TARGET

  W2 — injection and code execution
    bh-hunt-sqli            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-nosqli          --target $TARGET --endpoint $ENDPOINT
    bh-hunt-ldap            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-ssti            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-rce             --target $TARGET --endpoint $ENDPOINT
    bh-hunt-deserialization --target $TARGET
    bh-hunt-xxe             --target $TARGET --endpoint $ENDPOINT
    bh-hunt-lfi             --target $TARGET --endpoint $ENDPOINT
    bh-hunt-http-smuggling  --target $TARGET
    bh-hunt-host-header     --target $TARGET
    bh-hunt-cache-poison    --target $TARGET
    bh-hunt-open-redirect   --target $TARGET
    bh-hunt-xss             --target $TARGET --endpoint $ENDPOINT
    bh-hunt-html-injection  --target $TARGET --endpoint $ENDPOINT
    bh-hunt-dom             --target $TARGET

  W3 — access control, data and API surface
    bh-hunt-idor            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-graphql         --target $TARGET
    bh-hunt-fintech-graphql --target $TARGET
    bh-hunt-grpc            --target $TARGET
    bh-hunt-api-misconfig   --target $TARGET --endpoint $ENDPOINT
    bh-hunt-business-logic  --target $TARGET
    bh-hunt-race-condition  --target $TARGET --endpoint $ENDPOINT
    bh-hunt-file-upload     --target $TARGET
    bh-hunt-ssrf            --target $TARGET --endpoint $ENDPOINT
    bh-hunt-websocket       --target $TARGET
    bh-hunt-subdomain       --target $TARGET
    bh-hunt-tls-network     --target $TARGET
    bh-hunt-cloud-misconfig --target $TARGET
    bh-hunt-cicd            --target $TARGET

  W4 — platform and framework specific
    bh-hunt-aspnet          --target $TARGET
    bh-hunt-laravel         --target $TARGET
    bh-hunt-springboot      --target $TARGET
    bh-hunt-nextjs          --target $TARGET
    bh-hunt-nodejs          --target $TARGET
    bh-hunt-sharepoint      --target $TARGET
    bh-hunt-k8s             --target $TARGET

  W5 — data, AI and residual classes
    bh-hunt-llm-ai               --target $TARGET
    bh-hunt-rag-vector           --target $TARGET
    bh-hunt-exceptional-conditions --target $TARGET --endpoint $ENDPOINT
    bh-hunt-misc                 --target $TARGET

  After each dispatch, record the outcome on that skill's matrix row:
    status: tested | not-vulnerable | finding   (+ finding_id when finding)
  A skill with no applicable endpoint on this host is closed as
    status: not-vulnerable   reason: "no <class> surface in recon/$TARGET.surface.md"

until: "all applicable skills tested — /tmp/fullscan-$TARGET.dispatch.txt is empty"
→ 9. GATE_COVERAGE_COMPLETE

### 9. GATE_COVERAGE_COMPLETE
type: gate
action: "Every applicable=yes row for $TARGET has a status"
run: |
  ENG="engagements/$(cat .active)"
  python3 -c '
import csv,sys
ok=("tested","not-vulnerable","finding")
rows=[r for r in csv.reader(open(sys.argv[1]))][1:]
pending=[r[1] for r in rows if len(r)>=5 and r[0].strip()==sys.argv[2]
         and r[2].strip().lower()=="yes" and r[4].strip().lower() not in ok]
print("PASS" if not pending else "FAIL")
print("pending=" + ",".join(pending))
' "$ENG/plan/coverage-matrix.csv" "$TARGET"
pass: "prints PASS (no pending rows)" → 10. AGGREGATE_FINDINGS
fail: "prints FAIL with pending skill names" → 8. LOOP_DISPATCH_CLASSES
note: "Re-enter the loop; also the hook for scripts/gate-check.sh at close"

### 10. AGGREGATE_FINDINGS
type: aggregate
action: "Collect every finding produced by the dispatched skills for $TARGET"
run: |
  ENG="engagements/$(cat .active)"
  ls "$ENG/findings"/*.md 2>/dev/null
  grep -l "^status:" "$ENG/findings"/*.md 2>/dev/null | wc -l
  # Dedupe key: host + class + endpoint + parameter. Same root cause, one report.
  grep -hE '^(host|skill|endpoint|parameter):' "$ENG/findings"/*.md 2>/dev/null \
    | sort | uniq -c | awk '$1>1{print "DUP-CANDIDATE:",$0}'
  # Machine-readable bus written by the dispatched skills
  [ -s "$ENG/evidence/_finding_bus.jsonl" ] && \
    jq -r 'select(.status=="VERIFIED" or .status=="UNVERIFIED") | [.id,.skill,.severity,.status] | @tsv' \
      "$ENG/evidence/_finding_bus.jsonl"
from: "loop body results (findings/*.md + evidence/_finding_bus.jsonl)"
on_complete: → 11. GATE_FINDINGS_VERIFIED
on_empty: → 13. CLOSE_COVERAGE
note: "Aggregation only — fullscan never re-tests a finding to make it true.
      No finding files at all means every applicable row is tested|not-vulnerable → ledger."

### 11. GATE_FINDINGS_VERIFIED
type: gate
action: "Every aggregated finding must be VERIFIED or REJECTED by the read-only verifier"
run: |
  ENG="engagements/$(cat .active)"
  bad=0
  for f in "$ENG"/findings/*.md; do
    [ -f "$f" ] || continue
    grep -qE '^status:[[:space:]]*(VERIFIED|REJECTED)' "$f" || { echo "UNVERIFIED: $f"; bad=1; }
  done
  [ "$bad" = 0 ] && echo PASS || echo FAIL
pass: "all findings carry VERIFIED|REJECTED" → 12. WRITE_FINDING
fail: "any finding still UNVERIFIED" → 10. AGGREGATE_FINDINGS
note: "The report is built from VERIFIED only; gate-report blocks report/ writes until scripts/gate-check.sh exits 0"

### 12. WRITE_FINDING
type: report
severity: High
title: "Fullscan: {class} on {host}{endpoint}"
action: "Emit one finding record per deduped VERIFIED finding; hand the body to bh-report-writing"
evidence:
  - "finding file under engagements/<active>/findings/ with status: VERIFIED"
  - "the dispatched skill's own proof artifact (browser PoC, curl req/resp, OOB callback, screenshot)"
  - "coverage matrix row pointing at the finding id"
note: |
  Severity is inherited from the dispatched skill's own severity_guide — fullscan does not
  invent severity. Critical: auth bypass / ATO / RCE / cross-tenant data. High: credential or
  token theft, arbitrary file read, SSRF reaching metadata. Medium: config, clickjacking,
  enumeration. Informational: hardening gaps with no demonstrated impact.
on_complete: → 13. CLOSE_COVERAGE  (ledger is always written, findings or not)

### 13. CLOSE_COVERAGE
type: report
severity: none
action: "No VERIFIED findings — write the coverage ledger and close the host"
run: |
  ENG="engagements/$(cat .active)"
  {
    echo "host: $TARGET"
    echo "closed: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "dispatched: $(wc -l < /tmp/fullscan-$TARGET.dispatch.txt 2>/dev/null || echo 0) pending at close"
    echo "tested: $(grep -c ",tested," "$ENG/plan/coverage-matrix.csv" 2>/dev/null || echo 0)"
    echo "not-vulnerable: $(grep -c ",not-vulnerable," "$ENG/plan/coverage-matrix.csv" 2>/dev/null || echo 0)"
    echo "findings: $(grep -c ",finding," "$ENG/plan/coverage-matrix.csv" 2>/dev/null || echo 0)"
  } > "$ENG/evidence/fullscan-$TARGET.ledger.txt"
  cat "$ENG/evidence/fullscan-$TARGET.ledger.txt"
note: "Ledger records tested / not-vulnerable / finding counts — never an untested class as 'clean'"

### 14. ABORT_NO_ENGAGEMENT
type: report
severity: none
action: "Stop. No active engagement — nothing is in scope, nothing may be touched."
note: "Remedy: scripts/new-engagement.sh <name>, fill scope.txt, freeze baseline."

### 15. ABORT_OUT_OF_SCOPE
type: report
severity: none
action: "Stop. $TARGET is not a line in scope.txt. Do not probe, do not dispatch."
note: "If the host is genuinely in scope, scope.txt is wrong — fix the file, do not route around it."

### 16. ABORT_NO_SURFACE / ABORT_MATRIX
type: report
severity: none
action: "Stop the wave. Missing surface or unfilled matrix rows — the prerequisites are not met."
note: "Remedy: scripts/recon.sh <host> for surface; scripts/matrix.sh + fill applicable/reason for matrix."

## PAYLOADS

### dispatch_brief
context: "JSON brief handed to every dispatched skill (repo brief-format contract)"
values: |
  {
    "task": "hunt class X on host H over the mapped surface",
    "input_format": "markdown",
    "output_format": "json",
    "output_schema": {
      "skill": "bh-hunt-sqli", "host": "string", "endpoint": "string",
      "status": "finding|not-vulnerable|blocked",
      "severity": "Critical|High|Medium|Low|Info|null",
      "finding_id": "string|null",
      "evidence_path": "string|null",
      "reason": "string"
    },
    "constraints": {
      "in_scope_only": true,
      "surface_allowlist": "engagements/<active>/recon/<host>.surface.md",
      "no_out_of_repo_writes": true,
      "real_tooling_only": true
    }
  }

### matrix_dispatch_list
context: "Compute the pending dispatch list from the coverage matrix (quote-safe)"
values: |
  ENG="engagements/$(cat .active)"
  python3 -c '
  import csv,sys
  rows=[r for r in csv.reader(open(sys.argv[1]))][1:]
  for r in rows:
      if len(r)>=5 and r[0].strip()==sys.argv[2] and r[2].strip().lower()=="yes" and r[4].strip()=="":
          print(r[1].strip())
  ' "$ENG/plan/coverage-matrix.csv" "$TARGET"

### wave_order
context: "Precedence rationale — cheap high-impact primitives before blind grinds"
values: |
  W0 orientation : bh-hunt-dispatch, bh-hunt-shadow-api, bh-hunt-source-leak, bh-hunt-spa-api
  W1 identity    : auth-bypass, ato, session, mfa-bypass, forgot-password, brute-force,
                   captcha-bypass, jwt-crypto, oauth, saml, csrf, cors, clickjacking, ntlm-info
  W2 injection   : sqli, nosqli, ldap, ssti, rce, deserialization, xxe, lfi, http-smuggling,
                   host-header, cache-poison, open-redirect, xss, html-injection, dom
  W3 access/data : idor, graphql, fintech-graphql, grpc, api-misconfig, business-logic,
                   race-condition, file-upload, ssrf, websocket, subdomain, tls-network,
                   cloud-misconfig, cicd
  W4 platform    : aspnet, laravel, springboot, nextjs, nodejs, sharepoint, k8s
  W5 residual    : llm-ai, rag-vector, exceptional-conditions, misc

### liveness_gate
context: "Reachability check before dispatching a wave (bookkeeping, not an attack)"
values: |
  curl -s -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 15 "https://$TARGET/"
  httpx -silent -u "https://$TARGET" -status-code -title -tech-detect

### finding_aggregate
context: "Dedupe and aggregate dispatched-skill output"
values: |
  ENG="engagements/$(cat .active)"
  ls "$ENG/findings"/*.md
  grep -hE '^(host|skill|endpoint|parameter):' "$ENG/findings"/*.md | sort | uniq -c | awk '$1>1'
  jq -r 'select(.status=="VERIFIED") | [.id,.skill,.severity] | @tsv' "$ENG/evidence/_finding_bus.jsonl"

### coverage_ledger
context: "Close-the-host ledger written by node 13"
values: |
  {"host":"$TARGET","closed":"<iso8601>","tested":0,"not_vulnerable":0,
   "findings":0,"verified":0,"exhausted":[],"untested_risk":[]}

## VALIDATION

Before emitting any finding, answer ALL:

1. **Gate chain clean.** Nodes 1→2→3→5→7→9 each printed PASS. A finding that appeared while a gate printed FAIL is not reportable — the dispatch was out of contract.
2. **Surface-mapped.** The endpoint in the finding appears in `recon/$TARGET.surface.md`. Endpoints found by a dispatched skill are re-mapped into the surface before they count.
3. **Dispatched, not improvised.** The finding carries the skill name and matrix row that produced it. Evidence that cannot name its owning skill is refused.
4. **Real artifact.** Browser PoC, request/response pair, OOB callback log, or screenshot exists under `evidence/`. A severity with no artifact is a lead.
5. **VERIFIED by the read-only verifier.** `status: VERIFIED` in the finding file. `UNVERIFIED` never enters the report.
6. **Deduped by root cause.** `host + class + endpoint + parameter`. Ten payloads against one broken object is one finding, not ten.
7. **Severity inherited, not invented.** Copied from the dispatched skill's `severity_guide`, adjusted only by demonstrated impact.

False positives:
- Discovery-tool noise (a fingerprint, a header, a version banner) promoted to a finding without a dispatched skill proving impact
- `applicable=no` rows reported as "tested clean" — they are untested risk and must be listed as such
- A finding whose evidence path does not exist
- The same root cause filed once per payload

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Source/JS leak (W0) | bh-hunt-spa-api / bh-hunt-shadow-api → hidden backend routes | Unauthenticated API behind an authenticated UI |
| Leaked secret in bundle (W0) | bh-hunt-cloud-misconfig / bh-hunt-cicd | Cloud or pipeline takeover from a committed key |
| Auth bypass (W1) | bh-hunt-ato → password/email change without step-up | Persistent account takeover |
| MFA gap (W1) | bh-hunt-session + bh-hunt-jwt-crypto | ATO that survives re-login |
| CORS credentialed read (W1) | bh-hunt-csrf → token theft → forged state change | Cross-origin action as the victim |
| Open redirect (W2) | bh-hunt-host-header / bh-hunt-oauth | Reset-token or auth-code theft → ATO |
| XSS on a trusted origin (W2) | bh-hunt-dom / bh-hunt-spa-api | Client-side auth bypass, token exfiltration |
| SSRF (W3) | bh-hunt-cloud-misconfig → IMDS credentials | Cloud pivot from a URL parameter |
| IDOR read (W3) | bh-hunt-business-logic → same ID on a state change | Cross-tenant write, not just read |
| GraphQL field gap (W3) | bh-hunt-idor / bh-hunt-fintech-graphql | Money movement or cross-tenant data |
| Upload primitive (W3) | bh-hunt-rce / bh-hunt-xxe | Code execution via document parser |
| Race condition (W3) | bh-hunt-business-logic (coupon/credit double-spend) | Direct financial loss |
| Framework fingerprint (W4) | bh-hunt-deserialization / bh-hunt-sqli | Known-CVE chain on an EoL component |
| LLM tool access (W5) | bh-hunt-rag-vector / bh-hunt-ssrf | Indirect injection → internal fetch |

## REFERENCES

- `.claude/skills/bh-hunt-*/SKILL.md` — the hunter fleet this skill dispatches (own payloads, own validation)
- `.claude/skills/bh-hunt-dispatch/SKILL.md` — platform fingerprint → skill-set selection
- `.claude/skills/bh-web2-recon/SKILL.md` — surface discovery that node 3/4 gate on
- `.claude/skills/validator/SKILL.md` — adversarial review applied to each aggregated finding
- `.claude/skills/bh-report-writing/SKILL.md` — report body for VERIFIED findings
- `ENGAGEMENT_WORKFLOW.md` — the enforced recon → matrix → checkpoint → attack → verify → gate → report order
- `scripts/new-engagement.sh`, `scripts/recon.sh`, `scripts/matrix.sh`, `scripts/checkpoint.sh`, `scripts/gate-check.sh`
- `engagements/<active>/scope.txt`, `plan/coverage-matrix.csv`, `recon/<host>.surface.md`, `findings/`, `evidence/`
- `curl -s -o /dev/null -w '%{http_code}'`, `httpx -silent -u`, `jq`, `grep`, `awk`, `python3 -c` — bookkeeping only
- CVSS 3.1 — severity inherited from the dispatched skill's guide, never re-derived here

---
