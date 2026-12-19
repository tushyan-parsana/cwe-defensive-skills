---
name: chain
description: "Build deep exploit chains — orchestration skill. Given bug A, seeds a capability graph from recon + coverage matrix, loops the applicable bh-hunt-* skills, scores edges, then dispatches only the hunter skills that can consume link 1. Never runs attack tools itself. Usage: /chain (then describe bug A)"
disable-model-invocation: false
report_count: 0
sources: skill_orchestration
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /chain with a bug A description"
  - "confirmed finding needs escalation to higher impact"
  - "two findings look related but the link is unproven"
  - "coverage matrix has applicable=yes rows still untested"
requires:
  - "at least one recon surface file: recon/$TARGET.surface.md"
  - "coverage matrix exists: plan/coverage-matrix.csv (with applicable+reason filled)"
  - "at least one finding file under findings/, or a user-supplied bug A description"
  - "policy/scope for $TARGET already extracted; no testing outside it"
skip_if:
  - "no findings and no user-supplied bug A"
  - "recon surface missing for $TARGET (run /pipeline first)"
  - "policy prohibits the capability the chain would need (e.g. data exfil, cross-tenant)"
related_skills:
  bh-hunt-dispatch: "routes to the right skill set once tech stack is fingerprinted"
  bh-hunt-ato: "identity-control chains end here — token/session/email/reset consumption"
  bh-hunt-auth-bypass: "SSO/SAML/JWT trust edges into protected surface"
  bh-hunt-idor: "data-read edges — turn one object id into cross-user/cross-tenant read"
  bh-hunt-ssrf: "network-pivot edges — callbacks, metadata, internal hosts"
  bh-hunt-rce: "execution edges — sink for upload/template/deserialization feeders"
  bh-hunt-api-misconfig: "data-write edges — mass assignment, verb tampering, CORS"
  bh-hunt-session: "session/token artefacts that survive later links"
  bh-hunt-business-logic: "state-machine edges — checkout, refunds, approvals"
  bh-hunt-spa-api: "hidden backend routes that become the next link"
  bh-hunt-source-leak: "leaked build artefacts / source maps that seed capabilities"

## CONTEXT

- This skill is an ORCHESTRATOR. It dispatches `bh-hunt-*` skills; it never calls an attack tool itself.
- Local read-only file inspection (ls, cat, grep, awk, jq, httpx, nuclei) is allowed only for checking that artefacts exist and for scoring — never for probing the target.
- Capability graph is seeded from EVIDENCE, not from memory: recon surface, coverage matrix, finding files, evidence dirs.
- A chain edge is valid only when link 2 CONSUMES an artefact produced by link 1 (token, object id, cookie, internal hostname, uploaded file, config write). Coexistence is not a chain.
- Every dispatched hunter owns its own tooling, payloads, and OAST listener. This skill passes `$TARGET`, `$ENDPOINT`, `$SESSION_COOKIE`, and the seed artefact — nothing else.
- Findings written here start `status: UNVERIFIED`. Only the read-only finding verifier promotes them.
- No fleet, no out-of-repo writes during an engagement. Dead ends are recorded to the engagement scratchpad, never to a phantom brain tool.

## GRAPH

### 1. GATE_RECON_SURFACE
type: gate
action: "Check if recon surface exists"
run: |
  [ -f "recon/$TARGET.surface.md" ] && echo PASS || echo FAIL
  # engagement-scoped fallback
  find . -maxdepth 4 -path "*/recon/$TARGET.surface.md" -print -quit 2>/dev/null
pass: "surface exists" → 2. GATE_COVERAGE_MATRIX
fail: "no surface" → SKIP

### 2. GATE_COVERAGE_MATRIX
type: gate
action: "Check coverage matrix exists and has applicable rows"
run: |
  csv=$(find . -maxdepth 4 -name coverage-matrix.csv -print -quit 2>/dev/null)
  [ -n "$csv" ] && awk -F, 'NR>1 && $3=="yes"' "$csv" | wc -l | xargs echo "applicable_rows=" || echo "matrix=missing"
pass: "matrix present with applicable=yes rows" → 3. GATE_FINDING_INPUT
fail: "matrix missing or empty" → SKIP

### 3. GATE_FINDING_INPUT
type: gate
action: "Check a starting finding (bug A) exists"
run: |
  n=$(find . -maxdepth 4 -path "*/findings/F-*.md" 2>/dev/null | wc -l)
  echo "finding_files=$n"
  [ "$n" -gt 0 ] && echo PASS || echo "FAIL: pass bug A with the invocation"
pass: "at least one finding file or user-supplied bug A" → 4. SEED_CAPABILITY_GRAPH
fail: "no finding and no bug A" → SKIP

### 4. SEED_CAPABILITY_GRAPH
type: aggregate
action: "Collect seed capabilities from recon surface, findings, and evidence dirs"
from: "recon/$TARGET.surface.md + findings/F-*.md + evidence dirs"
run: |
  grep -hoE "(/api/[A-Za-z0-9_./-]+|/[A-Za-z0-9_./-]+\.(json|wsdl|asmx|svc|php|aspx))" \
    recon/$TARGET.surface.md 2>/dev/null | sort -u | head -50
  find . -maxdepth 4 -path "*/findings/F-*.md" 2>/dev/null | sort | tail -20
  grep -rhiE "^(status|severity|cvss|endpoint|evidence):" \
    $(find . -maxdepth 4 -path "*/findings/F-*.md" 2>/dev/null) 2>/dev/null | head -40
→ 5. CLASSIFY_BUG_A

### 5. CLASSIFY_BUG_A
type: act
action: "Classify bug A as one capability type, tag it, and pick the consumption family"
run: |
  BUG_A="${BUG_A:-$(find . -maxdepth 4 -path "*/findings/F-*.md" 2>/dev/null | head -1)}"
  echo "BUG_A=$BUG_A"
  grep -oiE "(token|session|jwt|api[_ -]?key|secret|reset|invite|role|tenant|cookie|upload|webhook|template|redirect|url=|id=|guid|sql|deserialize|xml|xpath|graphql|oauth|saml)" "$BUG_A" 2>/dev/null | sort | uniq -c | sort -rn
note: "Capability families: identity-control | data-read | data-write | execution | network-pivot. Tag drives routing in PAYLOADS, not guesswork."
→ 6. DISPATCH_ROUTER

### 6. DISPATCH_ROUTER
type: dispatch
skill: bh-hunt-dispatch
args: "--target $TARGET --endpoint $ENDPOINT --seed $BUG_A --mode chain"
on_complete: "returns fingerprint + ordered skill set" → 7. GATE_CHAIN_CANDIDATES
on_fail: → 8. LOOP_FEEDER_SKILLS
note: "Loads the platform skill set (Red Team vs WAPT) before any hunter runs; no attack tooling is executed here."

### 7. GATE_CHAIN_CANDIDATES
type: gate
action: "Check router produced at least one candidate edge"
run: |
  echo "candidate_edges_from_router"
  find . -maxdepth 4 -name "coverage-matrix.csv" -exec awk -F, 'NR>1 && $3=="yes" {c++} END{print "applicable="c+0}' {} \; 2>/dev/null
pass: "candidate edges present" → 8. LOOP_FEEDER_SKILLS
fail: "no candidate edge" → 16. AGGREGATE_DEADENDS

### 8. LOOP_FEEDER_SKILLS
type: loop
over: "skills from coverage matrix where applicable=yes"
body: dispatch each skill
until: "all applicable skills tested"
run: |
  csv=$(find . -maxdepth 4 -name coverage-matrix.csv -print -quit 2>/dev/null)
  awk -F, 'NR>1 && $3=="yes" {print $2}' "$csv" 2>/dev/null | sort -u | while read -r skill; do
    [ -d ".claude/skills/$skill" ] || { echo "SKIP $skill (not on disk)"; continue; }
    echo "DISPATCH $skill --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE"
  done
note: "Each iteration hands context to a real bh-hunt-* skill; that skill runs its own probes. The orchestrator must not substitute curl/nuclei for a hunter."
→ 9. GATE_FEEDER_EVIDENCE

### 9. GATE_FEEDER_EVIDENCE
type: gate
action: "Check feeder skills produced evidence artefacts"
run: |
  ev=$(find . -maxdepth 4 -type d -path "*/evidence/F-*" 2>/dev/null | wc -l)
  fd=$(find . -maxdepth 4 -path "*/findings/F-*.md" 2>/dev/null | wc -l)
  echo "evidence_dirs=$ev findings=$fd"
  { [ "$ev" -gt 0 ] || [ "$fd" -gt 0 ]; } && echo PASS || echo FAIL
pass: "evidence present" → 10. SCORE_EDGES
fail: "no evidence — feeders inconclusive" → 16. AGGREGATE_DEADENDS

### 10. SCORE_EDGES
type: aggregate
action: "Score candidate edges by shared capability artefacts (local computation only)"
from: "findings/F-*.md + evidence/F-*"
run: |
  python3 -c '
import glob,re,itertools,json
pat=re.compile(r"(eyJ[A-Za-z0-9._-]{16,}|token|cookie|session|jwt|api[_-]?key|secret|reset|invite|role|tenant|upload|webhook|redirect|url=|id=|guid)",re.I)
rows=[]
for f in glob.glob("**/findings/F-*.md",recursive=True):
    t=open(f,errors="ignore").read()
    caps=sorted({m.group(1).lower() for m in pat.finditer(t)})
    rows.append({"finding":f,"caps":caps})
edges=[]
for a,b in itertools.permutations(rows,2):
    shared=sorted(set(a["caps"])&set(b["caps"]))
    if shared: edges.append({"a":a["finding"],"b":b["finding"],"via":shared})
edges.sort(key=lambda e:-len(e["via"]))
print(json.dumps(edges[:40],indent=1))
'
note: "Output is a ranked candidate list only. An edge is not proven until 12. GATE_EDGE_CONSUMED passes."
→ 11. DISPATCH_CHAIN_EDGE

### 11. DISPATCH_CHAIN_EDGE
type: dispatch
skill: bh-hunt-ssrf
args: "--target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE --seed $BUG_A --consume <link1-artefact>"
on_complete: → 12. GATE_EDGE_CONSUMED
on_fail: → 16. AGGREGATE_DEADENDS
note: "Replace skill with the consumption family from PAYLOADS capability_to_skill_routing: identity→bh-hunt-ato, data-read→bh-hunt-idor, data-write→bh-hunt-api-misconfig, execution→bh-hunt-rce, network-pivot→bh-hunt-ssrf. Auth edges also try bh-hunt-auth-bypass; session artefacts also try bh-hunt-session."

### 12. GATE_EDGE_CONSUMED
type: gate
action: "Check whether link 2 consumes link 1's artefact"
run: |
  A="${FINDING_A:-}"; B="${FINDING_B:-}"
  { [ -n "$A" ] && [ -n "$B" ]; } || { echo "FAIL: FINDING_A/FINDING_B unset"; exit 0; }
  marks=$(grep -hoE "eyJ[A-Za-z0-9._-]{16,}|[A-Za-z0-9_-]{20,}" "$A" 2>/dev/null | sort -u | head -5)
  hit=0
  for m in $marks; do grep -qF -- "$m" "$B" 2>/dev/null && hit=1; done
  [ "$hit" = 1 ] && echo "PASS: link2 consumes link1 artefact" || echo "FAIL: coexistence only"
pass: "shared/consumed artefact found" → 13. AGGREGATE_CHAIN_RESULTS
fail: "coexistence only — not a chain" → 16. AGGREGATE_DEADENDS

### 13. AGGREGATE_CHAIN_RESULTS
type: aggregate
action: "Collect all findings from dispatched skills and keep only consumed edges"
from: "loop body results + edge gate verdicts"
run: |
  grep -rl "status: VERIFIED" $(find . -maxdepth 4 -path "*/findings/F-*.md" 2>/dev/null) 2>/dev/null \
    | xargs -r -n1 basename | sort -u
  echo "--- chain candidates kept: see SCORE_EDGES output filtered by GATE_EDGE_CONSUMED ---"
→ 14. WRITE_FINDING_UNVERIFIED

### 14. WRITE_FINDING_UNVERIFIED
type: report
severity: inherited
title: "Chain — {bug A} → {consumed capability} → {final impact}"
action: "Write the chain as a finding with paired impact score; status stays UNVERIFIED"
run: |
  f="findings/F-CHAIN-$(date +%s).md"
  mkdir -p "$(dirname "$f")"
  {
    echo "# Chain: ${SUMMARY:-bug A -> consumed capability -> impact}"
    echo
    echo "- status: UNVERIFIED"
    echo "- target: $TARGET"
    echo "- endpoint: $ENDPOINT"
    echo "- link_1: ${FINDING_A:-}"
    echo "- link_2: ${FINDING_B:-}"
    echo "- consumed_artefact: ${MARK:-unrecorded}"
    echo "- combined_severity: ${COMBINED_SEVERITY:-unscored}"
    echo "- verified_by: pending finding-verifier"
    echo
    echo "## Reproduction"
    echo "1. ${STEP1:-reproduce link 1}"
    echo "2. ${STEP2:-feed its artefact into link 2}"
    echo "3. ${STEP3:-observe final impact}"
  } > "$f"
  echo "wrote $f"
→ 15. GATE_VERIFIED

### 15. GATE_VERIFIED
type: gate
action: "Check verifier promoted the chain finding"
run: |
  f=$(ls -t findings/F-CHAIN-*.md 2>/dev/null | head -1)
  [ -n "$f" ] && grep -qE "status: (VERIFIED|REJECTED)" "$f" && echo PASS || echo "FAIL: still UNVERIFIED"
pass: "VERIFIED → hand to /validate then /report" → DONE
fail: "REJECTED or pending" → 16. AGGREGATE_DEADENDS
note: "The orchestrator never self-promotes. Read-only finding-verifier owns the VERIFIED/REJECTED transition."

### 16. AGGREGATE_DEADENDS
type: aggregate
action: "Record exhausted chain candidates as dead ends (file append, no phantom tooling)"
from: "GATE verdicts + dispatch failures"
run: |
  d=$(find . -maxdepth 4 -type d -name scratchpad -print -quit 2>/dev/null)
  d="${d:-.}"
  printf '%s | from=%s | tried=%s\n' "$(date -u +%FT%TZ)" "${BUG_A:-unknown}" "${TRIED:-see DISPATCH log}" >> "$d/chain-deadends.md"
  tail -5 "$d/chain-deadends.md"
note: "Also flip the matching coverage-matrix rows status=tested|not-vulnerable so gate-check sees closure."
→ DONE

## PAYLOADS

### capability_to_skill_routing
context: "Map bug A capability family to the real consumption skill — one dispatch per family"
values: |
  identity-control  -> bh-hunt-ato           (complement: bh-hunt-mfa-bypass, bh-hunt-forgot-password, bh-hunt-jwt-crypto, bh-hunt-oauth, bh-hunt-saml)
  data-read         -> bh-hunt-idor          (complement: bh-hunt-graphql, bh-hunt-fintech-graphql, bh-hunt-api-misconfig, bh-hunt-spa-api)
  data-write        -> bh-hunt-api-misconfig (complement: bh-hunt-csrf, bh-hunt-cors, bh-hunt-business-logic, bh-hunt-host-header)
  execution         -> bh-hunt-rce           (complement: bh-hunt-ssti, bh-hunt-deserialization, bh-hunt-file-upload, bh-hunt-xxe, bh-hunt-lfi)
  network-pivot     -> bh-hunt-ssrf          (complement: bh-hunt-cloud-misconfig, bh-hunt-k8s, bh-hunt-cicd)
  injection-sink    -> bh-hunt-sqli          (complement: bh-hunt-nosqli, bh-hunt-ldap, bh-hunt-xss, bh-hunt-llm-ai, bh-hunt-rag-vector)

### applicable_skill_extraction
context: "Seed the loop from the coverage matrix, never from memory"
values: |
  csv=$(find . -maxdepth 4 -name coverage-matrix.csv -print -quit)
  awk -F, 'NR>1 && $3=="yes" {print $1","$2}' "$csv" | sort -u
  awk -F, 'NR>1 && $3=="yes" && $5=="finding" {print $1","$2","$6}' "$csv"
  jq -R -s 'split("\n")[:-1] | map(split(",")) | map(select(.[2]=="yes")) | map({host:.[0],skill:.[1]})' "$csv"

### dispatch_brief_json
context: "Brief handed to each dispatched bh-hunt-* skill — JSON only, tool-using, scoped"
values: |
  {"skill":"bh-hunt-ssrf","target":"$TARGET","endpoint":"$ENDPOINT","session_cookie":"$SESSION_COOKIE",
   "objective":"prove link 2 consumes link 1 artefact ${MARK}","scope":"$TARGET only",
   "must_use_real_tools":true,"output_format":"json",
   "output_schema":{"consumed":false,"artefact":"","evidence_path":"","impact":"","next_skill":""}}

### edge_candidate_pairs
context: "High-yield edge pairs — dispatch only the pair whose head capability you actually hold"
values: |
  SSRF                -> IMDS creds            -> bh-cloud-iam-deep
  SSRF                -> kubelet/etcd          -> bh-hunt-k8s
  SSRF                -> CI runner             -> bh-hunt-cicd
  Leaked API token    -> GraphQL node()/mutation-> bh-hunt-graphql
  Leaked session      -> profile write          -> bh-hunt-idor + bh-hunt-csrf
  Upload              -> template/sink          -> bh-hunt-rce
  Source map/JS route -> shadow API version     -> bh-hunt-shadow-api + bh-hunt-idor
  Open redirect       -> OAuth code interception-> bh-hunt-oauth
  Subdomain takeover  -> OAuth redirect_uri     -> bh-hunt-subdomain + bh-hunt-ato
  Host-header inject  -> reset token            -> bh-hunt-host-header + bh-hunt-ato
  Cache poison        -> stored XSS             -> bh-hunt-cache-poison + bh-hunt-xss
  LLM tool-use        -> internal fetch         -> bh-hunt-llm-ai + bh-hunt-ssrf

### artefact_reuse_check
context: "Deterministic proof that an edge is consumed, not merely coexisting"
values: |
  A=F-PRIMARY-01.md B=F-SECONDARY-02.md
  grep -hoE "eyJ[A-Za-z0-9._-]{16,}|[A-Za-z0-9_-]{20,}" "$A" | sort -u > /tmp/marks.txt
  while read -r m; do grep -qF -- "$m" "$B" && echo "CONSUMED $m"; done < /tmp/marks.txt
  # cookie/token/id must appear in B's request line, not just in B's prose

### deadend_record
context: "Record failed chains without inventing tooling"
values: |
  printf '%s | from=%s | tried=%s\n' "$(date -u +%FT%TZ)" "$BUG_A" "$TRIED" \
    >> "$(find . -maxdepth 4 -type d -name scratchpad -print -quit)/chain-deadends.md"
  # then set matrix status per executed row: tested | not-vulnerable

### surface_gate_snippet
context: "Prove recon exists before any chain work"
values: |
  find . -maxdepth 4 -path "*/recon/$TARGET.surface.md" -print -quit
  grep -cE "^https?://" engagements/*/recon/$TARGET.surface.md
  httpx -l <(grep -oE "https?://[^ ]+" recon/$TARGET.surface.md) -silent -status-code -o /tmp/chain-surface.txt
  nuclei -l /tmp/chain-surface.txt -tags misconfig,exposure -severity high,critical -silent -jsonl
  # read-only liveness/confirm only; hunting stays with the dispatched skill

## VALIDATION

Before a chain leaves this skill, answer ALL:

1. **Consumption, not coexistence.** Link 2's request must contain an artefact produced by link 1 (token, id, cookie, internal hostname, uploaded file path, config write). Shared keywords in two reports is not an edge.
2. **Every dispatched skill is real.** Only `bh-hunt-*` directories present on disk may be dispatched. No invented agent, no phantom memory tool, no non-existent skill.
3. **Orchestrator never probes.** If a step needs an attack request, it is a dispatch node for a hunter skill — not a `run:` block in this file.
4. **Evidence is reproducible end to end.** The written finding must list the exact artefact, both requests, and the final impact. No step may be "assumed".
5. **Policy compliance.** Kill chains requiring data exfil beyond PoC, prohibited cross-tenant access, destructive writes, or unbounded scanning — record them as dead ends, not findings.
6. **Severity is inherited, not inflated.** Combined severity = the final link's real impact, scored against the target's rules. SSRF + "could reach metadata" with no credentials is not Critical.
7. **Status discipline.** Written finding stays `UNVERIFIED`; only the finding verifier promotes it. `gate-check.sh` must exit 0 before any report write.
8. **Matrix closure.** Every dispatched skill's matrix row ends `tested` or `not-vulnerable`; dead ends are appended to `scratchpad/chain-deadends.md`.

## CHAINS

| From this skill | Chain to | Combined impact |
|---|---|---|
| Feeder finding with reusable token/session | bh-hunt-ato / bh-hunt-session | Account takeover, persistent access |
| Object id or entity GUID exposed | bh-hunt-idor / bh-hunt-graphql | Cross-user / cross-tenant data read |
| URL-accepting endpoint | bh-hunt-ssrf → bh-cloud-iam-deep | Cloud credentials, internal admin |
| Upload sink | bh-hunt-file-upload → bh-hunt-rce | Remote code execution |
| Reflected/stored markup | bh-hunt-xss → bh-hunt-dom | Session theft, client-side auth bypass |
| Trusted-origin CORS read | bh-hunt-cors → bh-hunt-csrf | Forged authenticated state change |
| Leaked build artefacts | bh-hunt-source-leak → bh-hunt-spa-api | Hidden API + missing auth middleware |
| SSO assertion surface | bh-hunt-saml / bh-hunt-auth-bypass | Identity bypass across the tenant |
| Redirect/callback parameter | bh-hunt-open-redirect → bh-hunt-oauth | Auth-code interception → ATO |
| Host-header injection | bh-hunt-host-header → bh-hunt-ato | Reset-token poisoning → ATO |
| Cache-poisonable response | bh-hunt-cache-poison → bh-hunt-xss | Mass stored XSS from edge cache |
| LLM tool-use surface | bh-hunt-llm-ai → bh-hunt-ssrf | Prompt-driven internal fetch / exfil |
| Mobile/APK or SPA bundle | bh-hunt-spa-api / bh-hunt-shadow-api | Undocumented backend, version regressions |

## REFERENCES

- Coverage + scope: `plan/coverage-matrix.csv`, `scope.txt`, `recon/$TARGET.surface.md`
- Findings + evidence: `findings/F-*.md`, `evidence/F-*/`, `scratchpad/chain-deadends.md`
- Gate contract: `scripts/gate-check.sh`, `scripts/matrix.sh`, `ENGAGEMENT_WORKFLOW.md`
- Hunter skills: `.claude/skills/bh-hunt-*/SKILL.md` (58 skills on disk; dispatch by directory existence)
- Router skill: `.claude/skills/bh-hunt-dispatch/SKILL.md`
- Validation handoff: `/validate` → finding-verifier, then `/report` after `gate-check.sh` exits 0
