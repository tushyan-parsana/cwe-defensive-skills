---
name: quickscan
description: "Orchestration-only quick scan: validates engagement/scope/matrix state, dispatches a budgeted shortlist of real bh-hunt-* skills against the mapped surface, loops the remaining applicable skills when asked, aggregates leads, and hands them to the finding-verifier. Never runs attack tools itself — it only dispatches, gates, loops and aggregates."
disable-model-invocation: false
format: roadmap-v1
sources: internal-orchestration
report_count: 0
---

## PRECONDITIONS

signals:
  - "user invokes /quickscan with a target host"
  - "user wants a time-boxed first pass before /hunt or /autopilot"
  - "engagement exists but no verified findings yet"
requires:
  - "target listed in the active engagement scope.txt"
  - "engagements/<eng>/recon/$TARGET.surface.md exists (scripts/recon.sh already run)"
  - "engagements/<eng>/plan/coverage-matrix.csv exists (scripts/matrix.sh already run, applicable+reason filled for this host)"
  - "$TARGET, $ENDPOINT, $SESSION_COOKIE available to dispatched skills"
skip_if:
  - "target not in scope.txt"
  - "no single active engagement (engagements/*/.active missing or ambiguous)"
  - "recon surface missing for the target — run scripts/recon.sh <host> first"
  - "coverage matrix has no applicable=yes rows for the target"
note: "ORCHESTRATION ONLY. This skill never executes payloads, curl probes or nuclei scans against the target. It dispatches bh-hunt-* skills, and those skills own their own probing/validation."

related_skills:
  bh-hunt-dispatch: "Skill-set loader — fingerprints the box and narrows which hunters apply"
  bh-hunt-source-leak: "First pass: JS bundles, source maps, .env/.git, API specs"
  bh-hunt-spa-api: "SPA bundle → hidden backend routes → broken access control"
  bh-hunt-shadow-api: "API version inventory and behavioral diff"
  bh-hunt-api-misconfig: "Swagger/OData/verb tampering once a spec is found"
  bh-hunt-tls-network: "Headers, HSTS, SPF/DMARC, dangling CNAME (no payload needed)"
  bh-hunt-cors: "Access-Control-* reflection probe"
  bh-hunt-idor: "Object-level authorization on the highest-value IDs"
  bh-hunt-auth-bypass: "Legacy endpoints vs branded UI, token trust"
  bh-hunt-sqli: "Injection on parameters mined during recon"
  bh-hunt-ssrf: "URL-fetching features (import, webhook, image, preview)"
  bh-hunt-xss: "Reflection/DOM sinks on display surfaces"
  bh-hunt-ato: "Password reset, email change, MFA chain after primitives"
  bh-hunt-session: "Cookie attributes, fixation, no-invalidation on logout"
  bh-hunt-csrf: "State-changing forms without token/Origin check"
  bh-hunt-subdomain: "Dangling CNAME / takeover candidates from recon"
  bh-hunt-cloud-misconfig: "Buckets, metadata, serverless origins from recon"
  bh-hunt-race-condition: "One-shot financial/quota endpoint double-spend"
  bh-hunt-misc: "Everything not covered by a dedicated class"

## CONTEXT

- Quickscan is a TRIAGE pass, not an engagement close. It produces leads, never VERIFIED findings.
- Every dispatched skill must be applicable=yes in the matrix for this host. No matrix row → no dispatch.
- Budget default is 8 dispatched skills; `--deep` lifts the cap to every applicable row and belongs to /autopilot territory.
- The shortlist is priority-ordered: zero-auth discovery and transport misconfig first (cheap, high hit-rate), then one injection class and one authz class, then stack-specific.
- Aggregation dedupes on (host, endpoint, skill). A lead without an evidence file is a lead, not a finding.
- Findings written here start `status: UNVERIFIED`. Only `.claude/agents/finding-verifier.md` may set VERIFIED/REJECTED.
- `scripts/gate-check.sh` must exit 0 before anything enters `report/`.

## GRAPH

### 1. PARSE_ARGS
type: act
action: "Resolve $TARGET, the active engagement dir, and the dispatch budget"
run: |
  TARGET=$(printf '%s\n' "$ARGUMENTS" | grep -oE '([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}' | head -1)
  ENG=$(ls -d engagements/*/.active 2>/dev/null | head -1)
  ENG=${ENG%/.active}
  QUICK_BUDGET=$(printf '%s\n' "$ARGUMENTS" | grep -oE 'budget=[0-9]+' | grep -oE '[0-9]+')
  QUICK_BUDGET=${QUICK_BUDGET:-8}
  printf '%s\n' "$ARGUMENTS" | grep -q -- '--deep' && QUICK_BUDGET=999
  if [ -z "$TARGET" ]; then echo "FAIL: no target host in arguments"; exit 1; fi
  if [ -z "$ENG" ] || [ ! -d "$ENG" ]; then echo "FAIL: no single active engagement (engagements/*/.active)"; exit 1; fi
  echo "TARGET=$TARGET ENG=$ENG BUDGET=$QUICK_BUDGET"
pass: "TARGET and ENG resolved" → 2. SCOPE_GATE
fail: "missing target or active engagement" → 17. STOP_NOT_READY
note: "Exports TARGET, ENG, QUICK_BUDGET, SESSION_COOKIE for downstream dispatch nodes"

### 2. SCOPE_GATE
type: gate
action: "Target must be listed in the active engagement scope"
run: |
  grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$ENG/scope.txt" | grep -Fqx "$TARGET" \
    && echo PASS || echo FAIL
pass: "host is in scope.txt" → 3. SURFACE_GATE
fail: "host not in scope" → 17. STOP_NOT_READY
note: "Read scope from the file, never from memory"

### 3. SURFACE_GATE
type: gate
action: "Recon surface must exist and carry real endpoints before any dispatch"
run: |
  S="$ENG/recon/$TARGET.surface.md"
  if [ ! -f "$S" ]; then echo "FAIL: no $S"; exit 1; fi
  N=$(grep -cE '^https?://|^/[A-Za-z0-9._~/-]+' "$S")
  echo "surface endpoints=$N"
  grep -qE '^https?://|^/[A-Za-z0-9._~/-]+' "$S" && echo PASS || echo FAIL
pass: "surface file exists with >=1 endpoint" → 4. MATRIX_GATE
fail: "no usable surface" → 5. SURFACE_MISSING
note: "Thin surfaces (fewer than 5 distinct paths) should be re-recon'd, not attacked"

### 4. MATRIX_GATE
type: gate
action: "Coverage matrix must have applicable=yes rows for this host"
run: |
  C="$ENG/plan/coverage-matrix.csv"
  if [ ! -f "$C" ]; then echo "FAIL: no coverage-matrix.csv"; exit 1; fi
  N=$(grep -cE "^$TARGET,bh-hunt-[^,]+,yes," "$C")
  echo "applicable bh-hunt rows=$N"
  [ "$N" -ge 1 ] && echo PASS || echo FAIL
pass: "at least one applicable hunter for the host" → 6. FINGERPRINT
fail: "matrix empty/unfilled for host" → 5. SURFACE_MISSING
note: "Matrix rows come from scripts/matrix.sh; fill applicable+reason, never invent rows"

### 5. SURFACE_MISSING
type: report
action: "Stop and hand back to the recon/enumerate phases — do not improvise recon from this skill"
run: |
  cat <<EOF
BLOCKED: quickscan needs a mapped surface and a filled matrix.
  host: $TARGET
  next:
    1) scripts/recon.sh $TARGET        # writes $ENG/recon/$TARGET.surface.md
    2) scripts/matrix.sh               # writes $ENG/plan/coverage-matrix.csv
    3) fill applicable+reason for every $TARGET row
    4) re-run /quickscan $TARGET
EOF
pass: n/a
fail: n/a
note: "Never dispatch a hunter at an unmapped host; require-recon enforces this"

### 6. FINGERPRINT
type: act
action: "Cheap header read to order the shortlist (no attack payloads)"
run: |
  curl -ksI --max-time 15 "https://$TARGET/" | grep -iE '^(server|x-powered-by|x-aspnet|x-runtime|x-generator|via|x-amz|x-goog)' > /tmp/qscan-head-$TARGET.txt 2>/dev/null
  cat /tmp/qscan-head-$TARGET.txt
pass: "fingerprint collected (may be empty on hardened hosts)" → 7. SELECT_QUICK_SET
fail: "host unreachable" → 17. STOP_NOT_READY
note: "Headers only. Any actual vulnerability probing belongs to the dispatched skill"

### 7. SELECT_QUICK_SET
type: gate
action: "Rank applicable=yes rows into a budgeted shortlist"
run: |
  ENG="$ENG" TARGET="$TARGET" BUDGET="$QUICK_BUDGET" python3 -c '
  import csv, os, sys
  eng, tgt = os.environ["ENG"], os.environ["TARGET"]
  budget = int(os.environ["BUDGET"])
  prio = ["bh-hunt-source-leak","bh-hunt-spa-api","bh-hunt-shadow-api","bh-hunt-tls-network",
          "bh-hunt-cors","bh-hunt-clickjacking","bh-hunt-host-header","bh-hunt-subdomain",
          "bh-hunt-cloud-misconfig","bh-hunt-api-misconfig","bh-hunt-idor","bh-hunt-auth-bypass",
          "bh-hunt-session","bh-hunt-jwt-crypto","bh-hunt-sqli","bh-hunt-ssrf","bh-hunt-xss",
          "bh-hunt-ato","bh-hunt-forgot-password","bh-hunt-mfa-bypass","bh-hunt-csrf",
          "bh-hunt-business-logic","bh-hunt-file-upload","bh-hunt-misc"]
  rows = [r for r in csv.DictReader(open(eng + "/plan/coverage-matrix.csv"))
          if r["host"].strip() == tgt and r["applicable"].strip().lower() == "yes"]
  out = sorted(rows, key=lambda r: (prio.index(r["skill"]) if r["skill"] in prio else len(prio), r["skill"]))
  skip = {"bh-hunt-dispatch","bh-hunt-fintech-graphql","bh-hunt-rag-vector","bh-hunt-llm-ai"}
  sel = [r["skill"] for r in out if r["skill"] not in skip][:budget]
  open("/tmp/qscan-set-%s.txt" % tgt, "w").write("\n".join(sel) + ("\n" if sel else ""))
  print("shortlist (%d):" % len(sel)); [print("  " + s) for s in sel]
  '
pass: "shortlist has at least one skill" → 8. DISPATCH_DISCOVERY
fail: "nothing applicable after ranking" → 17. STOP_NOT_READY
note: "Skip rows are dispatched only on explicit request (--deep still honours them via the loop)"

### 8. DISPATCH_DISCOVERY
type: dispatch
skill: bh-hunt-source-leak
args: "--target $TARGET --endpoint $ENDPOINT"
on_complete: → 9. DISPATCH_TRANSPORT
on_fail: → 9. DISPATCH_TRANSPORT
note: "Zero-auth discovery first: source maps, .env, .git, API specs, asset manifests. If shortlist lacks this skill the node self-skips."

### 9. DISPATCH_TRANSPORT
type: dispatch
skill: bh-hunt-tls-network
args: "--target $TARGET --endpoint $ENDPOINT"
on_complete: → 10. DISPATCH_INJECTION
on_fail: → 10. DISPATCH_INJECTION
note: "Header/TLS/DNS-layer misconfig — no payload, highest signal-per-minute. Pairs with bh-hunt-cors and bh-hunt-host-header from the same shortlist."

### 10. DISPATCH_INJECTION
type: dispatch
skill: bh-hunt-sqli
args: "--target $TARGET --endpoint $ENDPOINT"
on_complete: → 11. DISPATCH_AUTHZ
on_fail: → 11. DISPATCH_AUTHZ
note: "Pick the ONE injection class the recon parameters point at (sqli / nosqli / ssrf / ssti / xss / lfi / xxe). The skill owns payloads and confirmation; this node only routes."

### 11. DISPATCH_AUTHZ
type: dispatch
skill: bh-hunt-idor
args: "--target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE"
on_complete: → 12. LOOP_REMAINING
on_fail: → 12. LOOP_REMAINING
note: "Two-account diff on the most valuable object IDs. Chain auth-bypass/session/jwt-crypto from the same shortlist when a boundary looks legacy."

### 12. LOOP_REMAINING
type: loop
over: "skills from coverage matrix where applicable=yes and not already dispatched this run"
body: dispatch each skill with args "--target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE"
until: "all applicable skills tested, or QUICK_BUDGET reached (default), or --deep cap exhausted"
run: |
  ENG="$ENG" TARGET="$TARGET" python3 -c '
  import csv, os
  eng, tgt = os.environ["ENG"], os.environ["TARGET"]
  done = set(x.strip() for x in open("/tmp/qscan-set-%s.txt" % tgt).read().split("\n") if x.strip())
  rows = [r for r in csv.DictReader(open(eng + "/plan/coverage-matrix.csv"))
          if r["host"].strip() == tgt and r["applicable"].strip().lower() == "yes"]
  rest = [r["skill"] for r in rows if r["skill"] not in done]
  open("/tmp/qscan-rest-%s.txt" % tgt, "w").write("\n".join(rest) + ("\n" if rest else ""))
  print("remaining: %d" % len(rest)); [print("  " + s) for s in rest]
  '
→ 13. AGGREGATE
note: "Default budget means this loop is usually a no-op; the leftover list is the /hunt backlog, not a failure"

### 13. AGGREGATE
type: aggregate
action: "Collect lead records from every dispatched skill, dedupe on (host,endpoint,skill), index evidence"
run: |
  mkdir -p "$ENG/quickscan"
  python3 -c '
  import glob, json, os, re
  eng, tgt = os.environ["ENG"], os.environ["TARGET"]
  leads = []
  for f in glob.glob(eng + "/findings/*.md"):
      txt = open(f, errors="replace").read()
      rec = {"file": f, "status": re.search(r"^status:\s*(\S+)", txt, re.M).group(1) if re.search(r"^status:\s*(\S+)", txt, re.M) else "UNKNOWN"}
      for k in ("host", "endpoint", "skill", "claimed_issue", "severity", "evidence", "evidence_line"):
          m = re.search(r"^%s:\s*(.*)$" % k, txt, re.M)
          rec[k] = m.group(1).strip() if m else ""
      if rec.get("host") == tgt:
          leads.append(rec)
  seen, uniq = set(), []
  for l in leads:
      key = (l.get("host"), l.get("endpoint"), l.get("skill"))
      if key in seen: continue
      seen.add(key); uniq.append(l)
  json.dump(uniq, open(eng + "/quickscan/%s.leads.json" % tgt, "w"), indent=1)
  print("leads=%d unique=%d" % (len(leads), len(uniq)))
  '
  grep -c 'status: UNVERIFIED' "$ENG/quickscan/$TARGET.leads.json" 2>/dev/null || true
→ 14. WRITE_FINDINGS_OR_REPORT
note: "Reads existing findings only. Aggregate invents nothing — a skill that produced no evidence contributes no lead"

### 14. WRITE_FINDINGS_OR_REPORT
type: aggregate
action: "Emit UNVERIFIED finding files only for leads with evidence; otherwise report"
run: |
  python3 -c '
  import json, os
  eng, tgt = os.environ["ENG"], os.environ["TARGET"]
  leads = json.load(open(eng + "/quickscan/%s.leads.json" % tgt))
  ready = [l for l in leads if l.get("evidence") and os.path.exists(os.path.join(eng, l["evidence"].split(" ")[0]))]
  print("leads with evidence on disk: %d" % len(ready))
  for l in ready:
      print("  [UNVERIFIED] %s %s %s" % (l.get("severity", "?"), l.get("skill", "?"), l.get("endpoint", "?")))
  print("deferred leads (no evidence yet): %d" % (len(leads) - len(ready)))
  '
→ 15. VERIFY_HANDOFF
note: "Never write a VERIFIED finding here. The template is engagements/_templates/finding.md and the status stays UNVERIFIED"

### 15. VERIFY_HANDOFF
type: dispatch
action: "Hand each ready lead to the read-only finding-verifier subagent"
skill: finding-verifier
args: "--finding $ENG/findings/<id>.md --evidence $ENG/evidence/<id>/"
on_complete: → 16. TRIAGE_REPORT
on_fail: → 16. TRIAGE_REPORT
note: "finding-verifier (.claude/agents/finding-verifier.md) sets VERIFIED/REJECTED/NEEDS_EVIDENCE. NEEDS_EVIDENCE routes back to the owning bh-hunt-* skill, not back here"

### 16. TRIAGE_REPORT
type: report
severity: none
action: "Output new leads, known findings, killed leads, and the /hunt backlog"
run: |
  echo "=== quickscan $TARGET ==="
  cat "$ENG/quickscan/$TARGET.leads.json" 2>/dev/null | jq -r '.[] | "\(.severity // "?") \(.status // "?") \(.skill // "?") \(.endpoint // "?")"' 2>/dev/null
  echo "--- deferred to /hunt (not tested this pass) ---"
  cat "/tmp/qscan-rest-$TARGET.txt" 2>/dev/null
note: "30-minute budget: 5m state gates, 5m fingerprint+shortlist, 15m dispatched probes, 5m aggregate+triage. Quickscan never reports a finding as confirmed."


### 17. STOP_NOT_READY
type: report
action: "Exit with the exact missing prerequisite — do not substitute recon, scope or matrix state from memory"
run: |
  echo "STOPPED: quickscan preconditions not met for '${TARGET:-<no target>}'"
  echo "  active engagement: ${ENG:-<none>}"
  [ -n "$ENG" ] && echo "  scope.txt:        $([ -f "$ENG/scope.txt" ] && echo present || echo MISSING)"
  [ -n "$ENG" ] && echo "  coverage matrix:  $([ -f "$ENG/plan/coverage-matrix.csv" ] && echo present || echo MISSING)"
  [ -n "$ENG" ] && echo "  surface file:     $([ -f "$ENG/recon/${TARGET}.surface.md" ] && echo present || echo MISSING)"
pass: n/a
fail: n/a
note: "Report the gap and the fix command; never improvise a scan to get past it"

## PAYLOADS

### quickscan_state_read
context: "Read-only state inspection — the only 'scan' this orchestrator performs itself"
values: |
  ls -d engagements/*/.active                        # single active engagement
  grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$ENG/scope.txt"      # in-scope hosts
  ls "$ENG/recon/"                                   # surface files present
  grep -cE "^$TARGET,bh-hunt-[^,]+,yes," "$ENG/plan/coverage-matrix.csv"   # applicable hunters
  grep -E "^$TARGET,bh-hunt-.*,yes,.*,(tested|not-vulnerable|finding)," "$ENG/plan/coverage-matrix.csv"  # rows already closed
  jq -r '.[] | [.host,.endpoint,.skill] | @tsv' "$ENG/quickscan/$TARGET.leads.json"  # dedupe view

### dispatch_arg_matrix
context: "Exact args passed per dispatched skill — skills own payloads, this skill supplies routing only"
values: |
  discovery:  --target $TARGET --endpoint $ENDPOINT
  transport:  --target $TARGET --endpoint $ENDPOINT
  injection:  --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE
  authz:      --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE
  authflow:   --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE --account <test-account>
  stack:      --target $TARGET --endpoint $ENDPOINT
  protocol:   --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE
  state:      --target $TARGET --endpoint $ENDPOINT --session $SESSION_COOKIE --parallel <n>

### agent_roster_groups
context: "Which real skill a shortlist row maps to, by group"
values: |
  discovery:  bh-hunt-source-leak bh-hunt-spa-api bh-hunt-shadow-api bh-hunt-ntlm-info bh-hunt-subdomain
  transport:  bh-hunt-tls-network bh-hunt-cors bh-hunt-host-header bh-hunt-clickjacking bh-hunt-cache-poison
  injection:  bh-hunt-sqli bh-hunt-nosqli bh-hunt-ssrf bh-hunt-ssti bh-hunt-xss bh-hunt-lfi bh-hunt-xxe bh-hunt-ldap bh-hunt-rce
  authz:      bh-hunt-idor bh-hunt-auth-bypass bh-hunt-session bh-hunt-jwt-crypto bh-hunt-saml bh-hunt-oauth
  authflow:   bh-hunt-ato bh-hunt-forgot-password bh-hunt-mfa-bypass bh-hunt-brute-force bh-hunt-captcha-bypass
  input:      bh-hunt-file-upload bh-hunt-deserialization bh-hunt-html-injection bh-hunt-open-redirect bh-hunt-exceptional-conditions bh-hunt-http-smuggling
  state:      bh-hunt-csrf bh-hunt-business-logic bh-hunt-race-condition bh-hunt-websocket
  stack:      bh-hunt-aspnet bh-hunt-laravel bh-hunt-springboot bh-hunt-nextjs bh-hunt-nodejs bh-hunt-sharepoint bh-hunt-grpc bh-hunt-k8s bh-hunt-cloud-misconfig bh-hunt-cicd
  api:        bh-hunt-api-misconfig bh-hunt-graphql bh-hunt-fintech-graphql bh-hunt-dom bh-hunt-llm-ai bh-hunt-rag-vector bh-hunt-misc bh-hunt-dispatch

### automation_triage
context: "Lead-generation helpers the dispatched skills may run — never the proof, never run by this orchestrator"
values: |
  httpx -l "$ENG/recon/raw/$TARGET/endpoints.txt" -silent -mc 200,401,403
  httpx -l "$ENG/recon/raw/$TARGET/endpoints.txt" -H "Origin: https://evil.com" -match-string "access-control-allow-origin"
  nuclei -l "$ENG/recon/raw/$TARGET/endpoints.txt" -t http/misconfiguration/ -silent
  grep -rEn "sourceMappingURL|/api/v[0-9]+/|\.env|swagger|graphql" "$ENG/recon/raw/$TARGET/" | head -50

## VALIDATION

Before this skill may claim completion, answer ALL:

1. **Surface exists and is real.** `$ENG/recon/$TARGET.surface.md` exists with endpoints; nothing was dispatched at an unmapped host.
2. **Every dispatch has a matrix row.** The skill is `applicable=yes` for this host in `coverage-matrix.csv`. No ad-hoc skill selection from memory.
3. **Every dispatched skill closed its row.** Status is `tested` or `not-vulnerable` or `finding`; a dead dispatch stays EMPTY and must be re-run or explicitly abandoned.
4. **Dedupe held.** `quickscan/<host>.leads.json` has no duplicate `(host, endpoint, skill)` triples.
5. **No finding was invented.** Every lead in the index points at an existing `findings/<id>.md` with an `evidence:` path that exists on disk.
6. **Nothing here is VERIFIED.** `/quickscan` never writes VERIFIED. Only `finding-verifier` does, after reading the raw bytes.
7. **No attack tool was run by this skill.** The only commands this skill executes are grep/ls/cat/jq/python3 reads plus one header-only `curl -I`. Payloads belong to the dispatched `bh-hunt-*` skill.
8. **Browser/client-side claims are not accepted from this pass.** XSS/CORS/clickjacking leads without a browser PoC stay as leads for `/hunt` and `/validate`.

False positives to expect from a quick pass:
- Reflection or header presence reported as impact (CORS reflected without browser read, XSS payload echoed unencoded but not executed).
- `applicable=yes` skills with no endpoint in the surface — dispatch yields nothing and must not be scored as "tested".
- Stack fingerprint taken from a `Server:` banner that the CDN rewrites.
- Findings captured before the baseline was frozen (`plan/.baseline.frozen`).

## CHAINS

| Lead from quickscan | Chain to | Combined impact |
|---|---|---|
| Source map / JS bundle exposes internal API | bh-hunt-spa-api → bh-hunt-idor | Unauthenticated or cross-tenant backend access |
| Reflected CORS + credentials | bh-hunt-csrf → token theft | Forged state change, often ATO |
| CORS on trusted subdomain + dangling CNAME | bh-hunt-subdomain takeover | Credentialed cross-origin read from attacker host |
| Reset-link host header injection | bh-hunt-host-header → bh-hunt-ato | Password-reset token theft → ATO |
| Auth bypass on legacy endpoint | bh-hunt-session + bh-hunt-jwt-crypto | Persistent impersonation without MFA |
| IDOR on object read | bh-hunt-idor write verb → bh-hunt-business-logic | Mass data exposure → destructive action |
| SSRF to metadata | bh-hunt-cloud-misconfig → bh-cloud-iam-deep | Cloud credential theft, tenant pivot |
| File upload accepts SVG/HTML | bh-hunt-file-upload → bh-hunt-xss | Stored XSS from a trusted origin |
| Race on redemption/quota endpoint | bh-hunt-race-condition → bh-hunt-business-logic | Double-spend, financial loss |
| GraphQL introspection open | bh-hunt-graphql / bh-hunt-fintech-graphql | Mutation IDOR on money movement |

## REFERENCES

- `.claude/skills/bh-hunt-*/SKILL.md` — the 58 real hunter skills this skill dispatches
- `.claude/agents/finding-verifier.md` — read-only VERIFIED/REJECTED gate
- `engagements/_templates/finding.md` — finding file contract (status starts UNVERIFIED)
- `engagements/<eng>/scope.txt`, `plan/coverage-matrix.csv`, `recon/<host>.surface.md`
- `scripts/recon.sh`, `scripts/matrix.sh`, `scripts/gate-check.sh`, `scripts/findings-summary.sh`
- `.enforcement/lib.sh` — `enf_active`, `enf_phase`, `enf_set_phase`
- `ENGAGEMENT_WORKFLOW.md` — phase order: recon → matrix → checkpoint → attack → verify → gate → report → close
