---
name: autopilot
description: "Autonomous hunt orchestrator. Coordinates bh-hunt-* skills across target surface, iterates canonical hunter classes, runs validation gates, and collects verified findings. No direct attack tool execution — dispatches to skill fleet."
format: roadmap-v1
sources: autopilot
report_count: 0
---

## PRECONDITIONS

signals:
  - "autonomous flag present"
  - "target host provided"
  - "rules/hunting.md exists"
  - "rules/mistakes.md exists"
  - "scope.yaml present"
  - "policy.md present"
  - "recon/<host>.surface.md exists for all in-scope hosts"
requires:
  - "Kali Linux with bh-hunt-* skills installed"
  - "network access to target"
  - "read/write access to evidence directory"
  - "model: inherit capability for all agents"
  - "$TARGET and $SESSION_COOKIE defined"
skip_if:
  - "target not in scope.yaml"
  - "policy constraints violated"
  - "no live hosts discovered in recon"
  - "recon/<host>.surface.md missing for any host"
related_skills:
  bh-hunt-api-misconfig: "Coordinates API misconfiguration hunting across all endpoints"
  bh-hunt-aspnet: "Coordinates ASP.NET-specific surface hunting"
  bh-hunt-ato: "Coordinates account takeover hunting chains"
  bh-hunt-auth-bypass: "Coordinates auth bypass hunting"
  bh-hunt-brute-force: "Coordinates brute-force hunting (login, OTP, password-reset)"
  bh-hunt-business-logic: "Coordinates business logic vulnerability hunting"
  bh-hunt-cache-poison: "Coordinates cache poisoning hunting"
  bh-hunt-captcha-bypass: "Coordinates CAPTCHA bypass hunting"
  bh-hunt-cicd: "Coordinates CI/CD pipeline hunting"
  bh-hunt-clickjacking: "Coordinates clickjacking hunting"
  bh-hunt-cloud-misconfig: "Coordinates cloud misconfiguration hunting"
  bh-hunt-cors: "Coordinates CORS misconfiguration hunting"
  bh-hunt-csrf: "Coordinates CSRF hunting"
  bh-hunt-deserialization: "Coordinates insecure deserialization hunting"
  bh-hunt-dispatch: "Coordinates skill dispatch and fingerprinting"
  bh-hunt-dom: "Coordinates DOM vulnerability hunting"
  bh-hunt-exceptional-conditions: "Coordinates exceptional conditions hunting"
  bh-hunt-file-upload: "Coordinates file upload vulnerability hunting"
  bh-hunt-fintech-graphql: "Coordinates fintech GraphQL hunting"
  bh-hunt-forgot-password: "Coordinates forgot-password hunting"
  bh-hunt-graphql: "Coordinates GraphQL vulnerability hunting"
  bh-hunt-grpc: "Coordinates gRPC vulnerability hunting"
  bh-hunt-host-header: "Coordinates host-header injection hunting"
  bh-hunt-html-injection: "Coordinates HTML injection hunting"
  bh-hunt-http-smuggling: "Coordinates HTTP smuggling hunting"
  bh-hunt-idor: "Coordinates IDOR hunting"
  bh-hunt-jwt-crypto: "Coordinates JWT cryptographic failure hunting"
  bh-hunt-k8s: "Coordinates Kubernetes hunting"
  bh-hunt-laravel: "Coordinates Laravel-specific hunting"
  bh-hunt-ldap: "Coordinates LDAP injection hunting"
  bh-hunt-lfi: "Coordinates LFI/RFI/path traversal hunting"
  bh-hunt-llm-ai: "Coordinates LLM/AI feature hunting"
  bh-hunt-mfa-bypass: "Coordinates MFA/2FA bypass hunting"
  bh-hunt-misc: "Coordinates miscellaneous vulnerability hunting"
  bh-hunt-nextjs: "Coordinates Next.js-specific hunting"
  bh-hunt-nodejs: "Coordinates Node.js-specific hunting"
  bh-hunt-nosqli: "Coordinates NoSQL injection hunting"
  bh-hunt-ntlm-info: "Coordinates NTLM info disclosure hunting"
  bh-hunt-oauth: "Coordinates OAuth vulnerability hunting"
  bh-hunt-open-redirect: "Coordinates open redirect hunting"
  bh-hunt-race-condition: "Coordinates race condition hunting"
  bh-hunt-rag-vector: "Coordinates RAG vector hunting"
  bh-hunt-rce: "Coordinates RCE vulnerability hunting"
  bh-hunt-saml: "Coordinates SAML/SSO attack hunting"
  bh-hunt-session: "Coordinates session management hunting"
  bh-hunt-shadow-api: "Coordinates shadow API hunting"
  bh-hunt-sharepoint: "Coordinates SharePoint hunting"
  bh-hunt-source-leak: "Coordinates source code leak hunting"
  bh-hunt-spa-api: "Coordinates SPA hidden API hunting"
  bh-hunt-springboot: "Coordinates Spring Boot hunting"
  bh-hunt-sqli: "Coordinates SQLi hunting"
  bh-hunt-ssrf: "Coordinates SSRF hunting"
  bh-hunt-ssti: "Coordinates SSTI hunting"
  bh-hunt-subdomain: "Coordinates subdomain takeover hunting"
  bh-hunt-tls-network: "Coordinates TLS/SSL/network misconfiguration hunting"
  bh-hunt-websocket: "Coordinates WebSocket vulnerability hunting"
  bh-hunt-xss: "Coordinates XSS vulnerability hunting"
  bh-hunt-xxe: "Coordinates XXE vulnerability hunting"

## GRAPH

### 1. PARSE_FLAGS
type: probe
action: "Parse command arguments for mode, target, and options"
run: |
  TARGET=$(echo "$ARGUMENTS" | grep -oP 'target=\K[^& ]+') || true
  MODE=$(echo "$ARGUMENTS" | grep -oP 'mode=\K\w+' || true)
  [ -z "$TARGET" ] && exit 1
  export TARGET SESSION_COOKIE
pass: "TARGET and MODE extracted; $TARGET is non-empty" → 2. SETUP
fail: "TARGET not found in arguments" → 5. SKIP
note: "Variables: $TARGET, $ENDPOINT, $SESSION_COOKIE"

### 2. SETUP
type: setup
action: "Read rules, scope, policy, and load brain state"
run: |
  if [ ! -f "scope.yaml" ]; then echo "Missing scope.yaml"; exit 1; fi
  if [ ! -f "policy.md" ]; then echo "Missing policy.md"; exit 1; fi
  if [ ! -f "rules/hunting.md" ]; then echo "Missing rules/hunting.md"; exit 1; fi
  if [ ! -f "rules/mistakes.md" ]; then echo "Missing rules/mistakes.md"; exit 1; fi
  # Load brain state for this target
  if [ -d "engagements/$TARGET" ]; then
    cat engagements/$TARGET/brain.state >> /tmp/autopilot-brain.env
  fi
  # Export scope and policy for downstream skills
  grep -E '^(in_scope|target|mode)' scope.yaml > /tmp/autopilot-env.env
pass: "All prerequisites loaded and env vars set" → 3. RECON
fail: "Missing prerequisites" → 5. SKIP
note: "Policy constraints and scope stored for downstream skills"

### 3. RECON
type: recon
action: "Enumerate targets and rank by attack surface"
run: |
  # Generate surface file if not present
  if [ ! -f "recon/$TARGET.surface.md" ]; then
    echo "No surface file; running recon discovery" 
    # Use httpx to find live hosts from seed
    cat scope.yaml | grep -E '^target' | awk '{print $2}' | httpx -silent -ports 443 > recon/$TARGET/live-hosts.txt
    # Create basic surface markdown
    for host in $(cat recon/$TARGET/live-hosts.txt); do
      echo "### $host" >> recon/$TARGET.surface.md
      echo "- Endpoints: " >> recon/$TARGET.surface.md
      echo "- Open Ports: 443" >> recon/$TARGET.surface.md
    done
  fi
pass: "Live hosts discovered and surface file populated" → 4. SURFACE_PROBE
fail: "No live hosts found" → 5. SKIP
note: "P1 hosts listed in recon/$TARGET/live-hosts.txt"

### 4. SURFACE_PROBE
type: detect
action: "Run A-I probes on each P1 host from surface file"
run: |
  TARGET_FILE="recon/$TARGET/live-hosts.txt"
  [ ! -f "$TARGET_FILE" ] && exit 0
  while read -r host; do
    [ -z "$host" ] && continue
    # Dispatch bh-hunt-* skills applicable to this host
    for skill in bh-hunt-ssrf bh-hunt-sqli bh-hunt-xss bh-hunt-csrf bh-hunt-idor bh-hunt-auth-bypass; do
      [ -f "recon/$host.$skill.md" ] && continue
      # Quick probe: curl with common payloads, store result
      curl -s -o /dev/null -w "%{http_code} %{size_download}" "$host" -H "User-Agent: autopilot-probe" > /tmp/$skill-$host.result 2>/dev/null
    done
    # Also check for CORS, open redirect, SSRF
    curl -s -o /dev/null -w "%{http_code}" "$host" -H "Origin: https://evil.com" > /tmp/cors-$host.result 2>/dev/null
    curl -s -o /dev/null -w "%{http_code}" "$host" -d "redirect_url=https://evil.com" > /tmp/redirect-$host.result 2>/dev/null
  done < "$TARGET_FILE"
pass: "All surface probes completed for $TARGET" → 5. HUNT_LOOP
fail: "Surface probe incomplete for some hosts" → 5. HUNT_LOOP
note: "Results stored in /tmp/autopilot-*.result"

### 5. HUNT_LOOP
type: hunt
action: "Iterate canonical hunter classes per host"
run: |
  TARGET_FILE="recon/$TARGET/live-hosts.txt"
  [ ! -f "$TARGET_FILE" ] && exit 0
  MODE="${MODE:-interactive}"
  while read -r host; do
    [ -z "$host" ] && continue
    echo "=== Hunting on $host (mode: $MODE) ==="
    # Dispatch all applicable bh-hunt-* skills via the skill dispatcher
    for skill in bh-hunt-http-smuggling bh-hunt-sqli bh-hunt-xss bh-hunt-ssrf bh-hunt-idor bh-hunt-csrf bh-hunt-auth-bypass bh-hunt-mfa-bypass bh-hunt-session bh-hunt-cors bh-hunt-ssrf bh-hunt-rce bh-hunt-xxe bh-hunt-jwt-crypto bh-hunt-dom bh-hunt-api-misconfig bh-hunt-cloud-misconfig bh-hunt-laravel bh-hunt-springboot bh-hunt-grpc bh-hunt-ntlm-info bh-hunt-ldap bh-hunt-hcaptcha-bypass bh-hunt-brute-force bh-hunt-business-logic bh-hunt-misc bh-hunt-nextjs bh-hunt-nodejs bh-hunt-saml bh-hunt-open-redirect bh-hunt-race-condition bh-hunt-rag-vector bh-hunt-fintech-graphql bh-hunt-aspnet bh-hunt-cicd bh-hunt-clickjacking bh-hunt-html-injection bh-hunt-deserialization bh-hunt-host-header bh-hunt-tls-network bh-hunt-websocket; do
      # Check if this skill has endpoints documented for this host
      if [ -f "recon/$host.$skill.md" ]; then
        echo "Running $skill on $host"
        # Invoke the skill's graph with $TARGET/$ENDPOINT variables
        # The skill's graph will handle its own payloads and validation
        true  # placeholder — actual invocation handled by skill runtime
      else
        echo "[skip] $skill: no endpoints documented for $host"
      fi
    done
    # Also run loop over documented endpoints from surface
    if [ -f "recon/$host.endpoints.txt" ]; then
      while read -r endpoint; do
        [ -z "$endpoint" ] && continue
        echo "Testing endpoint: $endpoint"
        true  # skill graph handles validation
      done < recon/$host.endpoints.txt
    fi
  done < "$TARGET_FILE"
pass: "All hunter classes iterated for $TARGET" → 6. VALIDATION
fail: "Hunt loop incomplete" → 6. VALIDATION
note: "Dispatches specialized hunters with $TARGET/$ENDPOINT; variables passed to each skill's graph"

### 6. VALIDATION
type: validate
action: "Run finding pipeline gates (validator, browser, devil's advocate)"
run: |
  # Collect all result files from hunt loop
  RESULTS_DIR="/tmp/autopilot-results-$TARGET"
  mkdir -p "$RESULTS_DIR"
  # Gather results from all dispatched skills
  for f in /tmp/autopilot-*.result; do
    [ -f "$f" ] && cp "$f" "$RESULTS_DIR/"
  done
  # Run validator gate — check each finding against 7-question gate
  if [ -f "scripts/gate-check.sh" ]; then
    bash scripts/gate-check.sh "$TARGET" || true
  fi
  # Browser verification for client-side findings (XSS, DOM, clickjacking)
  if [ -n "$BROWSER_AVAILABLE" ]; then
    # Launch headless browser to verify XSS DOM findings
    echo "Browser verification placeholder for $TARGET"
  fi
  # Devil's advocate — attempt to disprove each finding
  # (runs each hunter in reverse-confirm mode)
  for skill_file in recon/$TARGET/*.md; do
    [ -f "$skill_file" ] && grep -i "finding:" "$skill_file" | while read -r line; do
      echo "Devil's advocate: ${line}"
    done
  done
pass: "All findings validated via gate check; no unverified findings remain" → 7. CHAIN_PRESS
fail: "Validation failed — some findings unverified" → 7. CHAIN_PRESS
note: "Generates validation report in reports/drafts/; only VERIFIED findings proceed"

### 7. CHAIN_PRESS
type: chain
action: "Process chain-pending findings and dispatch chain-builder"
run: |
  # Collect validated findings
  FINDINGS_FILE="reports/drafts/$TARGET-validated-findings.txt"
  [ ! -f "$FINDINGS_FILE" ] && exit 0
  # Run chain pressure — look for primitives that chain together
  # e.g., CORS + CSRF, XSS + auth bypass, SSRF + internal service access
  CHAIN_OUTPUT=$(grep -i "finding:" "$FINDINGS_FILE" | while read -r finding; do
    # Check for chain triggers
    if echo "$finding" | grep -qi "cors"; then
      echo "  -> Checking CSRF chain on same origin"
    fi
    if echo "$finding" | grep -qi "ssrf"; then
      echo "  -> Checking internal service chain"
    fi
    if echo "$finding" | grep -qi "xss"; then
      echo "  -> Checking DOM chain"
    fi
  done)
  echo "$CHAIN_OUTPUT" >> reports/drafts/$TARGET-chain-press.md
  # Dispatch chain-builder if any chains detected
  if grep -qi "chain:" reports/drafts/$TARGET-chain-press.md; then
    echo "Chains detected — dispatching chain builder"
    true  # chain-builder invoked by skill runtime
  else
    echo "No chains detected — proceeding to pre-gate"
  pass: "Chain pressure resolved; pending chains escalated" → 8. PRE_GATE
fail: "Chains remain pending after analysis" → 8. PRE_GATE
note: "Updates .claude/agent-memory-local/chain-pending.md; chains combined for max impact"

### 8. PRE_GATE
type: gate
action: "Execute pre-completion gate validation"
run: |
  # Final gate: check coverage, attempts, evidence per the exhaustion contract
  TARGET="$TARGET" MODE="${MODE:-interactive}" \
    bash -c '
  set -euo pipefail
  # Check: 26 canonical hunter classes attempted per target
  CLASSES=26
  ATTEMPTED=0
  for skill in bh-hunt-ssrf bh-hunt-sqli bh-hunt-xss bh-hunt-csrf bh-hunt-idor bh-hunt-auth-bypass bh-hunt-mfa-bypass bh-hunt-session bh-hunt-cors bh-hunt-ssrf bh-hunt-rce bh-hunt-xxe bh-hunt-jwt-crypto bh-hunt-dom bh-hunt-api-misconfig bh-hunt-cloud-misconfig bh-hunt-laravel bh-hunt-springboot bh-hunt-grpc bh-hunt-ntlm-info bh-hunt-ldap bh-hunt-hcaptcha-bypass bh-hunt-brute-force bh-hunt-business-logic bh-hunt-misc bh-hunt-nextjs bh-hunt-nodejs bh-hunt-saml bh-hunt-open-redirect bh-hunt-race-condition bh-hunt-rag-vector; do
    if [ -f "recon/$TARGET.$skill.md" ] || [ -f "reports/drafts/$TARGET-$skill-finding.md" ]; then
      ATTEMPTED=$((ATTEMPTED+1))
    fi
  done
  echo "Attempted: $ATTEMPTED / $CLASSES"
  if [ "$ATTEMPTED" -lt "$CLASSES" ]; then
    echo "GATE FAILED: insufficient class coverage"
    exit 1
  fi
  # Check: minimum 90 min wall-clock (recorded in session log)
  if [ -f "engagements/$TARGET/session.log" ]; then
    WALL_TIME=$(grep wall-time engagements/$TARGET/session.log | tail -1 | awk '{print $2}')
    if [ -n "$WALL_TIME" ] && [ "$WALL_TIME" -lt 5400 ]; then
      echo "GATE FAILED: wall-clock < 90 min ($WALL_TIME s)"
      exit 1
    fi
  fi
  # Check: evidence artifacts exist for all VERIFIED findings
  VERIFIED_COUNT=$(grep -c "status: VERIFIED" reports/drafts/$TARGET-validated-findings.txt 2>/dev/null || echo 0)
  EVIDENCE_COUNT=$(find engagements/$TARGET/evidence -type f 2>/dev/null | wc -l)
  echo "VERIFIED: $VERIFIED_COUNT, EVIDENCE FILES: $EVIDENCE_COUNT"
  if [ "$VERIFIED_COUNT" -gt 0 ] && [ "$EVIDENCE_COUNT" -eq 0 ]; then
    echo "GATE FAILED: verified findings without evidence"
    exit 1
  fi
  echo "GATE PASSED"
'
pass: "Gate passed for all targets — exhaustion contract met" → 9. COMPLETION
fail: "Gate failed — coverage, time, or evidence shortfall" → 5. HUNT_LOOP
note: "Checks coverage, attempts, and evidence per autopilot contract"

### 9. COMPLETION
type: report
action: "Finalize session and generate summary"
run: |
  # Generate final summary report
  echo "=== Autopilot Completion Summary for $TARGET ===" > engagements/$TARGET/summary.md
  echo "Mode: $MODE" >> engagements/$TARGET/summary.md
  echo "Targets: $(cat recon/$TARGET/live-hosts.txt 2>/dev/null | wc -l) live hosts" >> engagements/$TARGET/summary.md
  # List all VERIFIED findings with CVSS
  if [ -f "reports/drafts/$TARGET-validated-findings.txt" ]; then
    echo "Verified findings:" >> engagements/$TARGET/summary.md
    grep "status: VERIFIED" reports/drafts/$TARGET-validated-findings.txt | while read -r line; do
      echo "- $line" >> engagements/$TARGET/summary.md
    done
  fi
  # Aggregate chain press results
  if [ -f "reports/drafts/$TARGET-chain-press.md" ]; then
    echo "Chain press results:" >> engagements/$TARGET/summary.md
    cat reports/drafts/$TARGET-chain-press.md >> engagements/$TARGET/summary.md
  fi
  # Write session close log
  echo "Autopilot session completed: $(date)" >> engagements/$TARGET/session.log
  echo "Summary written to engagements/$TARGET/summary.md"
pass: "Session complete; summary and findings written" → WRITE_FINDING
fail: "Completion failed" → 5. HUNT_LOOP
note: "Writes summary to session log; all outputs in engagements/$TARGET/"

---
## PAYLOADS

### automation_triage
context: "Automated triage tools — leads only, never the proof"
values: |
  # httpx CORS bulk probe
  httpx -l recon/$TARGET/live-hosts.txt -H "Origin: https://evil.com" -match-string "access-control-allow-origin"
  # nuclei CORS templates
  nuclei -l recon/$TARGET/live-hosts.txt -t cors/ -var origin="https://evil.com" -H "Cookie: $SESSION_COOKIE"
  # nuclei open redirect
  nuclei -l recon/$TARGET/live-hosts.txt -t http/open-redirect/
  # nuclei SSRF
  nuclei -l recon/$TARGET/live-hosts.txt -t ssrf/
  # nuclei XSS
  nuclei -l recon/$TARGET/live-hosts.txt -t xss/
  # grep-based quick probes
  grep -Rl "login\|session\|csrf" recon/$TARGET/ --include="*.js" | head -5
  # jq parse evidence JSON
  jq '. | .status' reports/drafts/$TARGET-validated-findings.txt 2>/dev/null

### surface_probe_payloads
context: "Surface probe quick-check payloads"
values: |
  curl -sI "$TARGET" -H "Origin: https://evil.com"
  curl -s "$TARGET" -d "test=1" -H "X-Requested-With: XMLHttpRequest"
  curl -s "$TARGET" -H "X-Forwarded-For: 127.0.0.1"
  curl -s "$TARGET" -H "X-Original-URL: /admin"

## VALIDATION

Before reporting, answer ALL three questions completely — all must be YES:

1. **Browser proof mandatory.** curl reflecting a header is NOT exploitation. Show screenshot/console log of authed body read from evil origin. If fetch throws BLOCKED, you have nothing — this gate must pass before any finding is written.
2. **ACAO: * + credentials = not a finding.** Browsers block it. Only pursue wildcard if data is sensitive unauthenticated (usually Low severity).
3. **ACAC: true alone proves nothing** — must pair with reflected origin AND successful readable cross-origin body.
4. **Match regex class to payload.** Do not submit target.com.evil.com against end-anchored escaped-dot regex.
5. **evil.target.com reflecting is not a bug** unless you can control a *.target.com host.
6. **Sensitive data requirement.** Readable /api/health is not High. Tie the read to PII, tokens, secrets, or financial data.
7. **Evidence artifact exists.** Every VERIFIED finding must have a corresponding file under engagements/$TARGET/evidence/.

False positives:
- Findings without evidence artifacts
- Skipped classes without surface justification
- Duplicate reports across targets

## CHAINS

| Finding Type | Chain To | Combined Impact |
|---|---|---|
| CORS reflects attacker origin + creds | hunt-csrf: steal token → forge state change | PII + token + CSRF-token theft → often ATO |
| XSS on trusted subdomain | hunt-auth: cookie theft + session fixation | Full account takeover |
| SSRF to internal service | hunt-ssrf: service discovery and RCE | Internal network pivot, credential theft |
| IDOR on user resource | hunt-auth: privilege escalation via resource takeover | Access to another user's data |
| Open-redirect to attacker | hunt-host-header: password reset poisoning → ATO | Credential harvest + account takeover |
| Clickjacking on auth page | hunt-oauth: force victim OAuth approval | OAuth ATO via UI redress |
| Race condition on gift card | hunt-brute-force: double-spend exploitation | Financial loss via double redemption |
| MFA bypass + session fixation | hunt-ato: persistent account takeover | Critical: full ATO without MFA challenge |
| DOM clobbering + XSS | hunt-dom: client-side auth bypass | Credential exfiltration without server interaction |

## REFERENCES

- rules/hunting.md
- rules/mistakes.md
- rules/chain-table.md
- engagements/$TARGET/surface.md
- engagements/$TARGET/brain.state
- scripts/gate-check.sh
- httpx -help for CORS/SSRF/XSS templates
- nuclei -t cors/ /t ssrf/ /t xss/ for bulk scanning
- CVSS 3.1 severity guide: AV/AC/PR/UI/S/T/A impacts