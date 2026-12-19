---
name: brain
description: "Manage the engagement brain. Subcommands: 'init' to set up, 'brief <target>' for pre-flight, 'status' for overview, 'exhausted [target]' to see dead ends."
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /brain with subcommand"
requires:
  - "engagement scope defined in scope.txt"
skip_if:
  - "no engagement active"

## GRAPH

### 1. ROUTE_SUBCOMMAND
type: decide
action: "Parse $ARGUMENTS and route to the correct dispatch node"
conditions:
  - "'init'" → 2. RUN_INIT
  - "'brief <target>'" → 3. RUN_BRIEF
  - "'status'" → 4. RUN_STATUS
  - "'exhausted [target]'" → 5. RUN_EXHAUSTED
  - "'record <target> <status> <technique> <details>'" → 6. RUN_RECORD

### 2. RUN_INIT
type: act
action: "Initialize brain for new engagement — dispatch scope and matrix setup"
run: |
  # Dispatch matrix skill to enumerate all hunt skills against target
  scripts/matrix.sh --target $TARGET --fill-applicable
  # Load scope and surface from recon
  TARGET=$TARGET scripts/recon.sh $TARGET
  # Initialize brain state file
  echo "{}" > brain_state.json
  # Populate initial surface from recon
  [ -f recon/$TARGET/live-hosts.txt ] && cat recon/$TARGET/live-hosts.txt > brain_surface.txt
→ 7. UPDATE_INDEX

### 3. RUN_BRIEF
type: act
action: "Load pre-flight target context — dispatch tech-stack identification"
run: |
  # Identify tech stack from JS bundle, headers, and responses
  grep -i "X-Powered-By" recon/$TARGET/headers.txt 2>/dev/null
  grep -i "server:" recon/$TARGET/headers.txt 2>/dev/null
  # Dispatch appropriate hunt skills based identified stack
  # If Node/Express detected: invoke bh-hunt-nodejs surface check
  # If PHP detected: invoke bh-hunt-llm-ai surface check  
  # If Java detected: invoke bh-hunt-deserialization surface check
  # If ASP.NET detected: invoke bh-hunt-aspnet surface check
  # If GraphQL detected: invoke bh-hunt-graphql surface check
→ 7. UPDATE_INDEX

### 4. RUN_STATUS
type: act
action: "Show engagement brain overview — aggregate all recorded findings"
run: |
  # Aggregate all VERIFIED findings from brain state
  jq -r '.findings[] | select(.status=="VERIFIED") | "\(.target)|\(.technique)|\(.severity)|\(.summary)"' brain_state.json
  # Show exhausted dead ends
  jq -r '.exhausted[] | "\(.target)|\(.technique)|\(.reason)"' brain_state.json
→ 7. UPDATE_INDEX

### 5. RUN_EXHAUSTED
type: act
action: "List dead ends for target — why each technique was skipped"
run: |
  jq -r '.exhausted[] | "Target: \(.target) | Technique: \(.technique) | Why: \(.reason)"' brain_state.json
  # Also list skills that had no applicable endpoints or all paths failed validation
→ 7. UPDATE_INDEX

### 6. RUN_RECORD
type: act
action: "Record a finding or status to brain state"
run: |
  # Append record to brain_state.json with target, surface, technique, status, evidence, next_action
  # Required fields: target, surface, technique, status, evidence path, next_action
  # Format: jq --arg t "$TARGET" --arg tech "$TECHNIQUE" --arg status "$STATUS" \
  #   --arg evidence "$EVIDENCE" --arg next "$NEXT_ACTION" \
  #   '.findings += [{"target":$t,"technique":$tech,"status":$status,"evidence":$evidence,"next_action":$next}]' \
  #   brain_state.json > brain_state.json.tmp && mv brain_state.json.tmp brain_state.json
note: "Every record must include: target, surface, technique, status, evidence path, and next_action
  Exhausted entries must include the tested matrix and why evidence is strong enough to skip later
  Never store "no bug" without documenting what was tried"
→ 7. UPDATE_INDEX

### 7. UPDATE_INDEX
type: act
action: "Aggregate and update MEMORY.md index if state changed"
run: |
  # Dispatch: consolidate all findings, deduplicate, update index
  # Read brain_state.json, produce consolidated view for the engagement
  # Use jq to summarize brain state (no Python dependency needed)
  jq -n \
    --argjson total "$(jq 'length' brain_state.json 2>/dev/null || echo 0)" \
    --argjson verified "$(jq '[.findings[] | select(.status=="VERIFIED")] | length' brain_state.json 2>/dev/null || echo 0)" \
    --argjson exhausted "$(jq '[.exhausted[]] | length' brain_state.json 2>/dev/null || echo 0)" \
    '{
      total_findings: $total,
      verified: $verified,
      exhausted: $exhausted
    }' > MEMORY_index.md

## PAYLOADS

### tech_stack_identifiers
context: "Identify target tech stack to route to correct hunt skills"
values: |
  X-Powered-By: PHP/...
  Server: Apache/...
  X-Application-Context: Spring Boot
  Set-Cookie: PHPSESSID
  X-Content-Type-Options: nosniff
  JS bundle references to React/Next.js/Vue/Angular
  .dll or .exe patterns → .NET
  gRPC/Protobuf definitions

### technique_filter
context: "Filter which hunting techniques apply based on tech stack"
values: |
  Node.js: bh-hunt-nodejs, bh-hunt-ssrf, bh-hunt-cors, bh-hunt-xss
  PHP: bh-hunt-llm-ai, bh-hunt-file-upload, bh-hunt-idor, bh-hunt-sqli
  Java: bh-hunt-deserialization, bh-hunt-springboot, bh-hunt-grpc
  .NET: bh-hunt-deserialization, bh-hunt-grpc, bh-hunt-idor
  Python: bh-hunt-deserialization, bh-hunt-ssrf, bh-hunt-xxe
  Go: bh-hunt-ssrf, bh-hunt-idor, bh-hunt-xxe
  GraphQL: bh-hunt-graphql, bh-hunt-ssrf, bh-hunt-cors
  ASP.NET: bh-hunt-aspnet, bh-hunt-idor, bh-hunt-sqli

## VALIDATION

Before recording any finding to the brain, answer ALL:

1. **Tech stack confirmed.** What framework/language does the target run? Route to the correct bh-hunt-* skill set. If unknown, run directory enumeration first.
2. **Surface documented.** Which endpoint(s) were tested? Reference the specific URL path and HTTP method. Include the $ENDPOINT variable value.
3. **Evidence path stored.** Where is the PoC or evidence saved? Must be a file path or OOB callback URL that can be reconstructed by a future agent with no conversation context.
4. **Next action defined.** What should the next hunter try? Must be a specific technique, not "continue hunting."
5. **Exhausted rationale.** If status=exhausted, the reason must document: which matrix entries were tested, what responses were observed, and why the technique is confirmed dead for this target.

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Tech stack identified | Dispatch to appropriate bh-hunt-* skill | Focused hunting on relevant vulnerability classes |
| IDOR pattern found | hunt-idor: test against other users/tenants | Unauthorized data read/write across objects |
| JWT weaknesses found | hunt-jwt-crypto: alg confusion, key confusion | Token forgery → ATO |
| Session issues found | hunt-session: fixation, invalidation gaps | Persistent ATO chains |
| CORS misconfiguration found | hunt-csrf: CSRF token theft from trusted origin | Credentialed read + CSRF = ATO |
| postMessage bypass found | hunt-dom: inject iframe, client auth bypass | DOM-based auth bypass |
| Subdomain takeover candidate | hunt-subdomain: verify + host PoC | Full credentialed read from takeover host |
| Cloud misconfiguration found | hunt-cloud-misconfig: S3/GCS/Blob enum | Data exfil or RCE via cloud services |
| Race condition found | bh-hunt-race-condition: coupon/gift card double-spend | Financial impact via timing |
| MFA bypass found | hunt-mfa-bypass: OTP replay, downgrade | Bypass multi-factor authentication |

## REFERENCES

- OWASP Testing Guide: Reconnaissance and Information Gathering
- OWASP ASVS: Application Security Verification Standards
- Engagement brain state format: brain_state.json schema (target, surface, technique, status, evidence, next_action)
- Standard hunt skill catalog: .claude/skills/bh-hunt-*/
- Matrix template: scripts/matrix.sh
- Recon pipeline: scripts/recon.sh