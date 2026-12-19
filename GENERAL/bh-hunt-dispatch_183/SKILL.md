---
name: hunt-dispatch
description: "Skill-set loader for /hunt orchestrator. Fingerprints target, selects platform attack skills, and loads the Red Team or WAPT skill set based on mode and box parameters."
sources: community
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "mode: redteam or wapt"
  - "box: blackbox or greybox (for wapt mode)"
requires:
  - "authorized scope asserted by operator via /hunt invocation"
  - "mode parameter present and valid"
  - "if greybox: session cookie or token validated"
skip_if:
  - "mode not redteam/wapt or missing"
  - "box missing for wapt mode"
  - "no matching platform skills after fingerprint"
related_skills:
  okta-attack: "SSO fabric detection"
  m365-entra-attack: "Microsoft identity"
  enterprise-vpn-attack: "Perimeter appliance"
  vmware-vcenter-attack: "VMware platform"
  cloud-iam-deep: "Cloud IAM"
  hunt-rce: "RCE hunting"
  hunt-sqli: "SQL injection"
  hunt-ssrf: "SSRF hunting"
  hunt-ato: "Account takeover"
  hunt-auth-bypass: "Auth bypass"
  hunt-saml: "SAML exploitation"
  hunt-oauth: "OAuth testing"
  hunt-mfa-bypass: "MFA bypass"
  hunt-file-upload: "File upload testing"
  hunt-http-smuggling: "HTTP smuggling"
  hunt-cloud-misconfig: "Cloud misconfig"
  hunt-sharepoint: "SharePoint"
  hunt-aspnet: "ASP.NET"
  bb-methodology: "Engagement methodology"
  redteam-mindset: "Red team mindset"
  report-writing: "Report format"

## GRAPH

### 1. PARSE_MODE
type: decision
action: "Parse invocation parameters for mode and box"
run: |
  read args: mode=$MODE, box=$BOX
  validate mode in [redteam, wapt]
  if mode=wapt validate box in [blackbox, greybox]
pass: "Valid mode and box parameters" → 2. LOAD_SKILLS
fail: "Invalid or missing parameters" → 5. SKIP
note: "Uses $TARGET for host context"

### 2. LOAD_SKILLS
type: action
action: "Load always-on skills, fingerprint platform skills, mode-specific hunt skills"
run: |
  # always-on
  skill redteam-mindset
  skill mid-engagement-ir-detection
  # platform (if any)
  skill okta-attack
  skill m365-entra-attack
  skill enterprise-vpn-attack
  skill vmware-vcenter-attack
  skill cloud-iam-deep
  skill supply-chain-attack-reon
  skill apk-redteam-pipeline
  # mode-specific
  if mode=redteam:
    skill hunt-rce
    skill hunt-sqli
    skill hunt-ssrf
    skill hunt-ato
    skill hunt-auth-bypass
    skill hunt-saml
    skill hunt-oauth
    skill hunt-mfa-bypass
    skill hunt-file-upload
    skill hunt-http-smuggling
    skill hunt-cloud-misconfig
    skill hunt-sharepoint
    skill hunt-aspnet
  if mode=wapt:
    skill bb-methodology
    skill security-arsenal
    skill triage-validation
    skill hunt-xss
    skill hunt-sqli
    skill hunt-ssrf
    skill hunt-rce
    skill hunt-xxe
    skill hunt-idor
    skill hunt-auth-bypass
    skill hunt-ato
    skill hunt-graphql
    skill hunt-api-misconfig
    skill hunt-business-logic
    skill hunt-llm-ai
    skill hunt-ssti
    skill hunt-cache-poison
    skill hunt-subdomain
    skill hunt-cloud-misconfig
    skill hunt-misc
    skill hunt-csrf
    skill hunt-ntlm-info
    skill hunt-lfi
    skill hunt-nosqli
    skill hunt-deserialization
    skill hunt-cors
    skill hunt-host-header
    skill hunt-open-redirect
    skill hunt-brute-force
    skill hunt-session
    skill hunt-ldap
    skill hunt-nextjs
    skill hunt-nodejs
    skill hunt-dom
    skill hunt-websocket
    skill hunt-grpc
    skill hunt-laravel
    skill hunt-springboot
    skill hunt-k8s
    skill hunt-cicd
    skill hunt-source-leak
    skill hunt-tls-network
    skill hunt-aspnet
    skill hunt-sharepoint
    skill report-writing
pass: "All skills loaded without error" → 3. PRINT_TAXONOMY
fail: "Skill load error or timeout" → 5. SKIP
note: "Run uses $TARGET/$ENDPOINT for each skill invocation"

### 3. PRINT_TAXONOMY
type: report
action: "Generate and output taxonomy of loaded skills"
run: |
  printf "loaded for %s (%s): %d skills\n" "$MODE" "$BOX" $SKILL_COUNT
  list categories: mindset, platform, auth, inj, infra, stack, reporting
pass: "Taxonomy printed successfully" → 4. RETURN_CONTROL
fail: "Taxonomy generation failed" → 5. SKIP

### 4. RETURN_CONTROL
type: action
action: "Return control to /hunt orchestrator for active testing"
run: |
  exit 0
pass: "Control returned to /hunt" → 6. DONE
fail: "Return failed" → 5. SKIP

### 5. SKIP
type: terminal
action: "Abort dispatch due to invalid input or error"
note: "No further action"

### 6. DONE
type: terminal
action: "Dispatch completed, skills loaded and taxonomy printed"
note: "Ready for /hunt active testing"

## PAYLOADS

skills_loaded:
  - list of invoked skill names
taxonomy:
  mode: "$MODE"
  box: "$BOX"
  categories:
    mindset: [...]
    platform: [...]
    auth: [...]
    inj: [...]
    infra: [...]
    stack: [...]
    reporting: [...]
execution_context:
  target: "$TARGET"
  endpoint: "$ENDPOINT"
  session_cookie: "$SESSION_COOKIE"

## VALIDATION

Before proceeding, confirm ALL three:
1. Mode parameter is present and valid (redteam or wapt)
2. If mode=wapt, box parameter is present (blackbox or greybox)
3. All required always-on skills load successfully without error

## CHAINS

| From this dispatch | Chain to | Combined impact |
|---|---|---|
| Dispatch loads hunt-ato | hunt-auth-bypass | Account takeover via credential theft |
| Dispatch loads hunt-sqli | hunt-rce | SQL injection leads to RCE |
| Dispatch loads hunt-oauth | hunt-saml | OAuth abuse via SAML misconfig |
| Dispatch loads hunt-cloud-misconfig | cloud-iam-deep | Cloud IAM discovery and exploitation |
| Dispatch loads bb-methodology | report-writing | Methodology applied to findings |
| Dispatch loads redteam-mindset | mid-engagement-ir-detection | IR awareness during red team |

## REFERENCES

- Skill loading order documented in /hunt orchestrator
- Platform fingerprinting signals mapping in step 1
- Report format selection based on mode
- Related skills listed in PRECONDITIONS section
- Engagement context and scope rules from original skill

---