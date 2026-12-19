---
name: bug-bounty
description: "Bug Bounty Master Workflow — comprehensive roadmap for ANY bug bounty task. Covers recon, pre-hunt intelligence, vulnerability hunting across 20+ classes, AI security testing, A-to-B chaining, and professional reporting. Use for: new target kickoff, systematic recon, specific vuln hunting, source code audit, AI feature testing, finding validation, or report writing."
sources: community, public_research
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Target has internet-facing web assets with authenticated user functionality"
  - "Program scope includes at least one crown jewel (financial, PII, ATO, RCE)"
  - "HackerOne/HackerEarth/Bugcrowd program with disclosed reports available"
  - "Access to target environment (internet, VPN, or corporate network)"
requires:
  - "Two test accounts: attacker (low privilege) and victim (regular user)"
  - "Burp Suite / HTTP client for request manipulation"
  - "Browser with devtools for authentication/cookie inspection"
  - "Note-taking system for tracking leads, dead ends, and confirmed bugs"
skip_if:
  - "Target is API-only with no HTML UI (not clickjackable, SSRF/GraphQL still applicable)"
  - "Program has zero disclosed reports (no intel baseline)"
  - "Target shows 403/404 on all probed endpoints after 5 minutes"
  - "Scope is single static page with no interactive features"
related_skills:
  bb-methodology: "Provides 5-phase workflow framework; this skill implements the concrete actions within each phase"
  web2-recon: "For initial subdomain/asset discovery"
  offensive-osint: "For intelligence gathering and tool deployment"
  hunt-dispatch: "For platform-specific attack pattern selection"

## GRAPH

### 1. SCOPE_VALIDATION
 type: probe
 action: "Verify target ownership and scope boundaries"
 run: |
   curl -s "https://hackerone.com/graphql" \
     -H "Content-Type: application/json" \
     -d '{"query":"{ team(handle: \"TARGET_PROGRAM\") { policy_scopes(archived: false) { edges { node { asset_type asset_identifier } } } } }"}'
 pass: "All probed domains resolve to owned assets"
 fail: "Discovered asset not in scope → STOP"
 note: "Scope verification prevents wasted time on out-of-scope findings"

### 2. RECON_INTEL
 type: gather
 action: "Collect subdomains, tech stack, and disclosed reports"
 run: |
   subfinder -d TARGET -silent | anew /tmp/subs.txt
   httpx -l /tmp/subs.txt -status-code -title -tech-detect -o /tmp/live.txt
   curl -s "https://hackerone.com/graphql" | jq '.data.hacktivity_items.nodes[].report.title'
 pass: "At least 10 live subdomains discovered AND 3+ disclosed reports reviewed"
 fail: "Insufficient attack surface → MOVE ON"
 note: "Intelligence drives hunt direction"

### 3. THREAT_MODELING
 type: analyze
 action: "Define crown jewels and attack paths"
 run: |
   echo "CROWN_JEWELS: 1) Financial transfer 2) PII export 3) Admin takeover"
   echo "ATTACK_SURFACE: Auth endpoints, file upload, admin panels"
   echo "PRIORITY: Financial transfer via IDOR"
 pass: "Crown jewel identified AND attack surface mapped"
 fail: "No clear business impact → SKIP TARGET"
 note: "Business impact over vuln class"

### 4. HUNT_START
 type: hunt
 action: "Begin systematic hunting with highest-probability vectors"
 run: |
   # IDOR hunt on user-related endpoints
   ffuf -u "https://TARGET/api/v2/users/FUZZ" -w user_ids.txt -mc 200,301
   # SSRF cloud metadata test
   curl -s "https://TARGET/api/upload?url=http://169.254.169.254/latest/meta-data/"
 pass: "At least one high-probability vector identified"
 fail: "No signals after 30 min → RECON_REPEAT"
 note: "Start with IDOR/SSRF/XSS — highest payout classes"

### 5. VALIDATION_GATE
 type: validate
 action: "7-Question Gate before reporting"
 run: |
   echo "1. Real PoC? 2. Real user impact? 3. In scope? 4. Not duplicate? 5. 3 validation checks? 6. Evidence captured? 7. Triager would approve?"
 pass: "ALL 7 QUESTIONS ANSWERED YES"
 fail: "KILL FINDING — revisit preconditions"
 note: "No report without validation"

### 6. WRITE_REPORT
 type: report
 action: "Submit professional bug bounty report"
 run: |
   # HackerOne template format
   echo "Title: IDOR in /api/v2/users/{id} allows privilege escalation"
   echo "## Summary: Authenticated user can read/write other users' data"
   echo "## Steps: 1) Log in as user A 2) Change ID to user B 3) Access protected endpoint"
   echo "## Impact: Full account takeover possible"
   echo "## CVSS: 9.8 Critical"
 pass: "Report submitted with screenshot and request/response"
 fail: "Report rejected → fix and resubmit"
 note: "Human tone, <600 words, copy-pasteable PoC"

## PAYLOADS

### HTTP Request Template
payload: |
  GET /api/v2/users/123 HTTP/1.1
  Host: TARGET
  Authorization: Bearer <VICTIM_TOKEN>

### Evidence Requirements
  - Screenshot of successful exploitation
  - Burp Suite request/response with modified parameter
  - Original vs modified response comparison
  - Victim's consent (if testing with real account)

### Severity Matrix
  - Critical: Financial/ATO/RCE with working PoC
  - High: PII/Auth bypass/GraphQL data exfil
  - Medium: Read-only data/Sensitive info disclosure
  - Low: Non-sensitive info/weaknesses without exploit

## VALIDATION

Before submitting ANY report, confirm ALL three:
1. You can reproduce the bug with a working HTTP request (no "theoretical" steps)
2. The bug affects a real user who took NO unusual actions (no complex prerequisites)
3. You have concrete evidence showing the actual impact (not just "it returned 200")

False positives to avoid:
- Public read-only pages lacking auth = Low/Informational only
- API endpoints without HTML UI = Not clickjacking targets
- Header absence alone = Not a finding (needs SameSite/cookie bypass)
- SSRF with DNS-only callback = Need internal access or data exfil proof

## CHAINS

| Primary Finding | Chain to | Combined Impact |
|---|---|---|
| IDOR read on user endpoint | hunt-auth-bypass | Full account takeover (read → write)
| SSRF to cloud metadata | hunt-ssrf | IAM credentials → RCE on cloud
| XSS on user profile | hunt-xss | Session hijack → ATO chain
| Open redirect discovered | hunt-oauth | OAuth code theft → account takeover
| S3 bucket listing | hunt-s3 | JS secrets → OAuth bypass → ATO
| Rate limit bypass | hunt-otp | OTP brute force → account takeover |

## REFERENCES

- bb-methodology/SKILL.md — 5-phase workflow framework
- offensive-osint/SKILL.md — Intelligence gathering techniques
- hunt-dispatch/SKILL.md — Platform-specific attack patterns
- sisakulint documentation — GitHub Actions security scanning
- PortSwigger Web Academy — Free vulnerability labs for practice
- PayloadsAllTheThings — Comprehensive payload reference
- HackerOne Hacktivity — Disclosed reports for intelligence

---