---
name: redteam-mindset
description: Red-team operator discipline — the mindset corrections that separate offensive testing from defensive WAPT. Built from authorized red-team work where conservative defaults caused multiple findings to be missed and one to be incorrectly retracted. Use at the START of any red-team engagement and again whenever feeling stuck or considering "stopping" on a defended target. The single most important skill to load when scope is "external red team" not "bug bounty / WAPT".
sources: authorized-engagement
report_count: 1
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Engagement scope indicates red team, adversary emulation, assume breach, or TIBER-style"
    - "Operator considers retracting a finding or calling a defense \"working as intended\""
    - "Blockers (captcha, rate limit, WAF, CA-block, lockout) encountered"
    - "Tendency to prioritize IDOR/CSRF/XSS over access-yielding bugs"
    - "Discovery of vuln on one app with sister apps untested"
requires:
  - "Confirmed red team engagement authorization covering full scope"
  - "Access to in-scope targets and testing infrastructure"
  - "Engagement journal and state management initialized"
skip_if:
  - "Program is bug bounty (use bug-bounty skill)"
  - "Assessment is WAPT/PCI (use OWASP-aligned skills)"
  - "Engagement is pure compliance audit"
related_skills:
  recon-scope-triage: "Determines which assets belong to target before applying aggressive probing"
  hunt-sqli: "Technique skill for SQL injection findings discovered through red team cadence"
  hunt-rce: "Technique skill for RCE findings discovered through red team cadence"
  mid-engagement-ir-detection: "Captures defense changes as findings during engagement"
  redteam-report-template: "Formats red team deliverables differently from bug bounty reports"

## GRAPH

### 1. VERIFY_SCOPE
type: probe
action: "Confirm engagement scope is red team"
run: |
  # Review engagement charter and scope documentation
  cat /path/to/scope.txt | grep -i "red team\|adversary emulation\|assume breach\|TIBER"
pass: "Scope matches red team criteria" → 2. APPLY_MINDSET
fail: "Scope does not match" → 5. SKIP
note: "Scope verification is prerequisite; bug bounty or WAPT scopes use different skills"

### 2. APPLY_MINDSET
type: detect
action: "Load redteam-mindset discipline"
run: |
  # Load skill logic (conceptual)
  # In automation: skill invoke redteam-mindset
  # Ensure mindset corrections are active
pass: "Mindset corrections active" → 3. PROBE_SURFACES
fail: "Mindset not applied" → 5. SKIP
note: "Mindset is the operational foundation; without it, findings may be missed or retracted incorrectly"

### 3. PROBE_SURFACES
type: probe
action: "Execute comprehensive surface probing per cadence"
run: |
  # Top-100 path probe
  curl -s "https://$TARGET/api" -o /dev/null -w "%{http_code}"
  curl -s "https://$TARGET/admin" -o /dev/null -w "%{http_code}"
  # robots.txt harvest
  curl -s "https://$TARGET/robots.txt" > /tmp/robots.txt
  # JS bundle harvest
  curl -s "https://$TARGET/static/js/app.js" > /tmp/app.js
  # Form discovery and SQLi probe
  curl -s -X POST "https://$TARGET/login" -d "user=admin&pass=' OR 1=1 --" -H "Content-Type: application/x-www-form-urlencoded"
pass: "All in-scope surfaces probed per cadence" → 4. VALIDATE_FINDINGS
fail: "Some surfaces not probed" → 6. CONTINUE_PROBING
note: "Aggressive default: probe every live surface, not just sample"

### 4. VALIDATE_FINDINGS
type: detect
action: "Cross-validate findings with >=2 techniques"
run: |
  # Example validation for SQLi
  curl -s "https://$TARGET/$ENDPOINT?id=1' UNION SELECT 1" -o /tmp/response1.html
  curl -s "https://$TARGET/$ENDPOINT?id=1' UNION SELECT 2" -o /tmp/response2.html
  # Compare outputs for confirmation
pass: "Findings validated with cross-technique evidence" → 7. DOCUMENT_FINDINGS
fail: "Validation failed" → 8. RETEST
note: "Single signal is not definitive; require at least 2 distinct confirmations"

### 5. SKIP
type: report
action: "Skill not applicable to this engagement"
run: |
  echo "Redteam-mindset not applicable: scope or program type mismatch" >> /tmp/engagement.log
pass: "Documented" → TERMINAL_SKIP
fail: "Documentation failed" → TERMINAL_SKIP
note: "Terminal state: skill bypassed"

### 6. CONTINUE_PROBING
type: probe
action: "Continue probing remaining surfaces"
run: |
  grep -oP '(?<=Disallow: ).*' /tmp/robots.txt | while read path; do
    curl -s "https://$TARGET$path" -o /dev/null
  done
pass: "All surfaces now probed" → 4. VALIDATE_FINDINGS
fail: "Still incomplete after retry" → 9. NOT_VULNERABLE
note: "Loop back to validation once coverage complete"

### 7. DOCUMENT_FINDINGS
type: report
action: "Record findings with evidence and impact"
run: |
  cat > /tmp/finding_$(date +%s).json << EOF
  {
    "ts": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "finding": "Mindset correction applied",
    "evidence": "Engagement charter confirmed, cadence followed, findings validated",
    "impact": "Ensures comprehensive testing and correct triage"
    }
  EOF
pass: "Findings documented" → TERMINAL_WRITE_FINDING
fail: "Documentation failed" → TERMINAL_SKIP
note: "Documentation is part of deliverable; without it, findings are not actionable"

### 8. RETEST
type: probe
action: "Re-execute failed validation with alternative vectors"
run: |
  curl -s -H "X-Forwarded-Host: evil.com" "https://$TARGET/$ENDPOINT"
  curl -s -d "payload=alternate" "https://$TARGET/$ENDPOINT"
pass: "Alternative vector succeeds" → 4. VALIDATE_FINDINGS
fail: "All vectors failed" → 9. NOT_VULNERABLE
note: "Defense may be present; try bypass techniques before concluding"

### 9. NOT_VULNERABLE
type: report
action: "No actionable findings discovered in scope"
run: |
  echo "No actionable vulnerabilities found in red team scope" >> /tmp/engagement.log
pass: "Recorded" → TERMINAL_NOT_VULNERABLE
fail: "Logging failed" → TERMINAL_NOT_VULNERABLE
note: "Terminal state: engagement may continue on other targets"

## PAYLOADS

- Scope verification: conceptual check of engagement documents
- Surface probing payloads:
  - Top-100 path probe commands (`$TARGET/api`, `$TARGET/admin`)
  - robots.txt harvest (`$TARGET/robots.txt`)
  - JS bundle extraction (`$TARGET/static/js/app.js`)
  - SQLi marker-discipline payloads (12+ classes)
- Validation payloads:
  - Alternative vectors for re-test (header injection, parameter tampering)
  - Cross-technique confirmation commands (different SLEEP variants, boolean comparisons)

## VALIDATION

Before reporting, confirm ALL three:
1. Engagement is confirmed red team scope with full authorization
2. All in-scope surfaces have been probed per cadence (paths, robots, JS, forms, APIs)
3. Every finding has >=2 cross-technique confirmations

## CHAINS

| Finding type | Chain to | Combined impact |
|---|---|---|
| Mindset correction applied | redteam-report-template | Produces client-facing red team deliverable |
| Surface probing complete | hunt-sqli | Enables SQLi hunting on discovered endpoints |
| Blockers encountered | mid-engagement-ir-detection | Captures defense changes as operational findings |
| Sister-app pattern detected | hunt-spa-api | Sweeps similar backend templates across apps |

## REFERENCES

- recon-scope-triage
- hunt-sqli
- hunt-rce
- mid-engagement-ir-detection
- redteam-report-template
- Engagement charter and SOW documents
- Red team pattern library (auth-bypass, SQLi, RCE classes)
- Authorized-engagement revalidation notes (2026-05-17)