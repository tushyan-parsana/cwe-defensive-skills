---
name: bugcrowd-reporting
description: "Bugcrowd-specific reporting tactics complementing report-writing: VRT category search-and-fallback strategy when no exact match exists, manual severity override when VRT defaults underrate impact, severity-request paragraph as first body section, OOS-clause rebuttal templates (rate limiting on auth-flow endpoints, debug-info framing, user-enumeration with sensitive PII, theoretical-issue counter), chained-finding cross-reference patterns, target selection for QA-vs-prod programs, researcher-side hygiene (Bugcrowdninja email alias, account state restoration, friendly-tester posture). Use when filing a Bugcrowd submission, when VRT default seems wrong, when triager closes as OOS or downgrades severity, when chaining linked submissions, or when scope distinguishes production from QA. Pairs with report-writing and triage-validation."
sources: bugcrowd, community
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Bugcrowd program"
  - "VRT category"
  - "severity-request"
  - "OOS rebuttal"
requires:
  - "validated finding (passed triage-validation 7Q gate)"
  - "target is a Bugcrowd-managed program"
skip_if:
  - "target is HackerOne / Intigriti / Immunefi (use report-writing instead)"
  - "engagement mode is red-team (use redteam-report-template)"
related_skills:
  report-writing: "body skeleton templates (H1/BC/Intigriti/Immunefi), CVSS, downgrade counters, pre-submit checklist"
  triage-validation: "7Q gate — runs BEFORE this skill; only validated findings reach VRT mapping"
  evidence-hygiene: "cookie + PII redaction before attaching screenshots/HARs"
  bb-methodology: "PART 0 confirms engagement mode is bug-bounty + target is Bugcrowd"

## GRAPH

### 1. CONFIRM_PLATFORM
type: gate
action: "Confirm target program is Bugcrowd-managed"
conditions:
  - "program URL contains bugcrowd.com"
  - "submission form has VRT dropdown"
pass: "Bugcrowd confirmed" → 2. SELECT_VRT
fail: "not Bugcrowd" → SKIP (use report-writing for other platforms)

### 2. SELECT_VRT
type: act
action: "Search VRT dropdown for best-fit category using 5-level hierarchy"
run: |
  # Search order (try each, pick highest-severity accurate match):
  # 1. Bug's primary class (IDOR, XSS, SSRF, auth bypass, 2FA bypass)
  # 2. Data category exposed (PII, sensitive data, secrets)
  # 3. Control bypassed (broken access control, authentication bypass)
  # 4. Endpoint type (no rate limiting on form > login)
  # 5. Generic parent (Server Security Misconfiguration > Other)
note: "Never misrepresent the bug class for a higher default severity — triagers reassign and flag"
pass: → 3. CHECK_VRT_SEVERITY

### 3. CHECK_VRT_SEVERITY
type: decide
action: "Compare VRT auto-suggested severity against actual impact"
conditions:
  - "VRT default matches actual impact" → 5. CHECK_OOS_RISK
  - "VRT default underrates impact" → 4. WRITE_SEVERITY_REQUEST
  - "no good VRT exists" → 4A. VRT_FALLBACK
note: "VRT defaults are not fixed — read the CURRENT form's auto-suggestion for THIS program"

### 4A. VRT_FALLBACK
type: act
action: "Pick Server Security Misconfiguration > Other or Broken Access Control > Other; lead body with VRT mapping note"
pass: → 4. WRITE_SEVERITY_REQUEST

### 4. WRITE_SEVERITY_REQUEST
type: act
action: "Write severity-request paragraph as FIRST section of description body"
run: |
  # Template:
  # ## Severity request — please review carefully before applying VRT default
  #
  # The closest VRT category for this finding is "[chosen VRT]," which Bugcrowd
  # defaults to **P[N]**. **I am requesting evaluation at P[M] [standalone | in
  # chain with submission XXXX]** for the following reasons:
  #
  # 1. **[Impact axis 1]** — [specific reason exceeding VRT default]
  # 2. **[Impact axis 2]** — [cite program's own Focus Areas]
  # 3. **[Impact axis 3]** — [compare to historical payouts for same data class]
note: "Never use 'could potentially' or 'may allow' — these are downgrade-bait"
pass: → 5. CHECK_OOS_RISK

### 5. CHECK_OOS_RISK
type: decide
action: "Does the finding risk being auto-closed by an OOS clause?"
conditions:
  - "rate-limit on auth endpoint" → 6A. REBUTTAL_RATE_LIMIT
  - "schema/introspection finding" → 6B. REBUTTAL_DEBUG_INFO
  - "user enumeration with PII" → 6C. REBUTTAL_USER_ENUM
  - "triager may call theoretical" → 6D. REBUTTAL_THEORETICAL
  - "no OOS risk" → 7. CHECK_CHAIN
note: "Pre-empt auto-close by quoting the OOS clause and explaining why it doesn't apply"

### 6A. REBUTTAL_RATE_LIMIT
type: act
action: "Include In-scope justification: endpoint IS authentication (accepts password/token/OTP), so 'non-authentication' OOS qualifier does not apply"
pass: → 7. CHECK_CHAIN

### 6B. REBUTTAL_DEBUG_INFO
type: act
action: "Include In-scope justification: bypass converts authorization gate to no-op; impact is mutation-surface unlock, not information leakage"
pass: → 7. CHECK_CHAIN

### 6C. REBUTTAL_USER_ENUM
type: act
action: "Include In-scope justification: data leaked is PII (real name/phone/SSN), not 'low-risk' handle enumeration; defeats program's own anti-fraud controls"
pass: → 7. CHECK_CHAIN

### 6D. REBUTTAL_THEORETICAL
type: act
action: "Include In-scope justification: PoC demonstrates end-to-end exploitation with N HTTP requests/screenshots/HAR"
pass: → 7. CHECK_CHAIN

### 7. CHECK_CHAIN
type: decide
action: "Is this finding part of a multi-primitive chain?"
conditions:
  - "standalone finding" → 9. SELECT_TARGET
  - "chain primitive" → 8. CROSS_REFERENCE
note: "Chain primitives filed FIRST (each at standalone severity); chain consumer filed AFTER with real UUIDs"

### 8. CROSS_REFERENCE
type: act
action: "Add chain cross-references using submission UUIDs"
run: |
  # In chain consumer body (near top):
  # ## Chain partners (filed as separate reports)
  # - **submission [UUID-1]** — [primitive 1 description]
  # - **submission [UUID-2]** — [primitive 2 description]
  #
  # In each primitive body:
  # ## Chain context
  # This finding is the [N]th of [M] independent primitives...
  # Full chain narrative in submission [UUID].
note: "Don't claim each primitive is independently P1; don't paste full chain narrative into every primitive"
pass: → 9. SELECT_TARGET

### 9. SELECT_TARGET
type: decide
action: "Select correct target dropdown entry (QA vs production)"
conditions:
  - "tested on production" → 10. HYGIENE_CHECK (pick production target)
  - "tested on QA" → 9A. QA_DISCLAIMER
  - "cross-asset finding" → 10. HYGIENE_CHECK (pick highest-impact asset, list others in body)

### 9A. QA_DISCLAIMER
type: act
action: "Add QA-disclaimer paragraph: tested in QA per program rules; production may enforce additional controls"
pass: → 10. HYGIENE_CHECK

### 10. HYGIENE_CHECK
type: gate
action: "Pre-submission researcher hygiene checklist"
conditions:
  - "using @bugcrowdninja.com alias on target account"
  - "account state will be restored post-PoC"
  - "cookie/session will be rotated post-submission"
  - "submission order: chain primitives → consumer → standalone P3s → OOS-risky last"
pass: → 11. SUBMIT
fail: "fix hygiene items first" → 10. HYGIENE_CHECK

### 11. SUBMIT
type: act
action: "Submit report; then immediately rotate session cookie + password"
run: |
  # Post-submission:
  # 1. Log out + log back in (rotates session cookie shown in screenshots)
  # 2. Change password to fresh value (kills any password in PoC)
  # 3. Edit each chain primitive to backfill consumer's UUID
  # 4. Save unredacted artifacts locally (triager may request)
note: "Don't file all findings in minutes (looks like spam); don't disclose publicly until program says OK"
pass: → DONE

## PAYLOADS

### vrt_common_mappings
context: "Quick-reference VRT mappings for common finding types"
values: |
  ATO via missing 2FA on pw change → Broken Auth > 2FA/MFA > Bypass (fallback: Auth Bypass > Other)
  Password oracle no rate limit → Auth Bypass > Other (fallback: No Rate Limiting > Login)
  GraphQL introspection/APQ bypass → Server Security Misconfiguration > Other
  Username→real-name PII enum → Sensitive Data Exposure > PII Leakage (fallback: BAC > Other)
  State desync on security action → Application-Level DoS > Other
  Email/SMS pumping on auth endpoint → No Rate Limiting > Email-Triggering / SMS-Triggering
  Token brute-force (OTP/reset) → Auth Bypass > Other (fallback: No Rate Limiting > Action)

### severity_request_template
context: "First section of description body when VRT default underrates impact"
values: |
  ## Severity request — please review carefully before applying VRT default
  
  The closest VRT category for this finding is "[chosen VRT]," which Bugcrowd
  defaults to **P[N] ($X-$Y in [program]'s rubric)**. **I am requesting
  evaluation at P[M] [standalone | in chain with submission XXXX]** for:
  
  1. **[Impact axis 1]** — [exceeds VRT default's example]
  2. **[Impact axis 2]** — [cite program Focus Areas]
  3. **[Impact axis 3]** — [historical payout comparison]

### oos_rebuttal_templates
context: "In-scope justification blocks for common OOS auto-close scenarios"
values: |
  RATE_LIMIT: "OOS excludes non-authentication endpoints; this IS authentication (accepts pw/token/OTP)"
  DEBUG_INFO: "not debug info; bypass converts authz gate to no-op = mutation-surface unlock"
  USER_ENUM: "data is PII (real name/phone), not low-risk handle; defeats program anti-fraud"
  THEORETICAL: "PoC demonstrates end-to-end exploitation with [N] requests/screenshots/HAR"

### chain_cross_reference_template
context: "Cross-reference blocks for chain consumer and primitives"
values: |
  CONSUMER: "## Chain partners (filed as separate reports)\n- **submission [UUID]** — [primitive desc]"
  PRIMITIVE: "## Chain context\nThis finding is [N]th of [M] primitives; full chain in submission [UUID]"

## VALIDATION

Before submitting to Bugcrowd, answer:
1. Did the finding pass triage-validation 7Q gate? (prerequisite — never skip)
2. Is the VRT category the most specific ACCURATE match? (never misrepresent for higher default)
3. If VRT default underrates: is the severity-request paragraph the FIRST body section?
4. If OOS-adjacent: does the In-scope justification quote the clause and explain why it doesn't apply?
5. Are chain cross-references bidirectional (consumer ↔ primitive UUIDs)?
6. Was evidence routed through evidence-hygiene for cookie + PII redaction?

## CHAINS

| From this skill | Chain to | Combined workflow |
|---|---|---|
| VRT-mapped finding | report-writing | body skeleton + Bugcrowd overlay = complete submission |
| Validated finding | evidence-hygiene | redacted screenshots/HARs attached to submission |
| Chain primitives | this skill §8 | bidirectional UUID cross-references across submissions |
| OOS-closed finding | this skill §4-6 | rebuttal paragraph reopens or prevents auto-close |

## REFERENCES

- Bugcrowd VRT taxonomy — pick most specific accurate match, never misrepresent for higher default
- "one fix = one bounty" — chain primitives with independent fix surfaces are separate bounties
- Severity-request paragraph pattern — P4-default findings escalated to P3 on authorized engagement via first-body-section ask
