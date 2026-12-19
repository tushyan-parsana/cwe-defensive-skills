---
name: evidence-hygiene
description: "Evidence-capture and PoC-redaction discipline for bug-bounty submissions: cookie redaction protocol (which fields to mask, Preview annotation / Burp panel hiding / DevTools workflow), PII black-bar discipline (what to mask in other-user data — names, emails, phones, faces — vs what is safe to leave — usernames, trace IDs, request bodies), HAR file sanitization (jq filters for Cookie/Set-Cookie/Authorization headers), Burp Repeater/Intruder screenshot hygiene (hide request body, show only Results table for rate-limit attacks), Chrome DevTools Console PoC patterns (credentials include so cookies are not echoed, labeled console.log), screenshot capture order, filename conventions, post-submission rotation hygiene. Use BEFORE any PoC screenshot, BEFORE attaching a HAR, or whenever preparing evidence with session cookies or other-user PII. Pairs with bugcrowd-reporting and report-writing."
sources: community, operator_experience
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "screenshot"
  - "HAR file"
  - "PoC evidence"
  - "redact"
  - "attach"
requires:
  - "finding with evidence to capture or attach"
skip_if:
  - "no evidence artifacts needed (rare)"
related_skills:
  report-writing: "report body templates consume redacted evidence"
  bugcrowd-reporting: "Bugcrowd attachment system requires redacted evidence"
  triage-validation: "decides WHICH evidence is required; this skill handles HOW to capture/redact"
  bb-methodology: "Phase 5 evidence-capture step routes through this skill"

## GRAPH

### 1. CLASSIFY_DATA
type: decide
action: "Classify each data element in the PoC artifact"
conditions:
  - "your-account secrets (session cookies, OAuth tokens, API keys)" → 2. REDACT_SECRETS
  - "other users' PII (names, emails, phones, addresses, photos)" → 3. REDACT_PII
  - "triager-useful metadata (trace IDs, request IDs, timestamps, test-account UID)" → 4. LEAVE_VISIBLE
  - "test-account passwords (throwaway)" → 4A. PASSWORD_NOTE
note: "Core principle: evidence convinces a triager — anything beyond that should not be in the artifact"

### 2. REDACT_SECRETS
type: act
action: "Mask all session-bearing cookie values, CSRF tokens, Authorization headers, Cookie/Set-Cookie headers"
run: |
  # Safe to leave visible: Cloudflare cookies (__cf_bm, _cfuvid), analytics (_ga),
  # trace IDs (x-datadog-trace-id), server headers (Server: cloudflare)
note: "Session cookie value is the highest-value secret in any PoC — always mask"
pass: → 5. CHOOSE_CAPTURE_METHOD

### 3. REDACT_PII
type: act
action: "Black-bar other-user PII: names, emails (keep domain), phones (keep country code), addresses, DOB, govt IDs, face photos"
run: |
  # Leave visible: JSON key names (proves field returned), field shape/type,
  # YOUR test-account UID/email (proves cross-account), endpoint URL, trace ID
  # In report body: "Real PII fields masked with black rectangles per responsible-disclosure hygiene.
  # Unredacted response available privately on request."
note: "Prove the bug (field was returned to wrong user), not the user's identity"
pass: → 5. CHOOSE_CAPTURE_METHOD

### 4. LEAVE_VISIBLE
type: act
action: "Keep triager-useful metadata visible — trace IDs, request IDs, server timestamps, your test-account UID, GraphQL operation names, response shapes"
pass: → 5. CHOOSE_CAPTURE_METHOD

### 4A. PASSWORD_NOTE
type: act
action: "Throwaway test-account passwords acceptable in screenshots IF rotated immediately after submission"
pass: → 5. CHOOSE_CAPTURE_METHOD

### 5. CHOOSE_CAPTURE_METHOD
type: decide
action: "Select evidence capture method based on artifact type"
conditions:
  - "DevTools Console PoC" → 6. DEVTOOLS_POC
  - "Burp Repeater screenshot" → 7. BURP_REPEATER
  - "Burp Intruder results" → 8. BURP_INTRUDER
  - "HAR file export" → 9. SANITIZE_HAR
  - "general screenshot" → 10. PRE_SCREENSHOT_CHECK

### 6. DEVTOOLS_POC
type: act
action: "Use credentials:'include' pattern — browser sends cookies automatically, they never appear in code or console output"
run: |
  fetch('/api/endpoint', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    credentials: 'include',
    body: JSON.stringify({ /* payload */ })
  }).then(r => r.json()).then(j => console.log("LABEL:", JSON.stringify(j)))
  # Type "allow pasting" first (Chrome anti-self-XSS)
  # Clear console (Cmd+K / Ctrl+L) between multi-step PoC calls
  # For long responses: log summary (Object.keys, critical fields only)
note: "credentials:'include' = cookies sent but never echoed in console — cleanest method"
pass: → 10. PRE_SCREENSHOT_CHECK

### 7. BURP_REPEATER
type: act
action: "Drag request panel divider DOWN to hide Cookie header; capture only response panel showing the bug"
run: |
  # Option A: drag divider to hide request body before screenshot
  # Option B: temporarily delete Cookie header text from Repeater pane (doesn't affect captured request)
  # Capture: right side (response panel) showing JSON/HTML demonstrating the bug
note: "Never screenshot Proxy HTTP history — shows full request/response with cookies"
pass: → 10. PRE_SCREENSHOT_CHECK

### 8. BURP_INTRUDER
type: act
action: "Show only Results table (Request#, Payload, Status, Response received, Length); hide Request/Response sub-panels"
run: |
  # After attack finishes: drag horizontal divider DOWN until only Results table visible
  # Columns to show: Request#, Payload, Status code, Response received, Length
  # Do NOT include Request/Response sub-panels (contain cookies)
pass: → 10. PRE_SCREENSHOT_CHECK

### 9. SANITIZE_HAR
type: act
action: "Strip sensitive headers from HAR using jq before attaching"
run: |
  jq '
    .log.entries |= map(
      (.request.headers |= map(
        if .name | ascii_downcase | IN("cookie", "authorization", "x-csrf-token") then .value = "<REDACTED>" else . end
      )) |
      (.response.headers |= map(
        if .name | ascii_downcase | IN("set-cookie") then .value = "<REDACTED>" else . end
      )) |
      (.request.cookies |= map(.value = "<REDACTED>")) |
      (.response.cookies |= map(.value = "<REDACTED>"))
    )
  ' "$INPUT_HAR" > "${INPUT_HAR%.har}.sanitized.har"
  # Verify: grep -i 'authn\|"cookie"\|authorization' sanitized.har | head -20
  # For IDOR HARs: also gsub victim PII in .response.content.text
note: "If real cookie value appears in grep output, the jq filter missed a field — fix before attaching"
pass: → 10. PRE_SCREENSHOT_CHECK

### 10. PRE_SCREENSHOT_CHECK
type: gate
action: "Pre-screenshot checklist — verify before clicking capture"
conditions:
  - "Network tab Headers panel collapsed or out of frame"
  - "Burp Request panel hidden behind divider"
  - "No 'Copy as cURL' output visible"
  - "DevTools Application > Storage > Cookies tab closed"
  - "Browser URL bar has no session token in query string"
pass: → 11. CAPTURE_ORDER
fail: "fix visible secrets" → 10. PRE_SCREENSHOT_CHECK

### 11. CAPTURE_ORDER
type: decide
action: "Select screenshot pattern based on finding type"
conditions:
  - "state-change finding (password change, email change)" → 12. FIVE_STEP_PATTERN
  - "single-request finding (IDOR read, info disclosure)" → 13. SINGLE_CAPTURE
note: "Take all screenshots in one sitting — mid-session inconsistencies confuse triagers"

### 12. FIVE_STEP_PATTERN
type: act
action: "5-screenshot PoC for state-change findings"
run: |
  # 1. Pre-state verification: verify_password("current") → true
  # 2. The bug itself: update_password(...) succeeds without step-up
  # 3. Post-state negative: verify_password("old") → false
  # 4. Post-state positive: verify_password("new") → true
  # 5. Out-of-band: inbox screenshot (notification email arrived?)
  # Filename: {finding-#}-step{step-#}-{description}.png
  # Example: 04-step2-update-password-no-stepup.png
pass: → 14. POST_CAPTURE_VERIFY

### 13. SINGLE_CAPTURE
type: act
action: "Single screenshot/response capture showing the bug + redacted evidence"
pass: → 14. POST_CAPTURE_VERIFY

### 14. POST_CAPTURE_VERIFY
type: gate
action: "Post-capture verification before saving"
conditions:
  - "opened screenshot at full resolution"
  - "searched for session cookie name substring — not visible"
  - "searched for first 6 chars of cookie value — not visible"
  - "consistent redaction with other PoC screenshots in this engagement"
pass: → 15. POST_SUBMISSION_HYGIENE
fail: "redact and recapture" → 10. PRE_SCREENSHOT_CHECK

### 15. POST_SUBMISSION_HYGIENE
type: act
action: "After clicking Submit: rotate credentials and archive artifacts"
run: |
  # 1. Log out + log back in (rotates session cookie — screenshotted value now dead)
  # 2. Change password to fresh value (screenshotted password now dead)
  # 3. Save unredacted artifacts in local encrypted folder (triager may request)
  # 4. Never share unredacted via email — use platform's private attachment thread
  # 5. Quarterly: sweep ~/security-research/ and ~/Downloads/ for stale engagement artifacts
note: "Most platforms' confidentiality applies to both unresolved AND resolved issues"
pass: → DONE

## PAYLOADS

### har_sanitize_jq
context: "jq filter for stripping sensitive headers from HAR files"
values: |
  .log.entries |= map(
    (.request.headers |= map(
      if .name | ascii_downcase | IN("cookie", "authorization", "x-csrf-token") then .value = "<REDACTED>" else . end
    )) |
    (.response.headers |= map(
      if .name | ascii_downcase | IN("set-cookie") then .value = "<REDACTED>" else . end
    )) |
    (.request.cookies |= map(.value = "<REDACTED>")) |
    (.response.cookies |= map(.value = "<REDACTED>"))
  )

### pii_redaction_template
context: "JSON response with PII redacted but bug proven"
values: |
  {"data":{"contact":{"first_name":"<REDACTED — real first name>","last_name":"<REDACTED>","email":"<REDACTED>@example.com","phone":"<REDACTED>"}}}

### devtools_fetch_template
context: "Clean Console PoC pattern — cookies never appear"
values: |
  fetch('/api/endpoint', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    credentials: 'include',
    body: JSON.stringify({})
  }).then(r => r.json()).then(j => console.log("LABEL:", JSON.stringify(j)))

### filename_convention
context: "Screenshot naming pattern"
values: |
  {finding-#}-step{step-#}-{description}.png
  Examples: 04-step1-verify-true-before.png, 04-step2-update-password-no-stepup.png

## VALIDATION

Before attaching any evidence, answer:
1. Are all session cookie values masked? (highest-priority check)
2. Is other-user PII redacted while keeping JSON key names visible? (proves bug without exposing identity)
3. Does the screenshot capture method avoid showing cookies? (credentials:'include' / panel hiding)
4. Was the HAR sanitized with the jq filter AND verified with grep?
5. Are filenames numbered and descriptive per convention?
6. Will credentials be rotated immediately after submission?

## CHAINS

| From this skill | Chain to | Combined workflow |
|---|---|---|
| Redacted screenshots | report-writing | evidence referenced in report's Supporting Materials section |
| Sanitized HAR | bugcrowd-reporting | attached via platform's private attachment system |
| 5-step PoC capture | triage-validation | Q6 "impact beyond technically possible" proven visually |
| Post-submission rotation | this skill §15 | screenshotted cookies/passwords become dead values |

## REFERENCES

- credentials:'include' pattern — cleanest DevTools PoC method; cookies sent but never echoed
- Burp divider trick — drag request panel down to hide Cookie header before screenshot
- HAR jq sanitization — strip Cookie/Set-Cookie/Authorization; verify with grep before attaching
- 5-step state-change PoC — pre-verify → bug → post-negative → post-positive → OOB notification
