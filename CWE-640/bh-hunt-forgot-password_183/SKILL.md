---
name: hunt-forgot-password
description: "Hunt Forgot Password / Account Recovery Authentication Flaws — 5 distinct patterns: (1) username enumeration via different responses for valid vs invalid email, (2) reset token exposed directly in the API response body, (3) reset token not invalidated after use (replay), (4) password reset link works from a different IP/browser (no binding), (5) no rate limit on the reset request endpoint. These are the standalone recovery-flow broken-auth primitives — distinct from reset-email host-header poisoning (hunt-host-header) and the full ATO chain (hunt-ato owns password-reset as an ATO path; prove the primitive here, chain it there). Detection: trace the full forgot-password flow from request to token to use; check response diffs between valid/invalid emails; test token replay after consumption. Medium to High (enumeration=Medium, token-reuse=High, account-takeover=Critical when chained to known-email)."
sources: hackerone_public, public_research
report_count: 6
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "/forgot-password, /reset-password, /api/password/reset, /account/recover"
  - "password reset form on login page"
  - "email/SMS-based account recovery flow"
requires:
  - "target has a password reset or account recovery mechanism"
skip_if:
  - "target uses only SSO/OAuth with no password-based recovery"
related_skills:
  hunt-ato: "owns the full ATO chain — this skill proves the recovery-flow primitive, hand off there for takeover"
  hunt-host-header: "host-header injection during reset email generation (different vuln, same flow)"
  hunt-brute-force: "rate-limit testing on the reset endpoint"
  hunt-auth-bypass: "if reset flow can be skipped entirely (empty/null token)"
  hunt-mfa-bypass: "if MFA required after reset, test bypass there"

## GRAPH

### 1. USERNAME_ENUMERATION
type: probe
action: "Compare responses for valid vs invalid email on the forgot-password endpoint"
run: |
  VALID_EMAIL="admin@$TARGET"
  INVALID_EMAIL="nonexistent@fakedomain12345.com"
  # Valid email
  curl -s -o /tmp/fp_valid -w "status:%{http_code} size:%{size_download}\n" \
    -X POST "https://$TARGET/forgot-password" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$VALID_EMAIL\"}"
  # Invalid email
  curl -s -o /tmp/fp_invalid -w "status:%{http_code} size:%{size_download}\n" \
    -X POST "https://$TARGET/forgot-password" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$INVALID_EMAIL\"}"
  diff /tmp/fp_valid /tmp/fp_invalid
pass: "different message, status code, or body length between valid/invalid" → 2. TOKEN_IN_RESPONSE
fail: "identical responses for both" → 2. TOKEN_IN_RESPONSE
note: "Even timing differences count — valid users hash/lookup while invalid short-circuit"

### 2. TOKEN_IN_RESPONSE
type: probe
action: "Check if the reset token appears in the API response body (not just emailed)"
run: |
  curl -s -X POST "https://$TARGET/forgot-password" \
    -H "Content-Type: application/json" \
    -d '{"email":"your-test@email.com"}' | grep -iE 'token|code|reset|link|url|otp'
pass: "token/code/link visible in response body → immediate ATO vector" → 8. WRITE_FINDING_CRITICAL
fail: "no token in response" → 3. TOKEN_REPLAY

### 3. TOKEN_REPLAY
type: probe
action: "Complete a full reset, then try using the same token again"
run: |
  # Step 1: Request reset for your test account, extract token from email
  # Step 2: Use token to reset password successfully
  curl -s -X POST "https://$TARGET/reset-password" \
    -H "Content-Type: application/json" \
    -d '{"token":"TOKEN_FROM_EMAIL","new_password":"NewPass123!"}'
  # Step 3: Replay the SAME token
  curl -s -X POST "https://$TARGET/reset-password" \
    -H "Content-Type: application/json" \
    -d '{"token":"TOKEN_FROM_EMAIL","new_password":"AnotherPass456!"}'
pass: "second use of consumed token succeeds → token not invalidated" → 7. WRITE_FINDING_HIGH
fail: "second use rejected" → 4. TOKEN_EXPIRY

### 4. TOKEN_EXPIRY
type: probe
action: "Test if old tokens remain valid (no expiry) and if new tokens invalidate old ones"
run: |
  # Request token #1 for test account
  # Wait 2+ hours
  # Try token #1 — if it still works, no expiry
  # Request token #2 — try token #1 again — if it works, old tokens not invalidated
note: "OWASP recommends short single-use lifetime. 24h+ valid token = persistence risk for phishing"
pass: "token valid after 2h+ OR old token survives new token request" → 7. WRITE_FINDING_HIGH
fail: "token properly expires and old tokens invalidated" → 5. REFERER_LEAK

### 5. REFERER_LEAK
type: probe
action: "Check if the reset page leaks the token via Referer to third-party resources"
run: |
  # Load the reset page in browser, check Network tab for outbound requests
  # containing the token in Referer header
  curl -s "https://$TARGET/reset-password?token=TEST_TOKEN" \
    | grep -ioE '(src|href)="https?://[^"]*"' | grep -v "$TARGET"
  # If the page loads any cross-origin resources (analytics, CDN, fonts),
  # the full URL with token leaks in Referer
  # Also check: Referrer-Policy header
  curl -sI "https://$TARGET/reset-password?token=TEST_TOKEN" | grep -i referrer-policy
pass: "cross-origin resources loaded AND no Referrer-Policy: no-referrer" → 7. WRITE_FINDING_HIGH
fail: "no cross-origin resources or Referrer-Policy restricts leakage" → 6. RATE_LIMIT

### 6. RATE_LIMIT
type: probe
action: "Test rate limiting on the reset request endpoint"
run: |
  for i in $(seq 1 20); do
    RESP=$(curl -s -o /dev/null -w "%{http_code}" -X POST "https://$TARGET/forgot-password" \
      -H "Content-Type: application/json" \
      -d '{"email":"test@example.com"}')
    echo "Request $i: $RESP"
  done
  # All 200 with no 429/lockout/CAPTCHA = no rate limit
pass: "all requests accepted (no 429, lockout, or CAPTCHA)" → 9. WRITE_FINDING_MEDIUM
fail: "rate limiting kicks in" → 10. NOT_VULNERABLE

### 7. WRITE_FINDING_HIGH
type: report
severity: High
title: "Password Reset — {pattern} on {endpoint}"
evidence:
  - "for replay: same token accepted twice with different passwords"
  - "for no-expiry: token still valid after 2h+"
  - "for Referer leak: network capture showing token in Referer to third-party"
note: "Chain to hunt-ato for full takeover demonstration"

### 8. WRITE_FINDING_CRITICAL
type: report
severity: Critical
title: "Password Reset Token in API Response — {endpoint}"
evidence:
  - "API response body containing the reset token/code/link"
  - "demonstration of using that token to reset any account"

### 9. WRITE_FINDING_MEDIUM
type: report
severity: Medium
title: "Password Reset — {pattern} on {endpoint}"
evidence:
  - "for enumeration: different responses for valid vs invalid email (body/status/timing diff)"
  - "for no rate limit: 20+ requests accepted with no throttling"
note: "Enumeration = Medium. Rate limit gap alone = Medium. Chain with hunt-brute-force for higher severity"

### 10. NOT_VULNERABLE
type: report
severity: none
action: "Password reset flow is properly implemented. Record and move on."

## VALIDATION

Before reporting:
1. Username enumeration: difference is reproducible, server-state-based (not "if this email exists we sent..." which is correct behavior)
2. Token exposure: demonstrate actual password reset using the response token
3. Token replay: second successful use of a consumed token
4. Referer leak: captured outbound request showing token in Referer header
5. Rate limit: 20+ requests with no throttling (not just 3-4 attempts)

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Token in API response | hunt-ato | Immediate ATO of any account |
| Enumeration + no rate limit | hunt-brute-force | Targeted credential stuffing |
| Token Referer leak | hunt-ato | Token harvesting → ATO |
| Token replay | hunt-ato | Persistent reset capability |

## REFERENCES

- H1 #173551: password reset token leaked via Referer header to third-party analytics → ATO
