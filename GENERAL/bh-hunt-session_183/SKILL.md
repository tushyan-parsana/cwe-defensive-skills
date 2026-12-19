---
name: hunt-session
description: "Hunt Session Management vulnerabilities — session fixation (no regeneration on login), insufficient invalidation on logout / password-change / email-change, predictable or low-entropy session IDs, JWT-as-session with no exp/revocation, refresh-token rotation/reuse-detection gaps, OAuth/SSO session linkage, device-bound-session (DBSC) downgrade, and cookie attribute issues (Secure/HttpOnly/SameSite/__Host-). Validate with TWO real sessions (attacker A + victim B), body-diff every 200, and OOB confirmation for theft chains. Medium to Critical (fixation→admin hijack, no-invalidation→persistent ATO)."
sources: hackerone_public, portswigger_research, owasp_wstg
report_count: 18
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Set-Cookie header with session token (sid, JSESSIONID, connect.sid, PHPSESSID, laravel_session, _csrf)"
  - "Login/logout endpoints: /login, /logout, /api/login, /api/logout, /oauth/token"
  - "Session token in URL: ?sid= or ?session="
  - "Refresh token endpoint: /auth/refresh, /api/token/refresh"
  - "Missing HttpOnly/Secure/SameSite attributes on session cookies"
  - "Predictable session ID pattern (sequential, timestamp, userId derived)"
  - "JWT without exp claim or jti claim"
  - "OAuth/SSO callback without session binding"
requires:
  - "Target uses cookie-based session authentication"
  - "Two distinct sessions can be captured (attacker A and victim B)"
  - "Protected endpoints return user-specific content for body diff"
skip_if:
  - "Target is API-only with token-based auth (no cookies)"
  - "All session cookies use __Host- prefix with Secure/HttpOnly/SameSite=Strict"
  - "Session tokens rotate on every request (no persistence)"
related_skills:
  hunt-ato: "Session theft leads to account takeover"
  hunt-csrf: "Session fixation via CSRF"
  hunt-xss: "Cookie theft via XSS"
  hunt-api-misconfig: "JWT tampering and key confusion"
  hunt-oauth: "OAuth session linkage flaws"
  hunt-dom: "DOM-based cookie exfiltration"

## GRAPH

### 1. CHECK_SESSION_FIXATION
type: probe
action: "Capture pre-auth session cookie, then login carrying same cookie"
run: |
  curl -s -L -c "$JAR_PRE" "https://$TARGET/$ENDPOINT_LOGIN" -o /dev/null
  PRE=$(get_cookie "$JAR_PRE")
  curl -s -L -c "$JAR_POST" -b "$JAR_PRE" -X POST "https://$TARGET/$ENDPOINT_LOGIN" -d "username=test&password=Pass123" -o /dev/null
  POST=$(get_cookie "$JAR_POST")
  curl -s -L -b "$JAR_POST" "https://$TARGET/$ENDPOINT_ME"
pass: "PRE == POST and /me returns user identity" → 2. CHECK_LOGOUT_INVALIDATION
fail: "PRE != POST or /me returns generic page" → 5. NOT_VULNERABLE
note: "Detects fixation when server reuses anonymous session after authentication"

### 2. CHECK_LOGOUT_INVALIDATION
type: detect
action: "Login as A, capture session, logout, then replay old session"
run: |
  curl -s -L -c "$JAR_A" -X POST "https://$TARGET/$ENDPOINT_LOGIN" -H 'Content-Type: application/json' -d '{"email":"a@example.com","password":"Pass123"}' -o /dev/null
  A=$(get_cookie "$JAR_A")
  BEFORE=$(curl -s -L -b "$JAR_A" "https://$TARGET/$ENDPOINT_ME")
  curl -s -L -b "$JAR_A" -X POST "https://$TARGET/$ENDPOINT_LOGOUT" -o /dev/null
  AFTER=$(curl -s -L -H "Cookie: $A" "https://$TARGET/$ENDPOINT_ME" -w '\n[%{http_code}]')
pass: "AFTER returns 200 and body matches BEFORE" → 3. CHECK_PASSWORD_INVALIDATION
fail: "AFTER returns 401/403 or body differs" → 5. NOT_VULNERABLE
note: "Body diff and negative control required for confirmation"

### 3. CHECK_PASSWORD_INVALIDATION
type: probe
action: "Login as B on same account, change password, replay A's old session"
run: |
  curl -s -L -c "$JAR_B" -X POST "https://$TARGET/$ENDPOINT_LOGIN" -H 'Content-Type: application/json' -d '{"email":"victim@example.com","password":"OldPass"}' -o /dev/null
  SESSION_A=$(get_cookie "$JAR_A")
  BEFORE=$(curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/$ENDPOINT_PROFILE")
  curl -s -L -c "$JAR_B" -X POST "https://$TARGET/$ENDPOINT_CHANGEPASS" -H 'Content-Type: application/json' -d '{"old_password":"OldPass","new_password":"NewPass"}' -o /dev/null
  AFTER=$(curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/$ENDPOINT_PROFILE" -w '\n[%{http_code}]')
pass: "AFTER returns 200 and body matches BEFORE" → 4. CHECK_REFRESH_TOKEN_REUSE
fail: "AFTER returns 401/403 or body differs" → 5. NOT_VULNERABLE
note: "Separate JAR_B simulates victim's browser"

### 4. CHECK_REFRESH_TOKEN_REUSE
type: detect
action: "Obtain refresh token, rotate, then replay old token"
run: |
  RT1=$(curl -s -L -X POST "https://$TARGET/$ENDPOINT_LOGIN" -H 'Content-Type: application/json' -d '{"email":"victim@example.com","password":"OldPass"}' | jq -r '.refresh_token')
  RT2=$(curl -s -L -X POST "https://$TARGET/$ENDPOINT_REFRESH" -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT1\"}" | jq -r '.refresh_token')
  REPLAY=$(curl -s -L -X POST "https://$TARGET/$ENDPOINT_REFRESH" -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT1\"}" -w '\n[%{http_code}]')
pass: "RT1 == RT2 or REPLAY returns new tokens" → 6. CHECK_JWT_EXPIRY
fail: "RT1 != RT2 and REPLAY fails" → 5. NOT_VULNERABLE
note: "No rotation or reuse-detection indicates vulnerability"

### 5. NOT_VULNERABLE
type: report
severity: none
action: "Session management appears hardened"
run: ""
pass: "" → terminal
fail: "" → terminal
note: "Record and move on"

### 6. CHECK_JWT_EXPIRY
type: probe
action: "Decode captured JWT, verify exp claim and jti presence"
run: |
  JWT=$(curl -s -L -b "$JAR_JWT" "https://$TARGET/$ENDPOINT_ME" | jq -r '.access_token')
  b64url(){ local s="${1//-/+}"; s="${s//_//}"; printf '%s' "$s" | base64 -d 2>/dev/null; }
  EXP=$(b64url "$(cut -d. -f2 <<<"$JWT")" | jq -r '.exp')
  JTI=$(b64url "$(cut -d. -f2 <<<"$JWT")" | jq -r '.jti')
pass: "EXP is present and reasonable AND JTI is present" → 7. WRITE_FINDING
fail: "EXP missing or JTI missing" → 8. WRITE_FINDING_JWT
note: "Missing exp/jti enables permanent access"

### 7. WRITE_FINDING
type: report
severity: Medium
title: "Session Management Vulnerability: {type}"
evidence:
  - "Pre-auth and post-auth session cookies showing unchanged value"
  - "Body diff of /me before/after logout showing identical user content"
  - "Body diff of /profile before/after password change showing identical content"
  - "Screenshot or recording of session token in browser storage"
note: "Severity escalates to Critical if fixation leads to admin/SSO session takeover"

### 8. WRITE_FINDING_JWT
type: report
severity: High
title: "JWT Session Without Expiration"
evidence:
  - "Decoded JWT showing missing exp claim"
  - "Decoded JWT showing missing jti claim"
  - "Replayed JWT still returns user data after logout"
  - "Body diff confirming token works post-invalidation"
note: "Stolen JWT provides permanent access"

## PAYLOADS

- Captured pre-auth and post-auth session cookies (name/value)
- Body diff of protected endpoint responses before/after invalidation events
- Refresh token replay showing successful token minting with old token
- JWT decoded payload showing missing exp/jti claims
- Screenshot/recording of session token in browser (if available)
- Out-of-band confirmation (Collaborator receipt) of stolen token

## VALIDATION

Before reporting, confirm ALL three:
1. Two distinct sessions were captured and verified with body diff showing identical user identity
2. A negative control (garbage cookie) fails where the surviving session succeeds
3. Out-of-band evidence (Collaborator, screenshot, log) confirms session token capture or misuse

## CHAINS

| Session finding | Chain to | Combined impact |
|---|---|---|
| Session fixation (unchanged cookie) | hunt-csrf | Attacker forces victim to authenticate on pre-planted session |
| No logout invalidation | hunt-ato | Stolen cookie remains valid after logout, enabling persistent ATO |
| Password change survival | hunt-ato | Victim resets password but attacker still accesses account |
| Refresh token reuse without detection | hunt-oauth | Leaked refresh token mints new access tokens indefinitely |
| JWT without exp/jti | hunt-api-misconfig | Stolen JWT provides permanent access |
| Predictable session ID | hunt-ato | Brute-force other users' sessions |
| SameSite=Lax only | hunt-csrf | Sibling-subdomain CSRF bypasses SameSite protection |

## REFERENCES

- OWASP WSTG-SESS-01: Session Fixation
- OWASP WSTG-SESS-02: Session Management
- OWASP WSTG-SESS-03: Session Timeout
- HackerOne Public Reports (Session Management category)
- PortSwigger Web Security Academy (Session Management labs)
- NIST SP 800-63B: Digital Identity Guidelines
- Auth0/IETF OAuth Security BCP
- CVE-2024-22424 (Argo CD Lax cookie bypass)