---
name: bb-local-toolkit
description: "Local-tooling companion for bug bounty workflow — covers recon, pre-hunt intelligence, vulnerability hunting (IDOR, SSRF, XSS, auth bypass, CSRF, race conditions, SQLi, XXE, file upload, business logic, GraphQL, HTTP smuggling, cache poisoning, OAuth, timing side-channels, OIDC, SSTI, subdomain takeover, cloud misconfig, ATO chains, agentic AI), and reporting. Use when you need local install paths for tools/wordlists (jhaddix, SecLists, trufflehog, ffuf, dalfox, ghauri) or as full-workflow variant from this local toolkit."
sources: community, operator_experience
report_count: 150
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "target has HTML pages with state-changing actions (/login, /transfer, /admin, /authorize)"
  - "missing security headers (X-Frame-Options, CSP frame-ancestors) OR SameSite=None cookies OR no framebusting JS"
  - "OAuth/social-login flows present"
requires:
  - "authenticated session cookies or tokens for sensitive actions"
  - "local installation of tools: jhaddix, SecLists, trufflehog, ffuf, dalfox, ghauri"
  - "target tech stack identified (JS, Python, PHP, Go, Ruby, Rust)"
skip_if:
  - "API-only endpoints (JSON responses are not clickjacking/ATO targets)"
  - "all sensitive pages have X-Frame-Options: DENY or CSP frame-ancestors 'none'"
  - "no tools installed locally"
related_skills:
  hunt-csrf: "clickjacking bypasses CSRF token — chain for ATO"
  hunt-oauth: "OAuth chains from open redirect or stolen tokens"
  bug-bounty: "general orchestration/routing skill"

## GRAPH

### 1. CHECK_FRAME_HEADERS
type: probe
action: "Fetch target page and check for X-Frame-Options and CSP frame-ancestors"
run: |
  curl -sI "https://$TARGET/$ENDPOINT" | grep -iE 'x-frame-options|content-security-policy'
pass: "NEITHER X-Frame-Options NOR CSP frame-ancestors present" → 2. CHECK_SAMESITE
fail: "X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors 'none'/'self' present" → 5. NOT_VULNERABLE
note: "Header absence is trigger for investigation, NOT finding itself"

### 2. CHECK_SAMESITE
type: detect
action: "Check if session cookies use SameSite=Strict or SameSite=Lax"
run: |
  curl -sI "https://$TARGET/login" -c - | grep -i "samesite"
  curl -s "https://$TARGET/$ENDPOINT" | grep -iE "if\s*\(\s*top\s*!==?\s*self|window\.top|frameElement"
pass: "cookies are SameSite=None or no SameSite attribute AND no framebusting JS" → 3. BUILD_POC
fail: "SameSite=Strict/Lax on session cookie OR framebusting JS present" → 5. NOT_VULNERABLE
note: "SameSite=Lax blocks cross-site cookies in iframes — clickjack fails even without headers"

### 3. BUILD_POC
type: probe
action: "Build iframe PoC and test in real browser while authenticated"
run: |
  cat > /tmp/clickjack_poc.html << 'POCEOF'
  <!doctype html>
  <h1>Win a prize — click below</h1>
  <iframe src="https://$TARGET/$ENDPOINT"
          style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
  POCEOF
  # Serve: python3 -m http.server 8888 --directory /tmp/
  # Open in browser while logged into target. Confirm:
  # 1. Page renders framed, authenticated state present
  # 2. State-changing button clickable through overlay
pass: "page renders framed, authenticated, state-changing action reachable" → 4. WRITE_FINDING
fail: "page blanks, redirects, or cookies not sent" → 5. NOT_VULNERABLE

### 4. WRITE_FINDING
type: report
severity: Medium
title: "Clickjacking — {action} on {endpoint}"
evidence:
  - "screenshot of target page rendered inside attacker-controlled iframe"
  - "proof that authenticated state-changing action completes while framed"
  - "absence of X-Frame-Options and CSP frame-ancestors in response headers"
note: "Severity: High if action is financial (transfer/payment) or privilege change. Medium for settings/profile. Low/Info for read-only pages"

### 5. NOT_VULNERABLE
type: report
severity: none
action: "Page is protected against clickjacking. Record and move on."

## VALIDATION

Before reporting, confirm ALL three:
1. The target page actually renders inside an attacker-controlled iframe in a real browser
2. A sensitive state-changing action is reachable by a framed click while victim is authenticated (cookies survive cross-site context)
3. Screenshot/recording of the overlay with the action completing

False positives:
- Public read-only pages lacking frame protection = Low/Informational (no sensitive action)
- APIs and non-HTML endpoints are not clickjacking targets
- Header-absence alone is NOT a finding — SameSite cookies or framebusting JS defeat it

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Clickjacking on OAuth authorize page | hunt-oauth | Force victim to authorize attacker app |
| Clickjacking on email/password change | hunt-ato | Silent account takeover via UI redress |
| Clickjacking bypasses CSRF token | hunt-csrf | State change without forging token |

---
[End of roadmap-v1 conversion]