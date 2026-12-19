---
name: hunt-clickjacking
description: "Hunt Clickjacking — missing X-Frame-Options / CSP frame-ancestors lets an attacker embed the target page in an invisible iframe and trick victims into clicking buttons they cannot see (UI redressing). Targets: login flows, money transfers, account settings, OAuth confirmation pages. Confirm by fetching the page, then PROVE it frames in a real browser and a sensitive state-changing action survives the cross-site context (SameSite cookies / framebusting JS can defeat it) — header-absence alone is not a finding."
sources: hackerone_public, public_research
report_count: 6
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "state-changing pages: /transfer, /settings, /account, /authorize, /admin"
  - "missing X-Frame-Options and CSP frame-ancestors headers"
  - "OAuth/social-login confirmation dialogs"
requires:
  - "target serves HTML pages with authenticated state-changing actions"
skip_if:
  - "target is API-only (JSON responses are not clickjacking targets)"
  - "all sensitive pages return X-Frame-Options: DENY or CSP frame-ancestors 'none'"
related_skills:
  hunt-csrf: "clickjacking is UI-based CSRF — if CSRF token is present, clickjacking may still bypass it"
  hunt-xss: "XSS on a trusted subdomain can be used to bypass framebusting JS"

## GRAPH

### 1. CHECK_FRAME_HEADERS
type: probe
action: "Fetch target page and check for X-Frame-Options and CSP frame-ancestors"
run: |
  curl -sI "https://$TARGET/$ENDPOINT" | grep -iE 'x-frame-options|content-security-policy'
pass: "NEITHER X-Frame-Options NOR CSP frame-ancestors present" → 2. CHECK_SAMESITE
fail: "X-Frame-Options: DENY/SAMEORIGIN or frame-ancestors 'none'/'self' present" → 5. NOT_VULNERABLE
note: "Header absence is the trigger for investigation, NOT the finding itself"

### 2. CHECK_SAMESITE
type: detect
action: "Check if session cookies use SameSite=Strict or SameSite=Lax"
run: |
  curl -sI "https://$TARGET/login" -c - | grep -i "samesite"
  # Also check: does the page have framebusting JS?
  curl -s "https://$TARGET/$ENDPOINT" | grep -iE "if\s*\(\s*top\s*!==?\s*self|window\.top|frameElement"
pass: "cookies are SameSite=None or no SameSite attribute AND no framebusting JS" → 3. BUILD_POC
fail: "SameSite=Strict/Lax on session cookie OR framebusting JS present" → 5. NOT_VULNERABLE
note: "SameSite=Lax (modern default) blocks cross-site cookies in iframes — clickjack fails even without headers"

### 3. BUILD_POC
type: probe
action: "Build iframe PoC and test in real browser while authenticated on target"
run: |
  cat > /tmp/clickjack_poc.html << 'POCEOF'
  <!doctype html>
  <h1>Win a prize — click below</h1>
  <iframe src="https://$TARGET/$ENDPOINT"
          style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
  POCEOF
  # Serve: python3 -m http.server 8888 --directory /tmp/
  # Open in browser while logged into target. Confirm:
  # 1. Page renders inside the iframe (no blank/redirect)
  # 2. Authenticated state is present (victim's data visible)
  # 3. A state-changing button is clickable through the overlay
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
