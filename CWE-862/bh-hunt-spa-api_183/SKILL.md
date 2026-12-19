---
name: hunt-spa-api
description: "Discover a single-page-app's hidden backend API from its public JS bundle, then test that API for broken access control / missing authentication. One of the highest-yield web plays in modern recon — SPAs ship their entire backend route map to the browser, and the API behind them is frequently missing the auth middleware the login page implies. Built from an authorized engagement where this play found an unauthenticated financial API that an ASM scan reporting hundreds of \"Criticals\" completely missed. Use whenever a target serves a JS-heavy SPA (React/Vue/Angul ar/Next), an \"app\"/\"console\"/\"dashboard\"/\"portal\" subdomain, or any `*api*` host shows up in recon. Leaked build artifacts (source maps / .env / .git / asset-manifest) are owned by hunt-source-leak; API version-inventory and behavioral diffing by hunt-shadow-api; this skill owns mapping a live SPA's backend routes from its JS bundle and testing them for broken access control / missing auth."
sources: authorized-engagement
report_count: 1
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "SPA with /static/js/*.js or /_next/static/* bundles"
  - "subdomain named console, app, dashboard, portal, admin, panel, manage, internal"
  - "any *api*, *-api*, api.* host discovered in recon"
  - "OAuth/SSO login page where frontend auth implies nothing about API auth"
requires:
  - "target serves HTML with JS bundle containing backend route information"
  - "unauthenticated access to test API endpoints"
skip_if:
  - "target is API-only without SPA frontend"
  - "all API endpoints require valid JWT/bearer token on every request"
  - "no JS bundle found or cannot be downloaded"
related_skills:
  hunt-source-leak: "sourcemaps and build artifacts for deeper route extraction"
  hunt-shadow-api: "API version inventory and behavioral analysis"
  hunt-api-misconfig: "broader misconfiguration testing after route mapping"
  hunt-idor: "IDOR testing using discovered account/order IDs"

## GRAPH

### 1. ENUMERATE_BUNDLES
...

### 1. ENUMERATE_BUNDLES
type: probe
action: "Download SPA shell and identify all JS bundles"
run: |
  curl -s https://$TARGET/ -o index.html
  grep -oE '/static/js/[^"']+\.js' index.html | sort -u
  grep -oE '/_next/static/[^"']+\.js' index.html | sort -u
pass: "found main and async bundle filenames" → 2. HARVEST_ROUTES
fail: "no bundles found" → 5. NOT_VULNERABLE
note: "Download all bundles - they contain full route mappings even when multi-MB"

### 2. HARVEST_ROUTES
type: detect
action: "Extract API hosts, routes, and secrets from bundle source"
run: |
  mkdir -p bundles
  for j in $(grep -oE '/static/js/[^"']+\.js' index.html | sort -u); do
    curl -s "https://$TARGET$j" -o "bundles/$(basename $j)"
  done
  for f in bundles/*.js; do
    grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[^"'']*' $f | sort -u
    grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' $f | tr -d '"' | grep -iE '(login|user|account|order|billing|invoice|payment|deal|report|token|otp|password|reset|admin|profile|auth|upload|export|role|permission|dashboard|wallet|finance|sales)' | sort -u
  done
pass: "discovered API base URLs and route string patterns" → 3. ESTABLISH_CONTROL
fail: "no API routes found in bundles" → 5. NOT_VULNERABLE
note: "Minified bundles store routes as string segments, not full URLs"

### 3. ESTABLISH_CONTROL
type: probe
action: "Find authenticated endpoint to establish baseline rejection behavior"
run: |
  curl -s -X POST https://$TARGET/api/users -H 'Content-Type: application/json' -d '{}'
pass: "received 401 or authorization error" → 4. TEST_ROUTES
fail: "endpoint accessible without auth" → 4. TEST_ROUTES
note: "Use sibling API host or different route group for ideal control comparison"

### 4. TEST_ROUTES
type: exploit
action: "Test each discovered route without Authorization header"
run: |
  for r in $(cat routes.txt); do
    curl -s -o /tmp/r -w "[%{http_code}] $r\n" -X POST -H 'Content-Type: application/json' -d '{}' "https://$TARGET/api/v2/$r"
  done
pass: "401 or proper auth rejection on all routes" → 6. WRITE_FINDING
fail: "200 with data OR 400 with business logic validation" → 5. WRITE_FINDING
note: "Both GET and POST methods must be tested for each route"

### 5. WRITE_FINDING
type: report
severity: High
 title: "Unauthenticated API access via SPA - {endpoint_family}"
 evidence:
  - "JS bundle showing full route mapping"
  - "successful unauthenticated request to sensitive endpoint"
  - "lack of Authorization requirement on route group"
 note: "Severity Critical if financial, admin, or privileged data exposed"

### 6. NOT_VULNERABLE
type: report
severity: none
 action: "SPA properly gates all API routes with auth middleware"

## PAYLOADS

The extracted routes serve as the primary payload. Each route string from the bundle becomes a test target. Evidence includes:
- JS bundle filenames and download confirmation
- Extracted API base URLs and route patterns
- HTTP response codes from unauthenticated tests (200/401/400)
- Response content showing successful data access without auth
- Screenshot of browser making request without visible token

## VALIDATION

Before reporting, confirm ALL three:
1. The extracted routes from bundle exactly match endpoints that accept unauthenticated requests
2. A sensitive action (account modification, payment, admin) works without any auth token
3. Multiple route families show same missing auth pattern (indicates systemic issue)

False positives:
- Public read-only endpoints without auth (low severity only)
- API documentation endpoints meant to be public
- Routes that return 405 Method Not Allowed (properly rejected)

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Unauthenticated financial API discovered | hunt-financial-api | Direct monetary exposure
| Account ID enumeration via unauth endpoint | hunt-idor | Privilege escalation via IDOR
| Missing auth on admin routes | hunt-priv-esc | Full account takeover
| OAuth bypass via SPA API | hunt-oauth-bypass | SSO compromise |

## REFERENCES

- SPA route extraction techniques
- Broken access control patterns in modern web apps
- Data minimization boundary (redteam-mindset)
- Scope verification (recon-scope-triage)
- Source map analysis (hunt-source-leak)