---
name: hunt-shadow-api
description: "Hunt shadow / zombie / undocumented API surface (OWASP API9 Improper Inventory Management) — enumerate the full API version history (v1/v2/beta/legacy paths, header- and subdomain-based versioning), pull and diff every reachable OpenAPI/Swagger spec (including ones only findable via the Wayback Machine), and behaviorally diff old vs. current versions for auth/rate-limit/validation regressions rather than just response-shape differences. Distinct from hunt-api-misconfig, which owns exploitation once you have a spec or endpoint (mass assignment, JWT, OData, Swagger-chain attacks); distinct from hunt-subdomain, which owns host-level discovery. This skill owns the version-inventory and behavioral-diff workflow itself. Use when the target has versioned API paths, multiple specs, a changelog referencing deprecated endpoints, or a mobile app whose hardcoded backend calls look older than the current web app's."
sources: owasp_api_top10_2023, portswigger_research, public_research
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "/v1/, /v2/, /api/2023-01-01/ versioned paths"
  - "Accept: application/vnd.company.v1+json or X-API-Version headers"
  - "changelog/release notes referencing deprecated endpoints"
  - "mobile APK/IPA hardcoding older backend version than current web app"
  - "multiple OpenAPI/Swagger specs discoverable"
requires:
  - "target has versioned API paths or evidence of multiple API versions"
skip_if:
  - "single-version API with no version history (go straight to hunt-api-misconfig)"
related_skills:
  hunt-api-misconfig: "owns exploitation once spec/endpoint is in hand (mass assignment, JWT, OData)"
  hunt-subdomain: "owns host-level discovery (api-v1.target.com); this skill owns version surface within a host"
  hunt-source-leak: "JS-bundle grep for internal/undocumented calls — reused here for version-diffing"
  hunt-brute-force: "rate-limit regression is only complete when chained to brute-forceable impact"
  apk-redteam-pipeline: "mobile builds hardcode older API versions — every mobile endpoint is a diff candidate"

## CONTEXT

- The bug is rarely in one endpoint; it's in the DELTA between what old version enforces vs current
- Response shape differences are Informational; behavioral security regressions are the finding
- Wayback Machine indexes deprecated specs after live links are removed
- Mobile-app endpoint inventories very often reference older backend version than current web app
- A 200/401/403 on old version path (anything but 404) means version is still live

## GRAPH

### 1. ENUMERATE_PATH_VERSIONS
type: probe
action: "Discover all live API versions via path, header, and subdomain probing"
run: |
  # Path-based versioning
  for v in v1 v2 v3 v4 beta alpha internal legacy old 2022-01-01 2023-01-01 2024-01-01; do
    curl -s -o /dev/null -w "%{http_code} /api/$v/\n" "https://$TARGET/api/$v/"
  done
  # Header-based versioning
  curl -s -H "X-API-Version: 1" "https://$TARGET/api/users" -o /dev/null -w "%{http_code} X-API-Version:1\n"
  curl -s -H "Accept: application/vnd.company.v1+json" "https://$TARGET/api/users" -o /dev/null -w "%{http_code} Accept:v1\n"
  # Subdomain-based versioning
  for sub in api api-v1 api-v2 apiv1 apiv2 legacy-api old-api internal-api staging-api; do
    curl -s -o /dev/null -w "%{http_code} $sub\n" "https://$sub.$TARGET/" 2>/dev/null
  done
pass: "any non-404 response on old/alternate version" → 2. PULL_SPECS
fail: "all old versions return 404 or connection refused" → 7. NOT_APPLICABLE
note: "200/401/403 all mean the version is live — even auth-required endpoints are worth carrying forward"

### 2. PULL_SPECS
type: probe
action: "Fetch every reachable OpenAPI/Swagger spec including archived versions"
run: |
  for path in openapi.json swagger.json v1/swagger.json v2/swagger.json v3/api-docs \
              api-docs.json swagger/v1/swagger.json .well-known/openapi.json; do
    CODE=$(curl -s -o "/tmp/spec_$(echo $path | tr '/' '_')" -w "%{http_code}" "https://$TARGET/$path")
    echo "$CODE $path"
  done
  # Wayback Machine for deprecated specs
  curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*swagger*&output=json&collapse=urlkey"
  curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*openapi*&output=json&collapse=urlkey"
pass: "multiple specs found (current + old)" → 3. DIFF_SPECS
fail: "only one spec or none" → 4. CHECK_DEPRECATED_ROUTES

### 3. DIFF_SPECS
type: extract
action: "Diff endpoint inventories between old and current specs to find zombie endpoints"
run: |
  jq -r '.paths | keys[]' /tmp/spec_v1_swagger.json | sort > /tmp/v1_paths.txt
  jq -r '.paths | keys[]' /tmp/spec_v2_swagger.json | sort > /tmp/v2_paths.txt
  # Paths in old spec only = candidates for "still live but forgotten"
  comm -23 /tmp/v1_paths.txt /tmp/v2_paths.txt
  # Confirm zombie paths are still reachable
  for route in $(comm -23 /tmp/v1_paths.txt /tmp/v2_paths.txt); do
    curl -s -o /dev/null -w "%{http_code} $route\n" "https://$TARGET/api/v1$route"
  done
output: "list of zombie endpoints (in old spec, not in current, still reachable)"
→ 5. BEHAVIORAL_DIFF

### 4. CHECK_DEPRECATED_ROUTES
type: probe
action: "Hunt internal/deprecated routes from JS bundles, robots.txt, mobile apps"
run: |
  # JS bundle grep for internal/undocumented calls
  grep -ohiE '/(internal|admin|debug|_internal|test|staging)/[a-z0-9/_-]+' /tmp/bundles/*.js 2>/dev/null | sort -u
  # robots.txt / sitemap for disallowed API paths
  curl -s "https://$TARGET/robots.txt" | grep -i "api\|v[0-9]"
  # Mobile-app sourced endpoints (from apk-redteam-pipeline output)
  cat recon/$TARGET/mobile-endpoints.txt 2>/dev/null
pass: "internal/deprecated routes found" → 5. BEHAVIORAL_DIFF
fail: "no additional routes discovered" → 7. NOT_APPLICABLE

### 5. BEHAVIORAL_DIFF
type: probe
action: "Compare security-relevant behavior between old and current version for each shared operation"
run: |
  # Auth strength: does old version accept expired/no token where current rejects?
  curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" "https://$TARGET/api/v1/users/me" -w '\n%{http_code}\n'
  curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" "https://$TARGET/api/v2/users/me" -w '\n%{http_code}\n'
  # No token at all
  curl -s "https://$TARGET/api/v1/users/me" -w '\n%{http_code}\n'
  curl -s "https://$TARGET/api/v2/users/me" -w '\n%{http_code}\n'
  # Rate limiting: burst same count against both versions
  for i in $(seq 1 20); do curl -s -o /dev/null -w "%{http_code} " "https://$TARGET/api/v1/login" -d "user=test&pass=test$i"; done
  echo; for i in $(seq 1 20); do curl -s -o /dev/null -w "%{http_code} " "https://$TARGET/api/v2/login" -d "user=test&pass=test$i"; done
  # Field exposure: compare response bodies for extra PII/internal IDs
  diff <(curl -s "https://$TARGET/api/v1/users/me" -H "Cookie: $SESSION_COOKIE" | jq -S 'keys') \
       <(curl -s "https://$TARGET/api/v2/users/me" -H "Cookie: $SESSION_COOKIE" | jq -S 'keys')
pass: "security regression found (auth bypass, missing rate limit, extra fields, weaker validation)" → 6. WRITE_FINDING
fail: "old version behaviorally identical to current" → 7. NOT_APPLICABLE
note: "A 200 on a path that just serves 'this API is deprecated, use v2' is NOT a finding — confirm the operation still executes"

### 6. WRITE_FINDING
type: report
severity: Critical (auth bypass on old version) | High (validation regression chainable to injection) | Medium (rate-limit regression, extra PII fields)
title: "Shadow API — {regression_type} on {old_version_path}"
evidence:
  - "curl commands showing behavioral diff between old and current version"
  - "old version response with auth bypass / extra fields / accepted injection"
  - "current version response showing the fix that was never backported"
  - "spec diff showing zombie endpoints"
escalate:
  - "auth bypass on old version → chain to hunt-idor, hunt-sqli, etc. on that endpoint"
  - "rate-limit regression → chain to hunt-brute-force for login/OTP brute-force"
  - "extra field exposure → PII leak or internal ID extraction for further IDOR"

### 7. NOT_APPLICABLE
type: report
severity: none
action: "No shadow/zombie API surface or no behavioral regression found."

## PAYLOADS

### version_paths
context: "Common API version path patterns"
values: |
  /api/v1/ /api/v2/ /api/v3/ /api/v4/
  /api/beta/ /api/alpha/ /api/internal/ /api/legacy/ /api/old/
  /api/2022-01-01/ /api/2023-01-01/ /api/2024-01-01/

### spec_paths
context: "Common OpenAPI/Swagger spec locations"
values: |
  /openapi.json /swagger.json /v1/swagger.json /v2/swagger.json
  /v3/api-docs /api-docs.json /swagger/v1/swagger.json /.well-known/openapi.json

### version_subdomains
context: "Subdomain-based version discovery"
values: |
  api api-v1 api-v2 apiv1 apiv2 legacy-api old-api internal-api staging-api

## VALIDATION

Before reporting, confirm:

1. **Security regression, not just cosmetic.** A version difference in response shape or field naming alone is Informational. The finding must be auth bypass, rate-limit removal, validation weakening, or PII field exposure.

2. **Old endpoint is not an alias/proxy to current.** Send a payload that would actually behave differently under old vs new logic — not just compare a version string in the response body.

3. **Operation still executes.** A static "deprecated, use v2" message is not a finding. Confirm the underlying operation runs.

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Old version bypasses auth | hunt-idor, hunt-sqli, etc. | Unauthenticated access to injection/data surface |
| Old version missing rate limit | hunt-brute-force | Login/OTP brute-force on unprotected old endpoint |
| Old version leaks extra PII fields | hunt-idor | Internal IDs extracted for further IDOR |
| Old version accepts injection payloads | hunt-sqli, hunt-xss, etc. | Validation regression → direct exploitation |
| Zombie endpoints from JS/mobile | hunt-source-leak, hunt-spa-api | Hidden API surface with weaker security |

## REFERENCES

- OWASP API9:2023 — Improper Inventory Management: defines the shadow/zombie API taxonomy
- No public bug bounty reports yet (report_count: 0) — consistently found on authorized engagements
