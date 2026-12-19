---
name: hunt-source-leak
description: Hunt source code and build artifact leakage — JavaScript source maps (.js.map) reconstructing TypeScript/ES6 source, Swagger/OpenAPI JSON endpoint discovery, .env/.git exposure, webpack chunks with hardcoded secrets, robots.txt/security.txt recon, build-info files, asset-manifest.json API route discovery, .DS_Store file listing. Use at the START of every recon session — these findings often unlock the entire attack surface.
sources: hackerone_public, offensive_research
report_count: 7
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - ".js.map source maps at bundle paths"
  - "Swagger/OpenAPI JSON endpoints"
  - ".env, .env.production, .env.local files"
  - ".git directory exposure"
  - "asset-manifest.json containing JS bundle paths"
  - ".DS_Store files revealing directory structure"
  - "build-info.json with git hash and dependencies"
requires:
  - "HTTPS access to target domain"
  - "curl, jq, python3 tools available"
  - "Ability to write temporary files for analysis"
skip_if:
  - "All probed endpoints return 404/403"
  - "Target is API-only with no static assets"
  - "Source maps are stripped (no .map files)"
related_skills:
  hunt-secrets: "Find secrets in source code"
  hunt-api-enumeration: "Test discovered endpoints"
  hunt-git-leak: "Extract secrets from git history"

## GRAPH

### 1. DETECT_SOURCE_MAPS
type: probe
action: "Check for JavaScript source maps at content-hashed bundle locations"
run: |
  HASH=$(curl -s "https://$TARGET/" | grep -oE 'main\.[a-f0-9]+\.js' | head -1)
  curl -s -o /dev/null -w '%{http_code}' "https://$TARGET/static/js/${HASH}.map"
pass: "Status 200 and valid source map" → WRITE_FINDING
fail: "404/403 or invalid map" → 2. DETECT_SWAGGER
note: "Bundle hash rotates on deploy; always derive live"

### 2. DETECT_SWAGGER
type: probe
action: "Probe common Swagger/OpenAPI JSON paths"
run: |
  for PATH in /swagger.json /api/swagger.json /openapi.json; do
    curl -s -o /dev/null -w '%{http_code}' "https://$TARGET$PATH"
  done
pass: "Any Swagger JSON accessible (200)" → WRITE_FINDING
fail: "All Swagger paths blocked (404/403)" → 3. DETECT_ENV

### 3. DETECT_ENV
type: probe
action: "Check for exposed .env files"
run: |
  for FILE in /.env /.env.production /.env.local; do
    curl -s -o /dev/null -w '%{http_code}' "https://$TARGET$FILE"
  done
pass: "Any .env file accessible" → WRITE_FINDING
fail: "All .env files blocked" → 4. DETECT_GIT

### 4. DETECT_GIT
type: probe
action: "Check for exposed .git directory"
run: |
  curl -s -o /dev/null -w '%{http_code}' "https://$TARGET/.git/HEAD"
pass: ".git accessible (200)" → WRITE_FINDING
fail: ".git blocked (404/403)" → 5. DETECT_ASSET_MANIFEST

### 5. DETECT_ASSET_MANIFEST
type: probe
action: "Retrieve asset-manifest.json for JS bundle discovery"
run: |
  curl -s -o /dev/null -w '%{http_code}' "https://$TARGET/asset-manifest.json"
pass: "Asset manifest found" → WRITE_FINDING
fail: "Asset manifest missing" → 6. DETECT_DS_STORE

### 6. DETECT_DS_STORE
type: probe
action: "Check for .DS_Store file exposure"
run: |
  curl -s -o /dev/null -w '%{http_code}' "https://$TARGET/.DS_Store"
pass: ".DS_Store accessible" → WRITE_FINDING
fail: ".DS_Store blocked" → 7. DETECT_BUILD_INFO

### 7. DETECT_BUILD_INFO
type: probe
action: "Check for build-info.json or equivalent"
run: |
  for PATH in /build-info.json /info /actuator/info; do
    curl -s -o /dev/null -w '%{http_code}' "https://$TARGET$PATH"
  done
pass: "Build info file accessible" → WRITE_FINDING
fail: "All build info paths blocked" → 8. NOT_VULNERABLE

### 8. WRITE_FINDING
type: report
action: "Report source leak finding"
run: |
  # Placeholder - harness handles actual reporting
  echo "Finding reported for $LEAK_TYPE at $LEAK_ENDPOINT"
title: "Source/Code Leak — $LEAK_TYPE at $LEAK_ENDPOINT"
evidence:
  - "Accessed: https://$TARGET/$LEAK_ENDPOINT"
  - "Leak type: $LEAK_TYPE"
  - "Proof: file/content confirmed via HTTP response"
severity: "$SEVERITY"
note: "Critical for .env/.git, High for source maps, Medium for swagger/manifest"

### 9. NOT_VULNERABLE
type: report
action: "No source leak detected"
run: |
  echo "Target appears protected against source code leakage"
title: "No Source/Code Leak Detected"
severity: "none"
note: "All probed endpoints returned 404/403 or are not exposed"

## PAYLOADS

| Node | Payload Type | Title | Severity | Evidence |
|------|--------------|-------|----------|----------|
| 1 | source_map | "Source Map Exposure" | High | "Source map at $TARGET/static/js/$HASH.map reveals full TypeScript source" |
| 2 | swagger | "Swagger/OpenAPI Exposure" | Medium-High | "Swagger JSON at $TARGET/swagger.json contains internal endpoints" |
| 3 | env | ".env Exposure" | Critical | ".env file contains APP_KEY, DB_PASSWORD, SECRET_KEY" |
| 4 | git | ".git Exposure" | Critical | ".git accessible, history contains past secrets" |
| 5 | asset_manifest | "Asset Manifest Exposure" | Medium | "asset-manifest.json reveals all JS bundle paths" |
| 6 | ds_store | ".DS_Store Exposure" | Low | ".DS_Store file reveals directory structure" |
| 7 | build_info | "Build Info Exposure" | Medium | "build-info.json contains git hash and dependency versions" |

## VALIDATION

Before reporting, confirm ALL three:
1. Is the leaked file successfully retrieved and its contents verified?
2. Does the content contain source code, API keys, secrets, or internal endpoints?
3. Is the exposure reproducible across multiple requests (not a transient 200)?

## CHAINS

| Source leak finding | Chain to | Combined impact |
|---|---|---|
| Source map with API keys | hunt-api-enumeration | Direct API access |
| Swagger with internal endpoints | hunt-api-testing | Test hidden routes |
| .env with DB credentials | hunt-db-access | Direct database access |
| .git with secrets in history | hunt-secrets | Historical secrets |
| Asset manifest with bundle paths | hunt-source-map | Further source extraction |
| Build info with git hash | hunt-cve-research | Version-specific targeting |

## REFERENCES

- OWASP Source Code Disclosure: https://owasp.org/www-community/Source_Code_Disclosure
- HackerOne Source Map Hunting: https://www.hackerone.com/blog/source-map-hunting
- Git Dumper Tool: https://github.com/dependency-checks/git-dumper
- TruffleHog for secret scanning: https://github.com/trufflesecurity/trufflehog