---
name: supply-chain-attack-recon
description: External recon for software supply-chain attack surface — package-namespace squatting candidates, dependency-confusion vulnerabilities, GitHub Actions injection openings, container image registry exposure, SBOM mining, internal-package-name leakage, and CI/CD configuration exposure. Reconnaissance and identification ONLY — actual package publishing / typosquat attacks are EXTERNAL-OFFENSIVE and require explicit written sign-off because they can affect the entire npm/PyPI ecosystem. Use when the target has a public GitHub org, when their build artifacts/SBOMs are reachable, when their docker images are on Docker Hub/GHCR, or when you find internal package names in their JS bundles.
sources: alex-birsan-dependency-confusion, supply-chain-research, github-actions-security, cisa-advisories, mandiant-tag, github-security-blog, snyk-research
report_count: 12
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "state-changing pages: /transfer, /settings, /account, /authorize, /admin"
  - "missing X-Frame-Options and CSP frame-ancestors headers"
  - "OAuth/social-login confirmation dialogs"
requires:
  - "target serves HTML pages with authenticated state-changing actions"
  - "public GitHub org or accessible build artifacts"
  - "npmrc/pip.conf/gradle.properties with internal registry URLs"
skip_if:
  - "target is API-only (JSON responses are not clickjacking targets)"
  - "all sensitive pages return X-Frame-Options: DENY or CSP frame-ancestors 'none'"
  - "internal-network artifact registries (out of scope per external boundary)"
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
  curl -s "https://$TARGET/$ENDPOINT" | grep -iE "if\\s*\\(\\s*top\\s*!==?\\s*self|window\\.top|frameElement"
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

## PAYLOADS

| Tool | Purpose |
|---|---|
| trufflehog | Filesystem/git/docker secret scan |
| gitleaks | Git history secret scan |
| dependency-confusion | npm scope/PyPI checks |
| packj | Package risk score (PyPI/npm/RubyGems) |
| actionlint | GitHub Actions static analyzer |
| zizmor | GitHub Actions injection & security antipattern detection |
| semgrep | Workflow injection detection |
| osv-scanner | Match versions to known vulns |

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

## REFERENCES

- Alex Birsan 2021 — Original dependency-confusion research, $130K+ in bounties from Apple/Microsoft/PayPal/Yelp/etc.
- ua-parser-js 2021 — npm package compromise via stolen maintainer credentials
- node-ipc 2022 — Maintainer-introduced supply-chain malicious update
- 3CX 2023 — Cascading supply-chain attack via X_TRADER → 3CX → customers
- XZ Utils 2024 — Multi-year social-engineering supply-chain attack on upstream OSS
- SolarWinds Orion / SUNBURST (CISA AA20-352A, Dec 2020) — Build-environment compromise with code-signed backdoor
- Codecov bash uploader (Apr 2021) — Docker image build process compromise affecting CI pipelines
- tj-actions/changed-files (CVE-2025-30066, March 2025) — Mutable tag compromise of GitHub Action
- PyPI typosquats (`colourama`, `python3-dateutil`, `jeIlyfish`) — Visual name confusion attacks
- Log4Shell (CVE-2021-44228) — Transitive dependency exposure via JNDI lookup
- npmrc/pip.conf internal registry URL leakage — Direct credential exposure in configuration files
- GitHub Actions pull_request_target injection — Untrusted context execution vector
