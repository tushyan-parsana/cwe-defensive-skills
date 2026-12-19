---
name: ios-redteam-pipeline
description: End-to-end iOS red-team pipeline — IPA acquisition (App Store extraction, TestFlight, enterprise/ad-hoc sideload), class-dump/Hopper/Ghidra static analysis, Info.plist + entitlements + Keychain secret extraction, App Transport Security (ATS) misconfig + certificate-pinning bypass (frida-ios-dump, objection, SSL Kill Switch 2), URL-scheme / Universal Link hijack, exported-service enumeration, Frida runtime instrumentation. Companion to apk-redteam-pipeline for the iOS side of a mobile app catalogue.
format: roadmap-v1
sources: public_research, frida_docs, objection_docs, owasp_mastg
report_count: 0
---

## PRECONDITIONS

signals:
  - "iOS app discovered via App Store search or bundle ID lookup"
  - "TestFlight public link or enterprise/ad-hoc IPA distribution found"
  - "Mobile scope includes customer-facing, employee, or partner iOS application"
  - "Bug bounty program lists iOS in scope"
  - "Android pipeline found sibling app bundle IDs indicating cross-platform deployment"
requires:
  - "iOS device or jailbroken device for runtime analysis"
  - "Apple Developer account access (for App Store metadata)"
  - "Network access to target infrastructure"
  - "Legal authorization for mobile penetration testing"
skip_if:
  - "target is Android-only (use apk-redteam-pipeline instead)"
  - "React Native/Flutter app already covered by web JS bundle analysis"
  - "No iOS app present in scope"
related_skills:
  hunt-shadow-api: "iOS builds often hardcode older API versions than current web app"
  apk-redteam-pipeline: "Cross-platform sibling app enumeration and backend diffing"
  cloud-iam-deep: "Secrets extracted feed into credential analysis"
  hunt-api-misconfig: "Hardcoded tokens/keys discovered here feed validation testing"

## GRAPH

### 1. APP_STORE_INVENTORY
type: probe
action: "Enumerate apps via iTunes Search API and bundle ID lookup"
run: |
  curl -s "https://itunes.apple.com/search?term=$(echo $TARGET | cut -d' ' -f1)&country=us&entity=software&limit=50" | jq -r '.results[] | "\(.bundleId) \(.trackId) \(.version)"'
  curl -s "https://itunes.apple.com/lookup?bundleId=$(echo $TARGET | cut -d' ' -f1)&country=us" | jq -r '.results[0] | "\(.bundleId) \(.trackId) \(.version) \(.releaseNotes)"'
pass: "App bundle ID found and metadata retrieved" → 2. ACQUIRE_IPA
fail: "No app found for target" → 5. NOT_VULNERABLE
note: "Extract bundleId, trackId, version, releaseNotes for cross-platform correlation"

### 2. ACQUIRE_IPA
 type: acquire
action: "Obtain IPA via device extraction, TestFlight, or OTA manifest"
run: |
  # Primary: device extraction
  ideviceinstaller -l | grep -E "$(echo $TARGET | cut -d' ' -f1)" || true
  # Secondary: TestFlight
  curl -s "$TESTFLIGHT_URL" | grep -oE "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" || true
  # Tertiary: OTA manifest
  curl -s "https://$TARGET/manifest.plist" | plutil -extract software-package xml1 -o - -
pass: "IPA obtained (device, TestFlight, or OTA)" → 3. DECRYPT_VERIFY
fail: "IPA acquisition failed" → 5. NOT_VULNERABLE
note: "Prefer TestFlight/enterprise builds - less hardened, often include staging configs"

### 3. DECRYPT_VERIFY
 type: process
action: "Verify IPA integrity and decrypt if needed"
run: |
  unzip -l target.ipa | head -5
  file target.ipa
  # Decrypt if FairPlay encrypted (jailbroken device required)
  frida-ios-dump --bundle-id $(echo $TARGET | cut -d' ' -f1) || true
pass: "IPA decrypted and ready for analysis" → 4. STATIC_ANALYSIS
fail: "Decryption failed or IPA corrupted" → 5. NOT_VULNERABLE
note: "Skip decryption for TestFlight/enterprise builds - they are unencrypted"

### 4. STATIC_ANALYSIS
 type: analyze
action: "Extract Info.plist, entitlements, and run secret grep"
run: |
  unzip -o target.ipa -d extracted/ && cd extracted/Payload/*.app
  plutil -convert xml1 -o Info.xml Info.plist
  codesign -d --entitlements :- Payload/*.app 2>/dev/null || security cms -D -i embedded.mobileprovision | plutil -convert xml1 -o - -
  grep -oE "https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^"]*" strings_target.txt | sort -u
  grep -oE "AKIA[A-Z0-9]{16}" strings_target.txt
  grep -oE "AIza[\w_-]{35}" strings_target.txt
  find . -iname "GoogleService-Info.plist" -exec plutil -convert xml1 -o - {} \;
  plutil -extract NSAppTransportSecurity xml1 -o - Info.plist 2>/dev/null
pass: "Static extraction complete" → 6. ATS_CHECK
fail: "Extraction incomplete" → 5. NOT_VULNERABLE
note: "strings dump surfaces most secrets for triage"

### 5. NOT_VULNERABLE
 type: report
severity: none
action: "No iOS app found or analysis inconclusive - move to next target"
run: "echo 'SKIPPED: No iOS application in scope'
pass: "Report skip and exit pipeline"

### 6. ATS_CHECK
 type: detect
action: "Analyze App Transport Security configuration"
run: |
  plutil -extract NSAppTransportSecurity xml1 -o - Info.plist | grep -E "NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|NSAllowsArbitraryLoadsInWebContent"
pass: "ATS misconfiguration detected (arbitrary loads or exceptions)" → 7. PINNING_BYPASS
fail: "ATS properly configured (default enforcement)" → 10. URL_ENUM
note: "NSAllowsArbitraryLoadsInWebContent is distinct from top-level setting"

### 7. PINNING_BYPASS
 type: bypass
action: "Disable certificate pinning for runtime analysis"
run: |
  objection --gadget $(echo $TARGET | cut -d' ' -f1) explore <<'OBJECTION'
  ios sslpinning disable
  ios hooking watch class "NSURLConnectionDelegate"
  ios hooking watch class "URLSessionDelegate"
OBJECTION
pass: "Pinning bypassed, hooks active" → 8. RUNTIME_INSTRUMENT
fail: "Bypass failed" → 9. CERTIFICATE_TEST
note: "Bypasses cover BoringSSL/TrustKit/AFNetworking common implementations"

### 8. RUNTIME_INSTRUMENT
 type: instrument
action: "Run Frida/objection for keychain, cookies, and network capture"
run: |
  objection --gadget $(echo $TARGET | cut -1) explore <<'OBJECTION'
  ios keychain dump
  ios cookies get
  ios plist dump
  ios hooking watch class_method "UIViewController.setViewDidLoad:"
OBJECTION
  # Network capture setup
  mitmproxy --listen-port 8080 &
  # Configure device proxy to 8080
pass: "Runtime instrumentation complete" → 9. CERTIFICATE_TEST
fail: "Instrumentation failed" → 5. NOT_VULNERABLE
note: "Requires jailbroken device or Corellium virtual environment"

### 9. CERTIFICATE_TEST
 type: verify
action: "Confirm TLS bypass works and capture traffic"
run: |
  curl -v -k "https://$TARGET/api/health" 2>&1 | grep -E "certificate|verify"
  # Check mitmproxy logs for HTTPS requests
pass: "TLS bypass verified, credentials captured" → 10. URL_ENUM
fail: "TLS bypass failed" → 5. NOT_VULNERABLE
note: "Certificate import required on iOS device via Settings > VPN & Device Management"

### 10. URL_ENUM
 type: enumerate
action: "Extract and test custom URL schemes and Universal Links"
run: |
  plutil -extract CFBundleURLTypes xml1 -o - Info.plist
  plutil -extract com.apple.developer.associated-domains xml1 -o - Info.plist 2>/dev/null
  curl -s "https://$ASSOCIATED_DOMAIN/.well-known/apple-app-site-association" | jq .
pass: "URL schemes and Universal Links enumerated" → 11. WRITE_FINDING
fail: "No URL schemes found" → 11. WRITE_FINDING
note: "Test each scheme for parameter injection and open-redirect vulnerabilities"

### 11. WRITE_FINDING
 type: report
severity: Medium
action: "Document all discovered vulnerabilities and secrets"
run: |
  echo "== FINDINGS =="
  echo "ATS Misconfig: $ATS_FINDING"
  echo "Hardcoded Secrets: $(grep -oE 'AKIA|AIza|eyJ' strings_target.txt | wc -l) keys found"
  echo "URL Scheme Vulnerabilities: $SCHEME_FINDINGS"
  echo "Keychain Items: $(ios keychain dump | wc -l) items"
pass: "Findings documented and queued for reporting"

## PAYLOADS

The pipeline extracts and reports the following data types:

- **Network configuration**: ATS settings, certificate pinning implementation details
- **Credentials and secrets**: AWS access keys, Google API keys, JWT tokens, Firebase service accounts
- **URL schemes and handlers**: Custom URL scheme definitions, Universal Link configurations
- **Keychain items**: Authentication tokens, session identifiers, encryption keys
- **Application metadata**: Bundle ID, version, entitlements, distribution channel (App Store/TestFlight/Enterprise)
- **Runtime behavior**: Observed API calls, authentication flows, data transmission patterns

## VALIDATION

Before reporting, confirm ALL three:
1. All hardcoded secrets (AWS keys, Firebase config, JWTs) are validated against the actual API endpoints they reference
2. ATS misconfigurations allow interception of credentials in transit when combined with network position (MITM proxy or rogue AP)
3. URL scheme/Universal Link vulnerabilities accept attacker-controlled parameters that bypass authentication or perform unauthorized actions

False positives:
- Public read-only endpoints without auth are not critical findings
- ATS exceptions for development/staging domains require domain ownership proof
- URL scheme parameter injection only matters when target modifies app state or access

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| ATS misconfig on auth API | hunt-ats-bypass | Full credential harvest via network position |
| Hardcoded AWS key in strings | cloud-iam-deep | Privilege escalation from key discovery |
| URL scheme accepts redirect | hunt-open-redirect | WebView XSS chain via malicious link |
| Keychain shared groups | hunt-keychain-exfil | Cross-app secret extraction from compromised sibling |
| TestFlight staging API host | hunt-shadow-api | Version-diff between mobile and web endpoints |
| Firebase Service Account | hunt-firebase-takeover | Full database/file system access |

## REFERENCES

sources: public_research, frida_docs, objection_docs, owasp_mastg
related_tools: "frida-ios-dump, objection, SSL Kill Switch 2, libimobiledevice, class-dump, mitmproxy"
documentation: "https://developer.apple.com/documentation/bundleresources/information_property_list"
example_scripts: "frida-ios-pinning, ios-ssl-bypass, keychain-dumper"
