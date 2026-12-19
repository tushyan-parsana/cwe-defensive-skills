---
name: mid-engagement-ir-detection
description: Methodology for detecting client SOC patches, attacker activity, and security-state changes that occur DURING a red-team engagement — and converting those observations into deliverable findings.
sources: authorized-engagement
report_count: 1
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Running active testing against a target with active SOC monitoring"
  - "Confirmed-vulnerable finding stops reproducing on recheck"
  - "Baseline timing shifts unexpectedly (3× slower, sudden errors, new headers)"
  - "Response sizes change between test windows"
  - "New WAF cookies or headers appear that weren't there at session start"
  - "Lockout / error rates change between test windows (especially LOCKED count for credential attacks)"
  - "Engagement is \"assume breach\" or \"white box\" — client knows you're testing"

requires:
  - "Active engagement with real-time monitoring capability"
  - "Ability to capture baseline state before testing"
  - "Access to append-only engagement journal"
  - "Capability to perform rechecks with original payloads"

skip_if:
  - "Bug bounty (client doesn't know you're there; no real-time IR)"
  - "Pure recon (no state-change happening)"
  - "One-off vulnerability scanning (no temporal dimension)"

related_skills:
  - redteam-mindset: "Broader discipline framework; this skill is a specific application"
  - evidence-hygiene: "Disciplined evidence capture for both pre- and post-patch states"
  - m365-entra-attack: "Specific case for M365 Smart Lockout differential"
  - enterprise-vpn-attack: "Critical-infrastructure CVE exploitation expects SOC patches"
  - vmware-vcenter-attack: "Critical-infrastructure CVE exploitation expects SOC patches"
  - redteam-report-template: "IR-observation findings get their own Subject in deliverable"

## GRAPH

### 1. CAPTURE_BASELINE
type: setup
action: "Capture pre-test fingerprint of target state"
run: |
  fingerprint = {
    "ts_pre": time.time(),
    "ip_seen": "$SESSION_COOKIE",
    "baseline_response_time_ms": <measure>,
    "baseline_response_size_bytes": <measure>,
    "response_headers": <capture>,
    "waf_cookies": <list>,
    "lockout_count_in_state": <count>
  }
pass: "Baseline captured successfully" → 2. RUN_TEST
fail: "Baseline capture failed" → 5. NOT_VULNERABLE
note: "Persist to engagement_log/fingerprint_pre.json"

### 2. RUN_TEST
type: probe
action: "Execute active test against target"
run: |
  # Use $TARGET/$ENDPOINT with authentication
  curl -s -o /dev/null -w "%{time_total}" "https://$TARGET/$ENDPOINT"
pass: "Test executed without error" → 3. DETECT_CHANGE
fail: "Test execution failed" → 5. NOT_VULNERABLE
note: "Log all test details to engagement_log/journal.jsonl"

### 3. DETECT_CHANGE
type: detect
action: "Compare post-test state to baseline"
run: |
  delta = {
    "baseline_time_change_ms": post.time - pre.time,
    "baseline_size_change_bytes": post.size - pre.size,
    "new_headers_appeared": post.headers - pre.headers,
    "new_waf_cookies": post.cookies - pre.cookies,
    "new_lockouts": post.locked_count - pre.locked_count
  }
pass: "Significant delta detected" → 4. ANALYZE_IR
fail: "No significant delta" → 5. NOT_VULNERABLE
note: "Threshold: >50% time shift OR any new header/cookie/lockout"

### 4. ANALYZE_IR
type: analysis
action: "Classify IR observation type"
run: |
  # Determine if WAF rule, external attacker, or rate limiting
  if new_headers contains "cf-bm" or "__cf-bm":
    type = "WAF_DEPLOYMENT"
  elif new_lockouts > 0 and lockout_clustering:
    type = "EXTERNAL_ATTACKER"
  elif response_code changed to 403/429:
    type = "RATE_LIMITING"
  else:
    type = "UNKNOWN"
pass: "IR type identified" → 6. WRITE_FINDING
fail: "IR type indeterminate" → 5. NOT_VULNERABLE
note: "Use WAF-evasion variants to confirm mitigation depth"

### 5. NOT_VULNERABLE
type: report
severity: none
action: "Document no IR change observed"
run: |
  # Record baseline state unchanged
pass: "Done" → 8. DONE
fail: "Documentation failed" → 8. DONE
note: "Original finding remains valid; current state unchanged"

### 6. WRITE_FINDING
type: report
severity: Medium
action: "Generate IR observation finding"
run: |
  # Apply appropriate template based on IR type
  # Include original PoC reference and timeline
pass: "Finding documented" → 8. DONE
fail: "Finding generation failed" → 8. DONE
note: "Both original and IR observation go in final report"

### 7. DONE
type: terminal
action: "Terminate workflow"
run: |
  # End of process
pass: "END"

## PAYLOADS

### baseline_fingerprint.json
```json
{
  "ts": "2026-05-08T13:00:000",
  "source_ip": "$SESSION_COOKIE",
  "targets": {
    "https://$TARGET/$ENDPOINT": {
      "baseline_response_time_ms": 584,
      "baseline_response_size_bytes": 11966,
      "headers_seen": ["Server: Apache", "X-Powered-By: PHP/8.0.26"],
      "set_cookie_names": ["PHPSESSID"]
    }
  },
  "m365": {
    "lockout_count": 247,
    "valid_creds_count": 0
  }
}
```

### engagement_log/journal.jsonl
```jsonl
{"ts":"2026-05-08T13:05:12Z","ip":"$SESSION_COOKIE","tool":"curl","target":"https://$TARGET/$ENDPOINT","payload":"original_poc","resp_code":200,"resp_size":11966,"resp_ms":584,"verdict":"pass","notes":"baseline"}
{"ts":"2026-05-08T13:15:32Z","ip":"$SESSION_COOKIE","tool":"curl","target":"https://$TARGET/$ENDPOINT","payload":"original_poc","resp_code":200,"resp_size":11966,"resp_ms":90403,"verdict":"fail","notes":"timing_shift"}
```

### state_changes.jsonl
```jsonl
{"ts_observed":"2026-05-08T13:15:32Z","change_type":"baseline_time_shift","target":"https://$TARGET/$ENDPOINT","baseline_pre_ms":584,"baseline_post_ms":90403,"interpretation":"likely WAF rule deployed","actions_taken":["tested WAF-evasion variants — no signal restoration","documented as IR-mitigation finding"]}
```

## VALIDATION

Before reporting, confirm ALL three:
1. The delta between baseline and post-test is statistically significant (>50% time shift OR new headers/lockouts appeared)
2. WAF-evasion variants tested restore/deny the original signal, confirming mitigation depth
3. The journal confirms exactly one attempt per user, proving external attacker caused new lockouts (if applicable)

False positives:
- Normal traffic fluctuations without pattern change
- WAF-evasion variants not tested
- Journal showing burst retries (self-caused) instead of single attempts

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Mid-engagement WAF deployment | redteam-mindset | Demonstrates SOC responsiveness as capability metric |
| Active external attacker detection | m365-entra-attack | Enables rapid incident response for credential spray |
| Rate limiting detection | enterprise-vpn-attack | Shows perimeter defenses are active against volumetric attacks |
| IR observation documented | evidence-hygiene | Provides dual-state evidence for audit trail |
| Original vulnerability preserved | redteam-report-template | Packages both technical and operational findings |

## REFERENCES

- redteam-mindset
- evidence-hygiene
- m365-entra-attack
- enterprise-vpn-attack
- vmware-vcenter-attack
- redteam-report-template
