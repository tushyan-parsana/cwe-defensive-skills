---
id: web-xss-detection
title: Cross-Site Scripting Detection
version: 1.0.0
category: web-security
subcategory: owasp-top10
difficulty: intermediate
platforms:
  - linux
  - macos
mitre_attack:
  - id: T1203
    tactic: Execution
    technique: Exploitation for Client Execution
kill_chain:
  - exploitation
tags:
  - xss
  - cross-site
  - scripting
  - injection
  - owasp
author: Open CyberSkills
status: production
confidence_level: high
revision: 1
last_updated: 2026-05-31
required_tools:
  - name: curl
    version: >=7.68
  - name: xsstrike
    url: https://github.com/s0md3v/XSStrike
automation_potential: 0.75
agent_ready: true
links_to:
  - web-sql-injection-detection
  - web-csrf-testing
  - web-content-security-policy
inputs:
  - name: target_url
    type: string
    description: Target URL with parameter to test
    required: true
  - name: parameter
    type: string
    description: Parameter name to test
    required: true
outputs:
  - name: xss_findings
    type: array
    description: Detected XSS vulnerabilities
cwe_classification:
  status: mapped
  cwe_ids:
    - "CWE-79"
  mapping_fit: "direct"
  confidence: "high"
  rationale: "Explicit cross-site scripting detection."
  source_path: "web-security/owasp-top10/web-xss-detection.md"
---

# Cross-Site Scripting Detection

# Overview

Cross-Site Scripting (XSS) detection identifies reflected, stored, and DOM-based XSS vulnerabilities in web applications.

# Purpose

Identify XSS vulnerabilities that could allow attackers to execute arbitrary JavaScript in victims' browsers.

# When To Use

- Web application security assessment
- Input validation testing
- Content Security Policy verification

# Prerequisites

- [ ] Target URL with identified input reflection points
- [ ] Understanding of XSS types (reflected, stored, DOM-based)
- [ ] Authorization to perform XSS testing

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| curl | >=7.68 | HTTP request testing |
| xsstrike | N/A | Automated XSS detection |

# Risk Considerations

| Risk | Impact | Mitigation |
|------|--------|------------|
| XSS testing may trigger WAF/IPS alerts | Low | Coordinate with security team |
| Stored XSS payloads may affect other users | High | Do not test stored XSS in production without isolation |

# Inputs

| Name | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| target_url | string | True | - | Target URL with parameter to test |
| parameter | string | True | - | Parameter name to test |

# Expected Outputs

| Output | Type | Description |
|--------|------|-------------|
| xss_findings | array | Detected XSS vulnerabilities |

# Execution Workflow

```mermaid
flowchart TD
    Identify[Identify Reflection Points]
    Manual[Manual XSS Testing]
    Automated[Automated Scan]
    Validate[Validate Findings]
    Report[Report Findings]
    Identify -->|| Manual
    Manual -->|| Automated
    Automated -->|| Validate
    Validate -->|| Report

```

# Step-by-Step Procedure

## Identify Reflection Points

Test where input is reflected in responses


```bash
curl -s "{target_url}?{parameter}=REFLECTED_TEST" | grep -o 'REFLECTED_TEST'
```


**Expected Output:**
```
REFLECTED_TEST (if reflected) or empty (if not reflected)
```


**Validation:** Document all reflection points and context (HTML, JS, attribute)


## Manual XSS Detection

Test with basic XSS payloads


```bash
curl -s "{target_url}?{parameter}=<script>alert(1)</script>" | head -50
```


**Expected Output:**
```
Check if script tag is reflected without encoding
```


**Validation:** Identify encoding context (HTML entity, URL, JavaScript)


## Automated XSS Scanning

Use XSStrike for comprehensive testing


```bash
python3 xsstrike.py -u "{target_url}?{parameter}=test" --params
```


**Expected Output:**
```
Confirmed XSS vectors with working payloads
```


**Validation:** Verify each payload works in browser context



# Evidence Collection

- `xss_findings_{timestamp}.txt` — XSS vulnerability details

# Validation

## Self-Checklist

- [ ] Each XSS payload triggers JavaScript execution
- [ ] Context properly identified (reflected, stored, DOM)
- [ ] Encoding bypasses documented


# Detection Opportunities

## WAF/IPS Detection
Script tags and event handlers in requests

## CSP Reports
CSP violation reports for inline script execution


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Execution | Exploitation for Client Execution | T1203 |

# Sigma Rules

```yaml
title: XSS Attempt Detection
id: b2c3d4e5-f6a7-8901-bcde-f23456789012
status: experimental
logsource:
  category: webserver
  product: apache
detection:
  selection:
    cs_uri_query|contains:
      - "<script"
      - "javascript:"
      - "onload="
      - "onerror="
      - "onmouseover="
      - "onfocus="
      - "onclick="
      - "alert("
      - "prompt("
      - "confirm("
  condition: selection
level: high
tags:
  - attack.t1203

```

# YARA Rules

```yara

```

# KQL Examples

```kusto
W3CIISLog
| where csUriQuery has_any ("<script", "javascript:", "onload=", "onerror=")
| project TimeGenerated, cIP, csUriStem, csUriQuery

```

# Splunk Queries

```spl
index=webserver
uri_query IN ("*<script*", "*javascript:*", "*onload=*", "*onerror=*")
| stats count by src_ip, uri, uri_query

```

# Elastic Queries

```json
{"query": {"bool": {"should": [{"match_phrase": {"url.query": "<script"}}, {"match_phrase": {"url.query": "javascript:"}}, {"match_phrase": {"url.query": "onload="}}]}}}

```

# Common Mistakes

- Only testing in URL parameters (ignoring POST, headers, cookies)
- Not testing different reflection contexts (HTML, JS, attribute)
- Using only alert() for validation (not functional on some CSP)
- Ignoring DOM-based XSS (requires browser engine)

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| XSS payload reflected but encoded | HTML entity encoding in place | Test context-specific bypasses (unicode, double encoding) |
| XSStrike reports no vulnerabilities | WAF blocking or complex filtering | Test manually with custom payloads |

# Remediation

- Implement context-aware output encoding
- Use Content Security Policy (CSP) headers
- Avoid dangerous HTML methods (innerHTML, document.write)
- Implement input validation and sanitization

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | requests + BeautifulSoup | Low |
| Nuclei | XSS template scanning | Low |

# Agent Integration

## Agent Goals

1. Identify XSS vulnerabilities with working payloads
2. Classify by type (reflected, stored, DOM)
3. Document reflection context for remediation

## Agent Inputs
```json
{"target_url": "https://example.com/search", "parameter": "q"}
```

## Agent Outputs
```json
{"xss_findings": [{"parameter": "q", "type": "reflected_xss", "context": "html_body", "payload": "<img src=x onerror=alert(1)>", "confirmed": true, "csp_bypass": false}], "total": 3, "testing_summary": {"parameters_tested": 5, "reflection_points": 3, "confirmed_xss": 2}}
```

## Decision Points

- **If reflected XSS in script context**: Escalate to critical; code execution in user browser
- **If stored XSS confirmed**: Escalate to critical; all users affected
- **If CSP bypass found**: Flag CSP configuration weakness

## Success Criteria

- All input parameters tested in all contexts
- Working payload generated for each vulnerability
- XSS type properly classified

## Failure Conditions

- Application has no reflected input
- Global WAF blocks all test payloads
- No JavaScript execution possible (strict CSP)

## Escalation Conditions

- Stored XSS affecting authenticated users
- XSS in admin panel context
- Possible session theft via XSS

## Human Approval Requirements

- Approval required before stored XSS testing

## Automation Potential Score: 0.75
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*