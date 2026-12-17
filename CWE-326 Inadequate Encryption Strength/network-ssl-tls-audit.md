---
id: network-ssl-tls-audit
title: SSL/TLS Configuration Audit
version: 1.0.0
category: network-security
subcategory: reconnaissance
difficulty: intermediate
platforms:
  - linux
  - macos
mitre_attack:
  - id: T1573
    tactic: Command and Control
    technique: Encrypted Channel
kill_chain:
  - reconnaissance
tags:
  - ssl
  - tls
  - certificate
  - audit
  - cryptography
author: Open CyberSkills
status: production
confidence_level: high
revision: 1
last_updated: 2026-05-31
required_tools:
  - name: testssl.sh
    version: >=3.0
    url: https://testssl.sh/
  - name: openssl
    version: >=1.1
    url: https://www.openssl.org/
automation_potential: 0.85
agent_ready: true
links_to:
  - network-service-fingerprinting
  - network-web-server-fingerprinting
  - cryptography-tls-audit
inputs:
  - name: target
    type: string
    description: Target hostname:port or IP:port
    required: true
outputs:
  - name: tls_summary
    type: object
    description: TLS configuration assessment
  - name: vulnerabilities
    type: array
    description: Detected TLS vulnerabilities
cwe_classification:
  status: multi_cwe
  cwe_ids:
    - "CWE-295"
    - "CWE-319"
    - "CWE-326"
    - "CWE-327"
  mapping_fit: "direct"
  confidence: "high"
  rationale: "TLS certificate validation, confidentiality and crypto-strength review."
  source_path: "network-security/reconnaissance/network-ssl-tls-audit.md"
---

# SSL/TLS Configuration Audit

# Overview

SSL/TLS configuration audit evaluates the security of TLS implementations including protocol versions, cipher suites, certificate validity, and known vulnerabilities.

# Purpose

Identify weak TLS configurations, expired certificates, vulnerable cipher suites, and protocol downgrade risks.

# When To Use

- Periodic TLS security assessments
- Pre-deployment TLS configuration validation
- Certificate expiration monitoring

# Prerequisites

- [ ] testssl.sh installed
- [ ] openssl installed
- [ ] Network connectivity to target on port 443 (or specified port)

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| testssl.sh | >=3.0 | Comprehensive TLS testing |
| openssl | >=1.1 | Manual TLS handshake testing |

# Risk Considerations

| Risk | Impact | Mitigation |
|------|--------|------------|
| TLS testing may trigger WAF/IPS alerts | Low | Coordinate with security team; use slow scanning options |
| Some tests may cause service load | Low | Avoid --parallel on production services |

# Inputs

| Name | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| target | string | True | - | Target hostname:port or IP:port |

# Expected Outputs

| Output | Type | Description |
|--------|------|-------------|
| tls_summary | object | TLS configuration assessment |
| vulnerabilities | array | Detected TLS vulnerabilities |

# Execution Workflow

```mermaid
flowchart TD
    Test[Run testssl.sh]
    Cert[Check Certificate]
    Proto[Check Protocols]
    Cipher[Check Ciphers]
    Output[Generate Report]
    Test -->|| Cert
    Cert -->|| Proto
    Proto -->|| Cipher
    Cipher -->|| Output

```

# Step-by-Step Procedure

## Run Comprehensive TLS Test

Execute testssl.sh for full TLS assessment


```bash
testssl.sh --full --htmlfile tls_report_{target}.html {target}
```


**Expected Output:**
```
Comprehensive TLS report covering protocols, ciphers, vulnerabilities
```


**Validation:** Review HTML report for all findings


## Check Certificate Chain

Verify certificate chain validity and trust


```bash
openssl s_client -connect {target} -showcerts < /dev/null 2>/dev/null | openssl x509 -text -noout
```


**Expected Output:**
```
Certificate details including issuer, subject, validity dates
```


**Validation:** Check certificate expiration and chain completeness


## Test Protocol Support

Check which TLS protocol versions are supported


```bash
for proto in ssl2 ssl3 tls1 tls1_1 tls1_2 tls1_3; do echo | timeout 3 openssl s_client -connect {target} -$proto 2>/dev/null && echo '$proto: ENABLED' || echo '$proto: DISABLED'; done
```


**Expected Output:**
```
tls1_2: ENABLED
tls1_3: ENABLED
ssl2: DISABLED
ssl3: DISABLED
```


**Validation:** Only TLS 1.2+ should be enabled



# Evidence Collection

- `tls_report_*.html` — testssl.sh HTML report
- `tls_cert_{target}.pem` — Extracted certificate
- `tls_findings.txt` — TLS findings summary

# Validation

## Self-Checklist

- [ ] No deprecated protocols (SSLv2, SSLv3, TLSv1.0, TLSv1.1)
- [ ] No weak cipher suites (RC4, 3DES, MD5, EXPORT)
- [ ] Certificate valid and not expired
- [ ] Perfect Forward Secrecy supported


# Detection Opportunities

## Network Detection
TLS handshake attempts with unusual cipher suites; SSLv3 fallback attempts

## Certificate Monitoring
Expired certificates detected; certificate transparency logs


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Command and Control | Encrypted Channel | T1573 |

# Sigma Rules

```yaml
title: SSLv3 Connection Attempt
id: c7d8e9f0-1a2b-3c4d-5e6f-7a8b9c0d1e2f
status: experimental
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Initiated: 'true'
    Layer: 'TLS'
    Version: 'SSL 3.0'
  condition: selection
level: high

```

# YARA Rules

```yara

```

# KQL Examples

```kusto
DeviceNetworkEvents
| where Protocol == "Tls"
| where AdditionalFields contains "SSL 3.0"
| project TimeGenerated, DeviceName, RemoteIP, RemotePort

```

# Splunk Queries

```spl
index=network ssl_version=sslv3
| stats count by src_ip, dest_ip

```

# Elastic Queries

```json
{"query": {"bool": {"must": [{"term": {"tls.version": {"value": "SSLv3"}}}]}}}

```

# Common Mistakes

- Only testing port 443 (TLS on other ports like 8443, 465, 993)
- Not checking for certificate revocation
- Ignoring TLS 1.0/1.1 when only testing TLS 1.2/1.3
- Not validating certificate chain completeness

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| testssl.sh hangs on connection | Firewall blocking or rate limiting | Add --ssl-native flag or increase timeout |
| Certificate chain incomplete | Server not sending intermediate certificates | Download intermediates separately and verify |

# Remediation

- Disable SSLv2, SSLv3, TLSv1.0, TLSv1.1
- Remove weak cipher suites (RC4, 3DES, MD5, EXPORT)
- Enable HSTS, OSCP stapling, and certificate transparency
- Use modern TLS configuration (Mozilla's guidelines)

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | cryptography.io library | Medium |
| testssl.sh | Direct CLI with JSON output | Low |
| Shodan | Internet-wide TLS scanning | Low |

# Agent Integration

## Agent Goals

1. Assess TLS configuration against industry best practices
2. Identify weak protocols, ciphers, and certificate issues
3. Generate prioritized remediation list

## Agent Inputs
```json
{"target": "example.com:443"}
```

## Agent Outputs
```json
{"tls_summary": {"protocols": {"tls_1_3": true, "tls_1_2": true, "tls_1_1": false, "tls_1_0": false, "ssl_3": false}, "certificate": {"valid": true, "expires": "2027-01-15", "issuer": "Let\\"s Encrypt"}, "hsts": true, "score": "A"}, "vulnerabilities": [], "recommendations": ["Enable certificate transparency monitoring"]}
```

## Decision Points

- **If SSLv3 enabled**: Flag as critical (POODLE vulnerability)
- **If TLS 1.0 enabled**: Flag as high; recommend immediate disable
- **If certificate expired**: Flag as critical; chain to certificate-renewal skill
- **If score < B**: Generate detailed remediation plan

## Success Criteria

- All TLS protocols and cipher suites enumerated
- Certificate chain fully validated
- Known vulnerabilities tested (Heartbleed, POODLE, etc.)
- Actionable recommendations provided

## Failure Conditions

- Connection refused or timed out
- No TLS service on specified port
- Self-signed certificate in production

## Escalation Conditions

- Expired certificate on production service
- SSLv2/SSLv3 enabled on internet-facing service
- Critical vulnerability detected (Heartbleed, etc.)

## Human Approval Requirements

- Approve before testing external production services
- Approve before running resource-intensive tests

## Automation Potential Score: 0.85
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*