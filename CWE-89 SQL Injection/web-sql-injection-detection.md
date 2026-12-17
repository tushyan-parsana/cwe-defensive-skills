---
id: web-sql-injection-detection
title: SQL Injection Detection and Testing
version: 1.0.0
category: web-security
subcategory: owasp-top10
difficulty: intermediate
platforms:
  - linux
  - macos
mitre_attack:
  - id: T1190
    tactic: Initial Access
    technique: Exploit Public-Facing Application
kill_chain:
  - exploitation
tags:
  - sql
  - injection
  - sqli
  - database
  - owasp
author: Open CyberSkills
status: production
confidence_level: high
revision: 1
last_updated: 2026-05-31
required_tools:
  - name: sqlmap
    version: >=1.6
    url: https://sqlmap.org
  - name: curl
    version: >=7.68
automation_potential: 0.8
agent_ready: true
links_to:
  - web-xss-detection
  - web-csrf-testing
  - web-sqli-blind-injection
inputs:
  - name: target_url
    type: string
    description: Target URL with parameter to test
    required: true
  - name: method
    type: string
    description: HTTP method
    required: false
    default: GET
  - name: parameter
    type: string
    description: Parameter name to test
    required: true
outputs:
  - name: vulnerabilities
    type: array
    description: Detected SQL injection points
  - name: dbms_info
    type: object
    description: Database management system information
cwe_classification:
  status: mapped
  cwe_ids:
    - "CWE-89"
  mapping_fit: "direct"
  confidence: "high"
  rationale: "Explicit SQL injection detection and testing."
  source_path: "web-security/owasp-top10/web-sql-injection-detection.md"
---

# SQL Injection Detection and Testing

# Overview

SQL injection detection identifies database query injection vulnerabilities in web applications by testing input parameters for SQL manipulation.

# Purpose

Identify and validate SQL injection vulnerabilities to prevent database compromise and data exfiltration.

# When To Use

- Web application security testing
- After identifying user input parameters
- During penetration testing of database-backed applications

# Prerequisites

- [ ] Target URL with identified input parameters
- [ ] Understanding of database types (MySQL, PostgreSQL, MSSQL, Oracle)
- [ ] Authorization to test the target application

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| sqlmap | >=1.6 | Automated SQL injection detection and exploitation |
| curl | >=7.68 | Manual parameter testing |

# Risk Considerations

| Risk | Impact | Mitigation |
|------|--------|------------|
| SQL injection testing may modify database contents | Critical | Use --batch --technique=BEUST flags; avoid --drop-set; use safe suffixes |
| Heavy testing may cause database performance issues | Medium | Use --delay or --safe-url flags to throttle requests |
| WAF/IPS may detect and block testing | Low | Use --tamper scripts to bypass filters |

# Inputs

| Name | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| target_url | string | True | - | Target URL with parameter to test |
| method | string | False | GET | HTTP method |
| parameter | string | True | - | Parameter name to test |

# Expected Outputs

| Output | Type | Description |
|--------|------|-------------|
| vulnerabilities | array | Detected SQL injection points |
| dbms_info | object | Database management system information |

# Execution Workflow

```mermaid
flowchart TD
    Identify[Identify Input Points]
    Manual[Manual Detection]
    Automated[Automated Scanning]
    Validate[Validate Findings]
    Report[Generate Report]
    Identify -->|| Manual
    Manual -->|| Automated
    Automated -->|| Validate
    Validate -->|| Report

```

# Step-by-Step Procedure

## Identify Input Parameters

Map all user-controllable input parameters in the target


```bash
curl -s '{target_url}' | grep -oP '(name|id)="[^"]*"' | sort -u
```


**Expected Output:**
```
List of form input names and URL parameters
```


**Validation:** Document all identified parameters for testing


## Manual SQL Injection Detection

Test parameter with basic SQL injection payloads


```bash
curl -s "{target_url}?{parameter}=1'" && curl -s "{target_url}?{parameter}=1'--" && curl -s "{target_url}?{parameter}=1' OR '1'='1"
```


**Expected Output:**
```
Error messages or behavioral differences indicating injection
```


**Validation:** Compare responses between injected and normal requests


## Automated SQL Injection Scanning

Use sqlmap for comprehensive SQL injection testing


```bash
sqlmap -u '{target_url}?{parameter}=1' --batch --level=3 --risk=2 --output-dir=sqlmap_output_{timestamp}
```


**Expected Output:**
```
SQL injection findings with technique, payload, and DBMS info
```


**Validation:** Verify each finding manually


## Validate True Positives

Confirm injection without causing database changes


```bash
sqlmap -u '{target_url}?{parameter}=1' --batch --current-db --no-cast
```


**Expected Output:**
```
Confirmed database name without data modification
```


**Validation:** Document confirmed injection points



# Evidence Collection

- `sqlmap_output_{timestamp}/*` — sqlmap detailed output files
- `sqli_evidence_{timestamp}.txt` — Manual injection test results
- `sqli_screenshots_{timestamp}/` — Screenshots of injection results

# Validation

## Self-Checklist

- [ ] Each finding manually verified
- [ ] No false positives (error-based vs true injection)
- [ ] DBMS type and version identified
- [ ] Injection technique documented (error, union, blind, time)

## Peer Review

- [ ] Testing did not modify database contents
- [ ] No unauthorized data extraction performed
- [ ] Findings severity appropriately rated


# Detection Opportunities

## WAF/IPS Detection
SQL keywords in request parameters; encoding anomalies; repeated requests with variations

## Database Logs
SQL errors in application logs; unusual query patterns

## Web Server Logs
Requests containing SQL keywords; error 500 spikes


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Initial Access | Exploit Public-Facing Application | T1190 |

# Sigma Rules

```yaml
title: SQL Injection Attempt Detection
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: experimental
description: Detects SQL injection attempts in web requests
logsource:
  category: webserver
  product: apache
detection:
  selection:
    cs_uri_query|contains:
      - "' OR '1'='1"
      - " UNION SELECT "
      - " DROP TABLE "
      - "'; WAITFOR DELAY"
      - " SLEEP("
      - " pg_sleep("
      - "benchmark("
  condition: selection
level: high
tags:
  - attack.t1190

```

# YARA Rules

```yara
rule sqlmap_tool_detection
{
    meta:
        description = "Detects sqlmap tool usage"
        author = "Open CyberSkills OS"
    strings:
        $sqlmap_ua = "sqlmap" nocase
        $sqlmap_header = "sqlmap/" ascii
    condition:
        any of them
}

```

# KQL Examples

```kusto
W3CIISLog
| where csUriQuery has_any ("' OR '1'='1", " UNION SELECT ", " DROP TABLE ", " WAITFOR DELAY", " SLEEP(", " pg_sleep(", "benchmark(")
| project TimeGenerated, cIP, csUriStem, csUriQuery, scStatus
| order by TimeGenerated desc

```

# Splunk Queries

```spl
index=webserver
uri_query IN ("*' OR '1'='1*", "* UNION SELECT*", "*DROP TABLE*", "*WAITFOR DELAY*", "*SLEEP(*", "*pg_sleep(*", "*benchmark(*")
| stats count by src_ip, uri, uri_query
| sort - count

```

# Elastic Queries

```json
{
  "query": {
    "bool": {
      "should": [
        { "match_phrase": { "url.query": " OR '1'='1" } },
        { "match_phrase": { "url.query": " UNION SELECT " } },
        { "match_phrase": { "url.query": " DROP TABLE " } },
        { "match_phrase": { "url.query": " WAITFOR DELAY" } },
        { "match_phrase": { "url.query": " SLEEP(" } },
        { "match_phrase": { "url.query": " pg_sleep(" } }
      ]
    }
  }
}

```

# Common Mistakes

- Only testing GET parameters and ignoring POST data
- Not testing HTTP headers, cookies, and JSON bodies
- Using --drop-set in sqlmap on production (destructive)
- Running high risk levels without understanding database impact
- Not accounting for WAF/IPS false negatives (filter bypass)

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| sqlmap reports no injection but manual testing shows errors | WAF blocking or complex filtering | Use --tamper scripts (space2comment, between, charencode) |
| All requests return same response | Parameter not being processed by application | Verify parameter name; test different parameters |
| sqlmap is too slow | High --level or --risk without need | Start with --level=1 --risk=1; increase gradually |

# Remediation

- Use parameterized queries (prepared statements) exclusively
- Implement strict input validation and output encoding
- Use ORM frameworks instead of raw SQL
- Apply least privilege to database accounts
- Implement WAF rules for SQL injection patterns

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | libsqlclient or sqlmap API | Low |
| Burp Suite | Active scan with SQL injection checks | Low |
| Tines | HTTP request step with sqlmap integration | Medium |
| Defender for Cloud | SQL injection detection alerts | Low |

# Agent Integration

## Agent Goals

1. Identify SQL injection vulnerabilities in target application
2. Determine DBMS type and version
3. Categorize findings by injection technique
4. Provide non-destructive proof of vulnerability

## Agent Inputs
```json
{"target_url": "https://example.com/page", "parameter": "id", "method": "GET"}
```

## Agent Outputs
```json
{"vulnerabilities": [{"parameter": "id", "method": "GET", "technique": "boolean_blind", "dbms": "MySQL 8.0", "confidence": "high", "payload": "id=1 AND 1=1"}], "dbms_info": {"type": "MySQL", "version": "8.0.35", "user": "app_user@localhost", "database": "app_db"}}
```

## Decision Points

- **If error-based SQL injection detected**: Flag as high; DBMS error messages confirm vulnerability
- **If UNION-based injection detected**: Flag as critical; column count identifiable; data extraction possible
- **If blind/time-based only**: Flag as medium; confirm with 5+ consistent delay tests
- **If DB user is DBA/sysadmin**: Escalate immediately; full database compromise possible

## Success Criteria

- All input parameters tested for SQL injection
- Vulnerabilities confirmed and not false positives
- DBMS type and version identified
- No database data modified during testing

## Failure Conditions

- WAF blocks all testing (403/406 responses)
- Application returns 500 on all injected requests (not usable)
- Rate limiting prevents adequate testing

## Escalation Conditions

- DBA/sysadmin database account in use by application
- SQL injection with UNION SELECT working (data extraction)
- Database accessible from internet (not firewalled)
- Evidence of prior compromise via SQL injection

## Human Approval Requirements

- Approval required before automated sqlmap scanning
- Approval required for --risk=3 or --level=5 settings
- Approval required for any database data extraction
- Approval required for POST-based injection testing

## Automation Potential Score: 0.8
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*