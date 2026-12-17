---
id: network-snmp-audit
title: SNMP Service Audit
version: 1.0.0
category: network-security
subcategory: reconnaissance
difficulty: intermediate
platforms:
  - linux
  - macos
mitre_attack:
  - id: T1046
    tactic: Discovery
    technique: Network Service Discovery
kill_chain:
  - reconnaissance
tags:
  - snmp
  - audit
  - enumeration
  - community-string
  - network
author: Open CyberSkills
status: production
confidence_level: high
revision: 1
last_updated: 2026-05-31
required_tools:
  - name: snmpwalk
    version: >=5.8
  - name: onesixtyone
    version: >=0.3
automation_potential: 0.75
agent_ready: true
links_to:
  - network-udp-port-scan
  - network-ntp-audit
  - osint-ip-address-investigation
inputs:
  - name: target_ip
    type: string
    description: Target IP address
    required: true
  - name: community_strings
    type: array
    description: Community strings to try
    required: false
    default: ['public', 'private', 'manager', 'snmp']
outputs:
  - name: community_strings_found
    type: array
    description: Valid community strings discovered
  - name: information_disclosed
    type: array
    description: Types of information accessible via SNMP
cwe_classification:
  status: multi_cwe
  cwe_ids:
    - "CWE-1392"
    - "CWE-287"
    - "CWE-319"
  mapping_fit: "contextual"
  confidence: "medium"
  rationale: "SNMP deployments may use default/community credentials or expose management traffic."
  source_path: "network-security/reconnaissance/network-snmp-audit.md"
---

# SNMP Service Audit

# Overview

SNMP audit evaluates Simple Network Management Protocol services for default community strings, information leakage, and misconfiguration.

# Purpose

Identify SNMP services with default or weak community strings that could leak sensitive network information.

# When To Use

- Network device security assessment
- Default credential testing
- Information leakage assessment

# Prerequisites

- [ ] SNMP tools installed (snmpwalk, onesixtyone)
- [ ] UDP port 161 must be open on target

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| snmpwalk | >=5.8 | SNMP MIB walking |
| onesixtyone | >=0.3 | Community string brute-force |

# Risk Considerations

| Risk | Impact | Mitigation |
|------|--------|------------|
| SNMP write access could alter device config | High | Use read-only community strings; never test write access without authorization |

# Inputs

| Name | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| target_ip | string | True | - | Target IP address |
| community_strings | array | False | ['public', 'private', 'manager', 'snmp'] | Community strings to try |

# Expected Outputs

| Output | Type | Description |
|--------|------|-------------|
| community_strings_found | array | Valid community strings discovered |
| information_disclosed | array | Types of information accessible via SNMP |

# Execution Workflow

```mermaid
flowchart TD
    Discover[Discover Community Strings]
    Walk[Walk MIB Tree]
    Analyze[Analyze Disclosed Info]
    Output[Generate Report]
    Discover -->|| Walk
    Walk -->|| Analyze
    Analyze -->|| Output

```

# Step-by-Step Procedure

## Discover Community Strings

Brute-force common SNMP community strings


```bash
onesixtyone -c /usr/share/onesixtyone/community.txt {target_ip}
```


**Expected Output:**
```
Scanning 1 hosts, 100 communities
{target_ip} [public] Linux 5.15.0
```


**Validation:** Confirmed community strings respond to queries


## Walk MIB Tree

Extract system information via SNMP


```bash
snmpwalk -v2c -c {community} {target_ip} 1.3.6.1.2.1.1
```


**Expected Output:**
```
sysDescr, sysObjectID, sysUpTime, sysContact, sysName, sysLocation
```


**Validation:** Document what information is exposed


## Extract Network Information

Extract network interfaces and routing tables


```bash
snmpwalk -v2c -c {community} {target_ip} 1.3.6.1.2.1.2 && snmpwalk -v2c -c {community} {target_ip} 1.3.6.1.2.1.4
```


**Expected Output:**
```
Interface descriptions, IP addresses, routing table entries
```


**Validation:** Note: network topology data disclosure is a finding



# Evidence Collection

- `snmp_discovery_{target}.txt` — Community string discovery results
- `snmp_walk_{target}.txt` — MIB walk output

# Validation

## Self-Checklist

- [ ] All common community strings tested
- [ ] MIB trees walked for system, network, process info
- [ ] Write access NOT tested


# Detection Opportunities

## Network Detection
SNMP queries from unknown hosts; SNMP brute-force attempts

## Device Logs
SNMP authentication failures


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Discovery | Network Service Discovery | T1046 |

# Sigma Rules

```yaml
title: SNMP Community String Brute-Force
id: d9a0b1c2-3d4e-5f6a-7b8c-9d0e1f2a3b4c
status: experimental
logsource:
  category: snmp
detection:
  selection:
    EventType: 'AuthenticationFailure'
  timeframe: 5m
  condition: selection | count() by SourceIP > 20
level: medium

```

# YARA Rules

```yara

```

# KQL Examples

```kusto
Syslog
| where SyslogMessage has "SNMP" and SyslogMessage has "Authentication failure"
| summarize FailureCount = count() by HostName, FromIP
| where FailureCount > 10

```

# Splunk Queries

```spl
index=snmp sourcetype=snmp_traps
"authentication failure"
| stats count by src_ip
| where count > 10

```

# Elastic Queries

```json
{"query": {"bool": {"must": [{"match": {"message": "SNMP authentication failure"}}]}}}

```

# Common Mistakes

- Testing SNMP write communities (risks device config change)
- Only testing v1/v2c and ignoring SNMPv3
- Stopping after finding one community string

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| No response to SNMP queries | SNMP not running or firewall blocking | Confirm UDP 161 is open; check firewall rules |
| snmpwalk returns partial data | Access restricted by SNMP view | Try different community strings |

# Remediation

- Change default community strings
- Restrict SNMP access by IP address
- Use SNMPv3 with authentication and encryption
- Limit MIB view to minimum required

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | pysnmp library | Low |
| Nmap | snmp-brute NSE script | Low |

# Agent Integration

## Agent Goals

1. Identify SNMP services with weak community strings
2. Assess information disclosure via SNMP
3. Report misconfigured SNMP services

## Agent Inputs
```json
{"target_ip": "10.0.0.1"}
```

## Agent Outputs
```json
{"community_strings_found": ["public", "private"], "information_disclosed": ["System Description", "Network Interfaces", "Running Processes", "Routing Table"], "risk_level": "high"}
```

## Decision Points

- **If public/private community works**: Raise high-severity finding; chain to full SNMP enumeration
- **If running processes accessible**: Flag severe information disclosure

## Success Criteria

- All SNMP community strings tested
- Accessible MIB data documented
- Risk level assigned

## Failure Conditions

- No SNMP service on target
- All community strings rejected
- Rate limited by target

## Escalation Conditions

- SNMP write access available (community string with write access)
- Network topology fully exposed
- Running processes/exact system config leaked

## Human Approval Requirements

- Approval required before testing write communities

## Automation Potential Score: 0.75
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*