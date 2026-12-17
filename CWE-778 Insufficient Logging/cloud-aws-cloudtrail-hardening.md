---
id: cloud-aws-cloudtrail-hardening
title: AWS AWS CloudTrail Hardening
version: 1.0.0
category: cloud-security
subcategory: logging-monitoring
difficulty: advanced
platforms:
  - cloud
mitre_attack:
  - id: T1562
    tactic: Defense Evasion
    technique: Impair Defenses
kill_chain:
  - defense-evasion
tags:
  - aws
  - cloudtrail
  - hardening
  - logging-monitoring
author: Open CyberSkills
status: production
confidence_level: high
revision: 1
last_updated: 2026-05-31
required_tools:
  - name: aws-cli
    version: >=2.0
    url: https://aws.amazon.com/cli/
  - name: jq
    version: >=1.6
automation_potential: 0.55
agent_ready: true
links_to:
  - cloud-aws-cloudtrail-enumeration
  - cloud-aws-cloudtrail-audit
  - cloud-aws-cloudtrail-logging-review
  - cloud-aws-cloudtrail-incident-response
inputs:
  - name: profile
    type: string
    description: AWS CLI profile name
    required: false
    default: default
  - name: region
    type: string
    description: AWS region
    required: false
    default: us-east-1
outputs:
  - name: findings
    type: array
    description: AWS AWS CloudTrail Hardening findings
cwe_classification:
  status: mapped
  cwe_ids:
    - "CWE-778"
  mapping_fit: "contextual"
  confidence: "medium"
  rationale: "Logging/audit configuration review can identify insufficient security event logging."
  source_path: "cloud-security/logging-monitoring/cloud-aws-cloudtrail-hardening.md"
---

# AWS AWS CloudTrail Hardening

# Overview

Perform comprehensive AWS CloudTrail hardening to identify security issues, misconfigurations, and compliance gaps in AWS environments.

# Purpose

Identify and remediate security issues in AWS CLOUDTRAIL configurations to prevent data breaches and unauthorized access.

# When To Use

- Regular security assessment of AWS CLOUDTRAIL
- Post-incident investigation of CLOUDTRAIL issues
- Compliance auditing (CIS, SOC2, PCI DSS)

# Prerequisites

- [ ] AWS CLI installed and configured
- [ ] Appropriate IAM permissions for read-only access
- [ ] AWS account ID and region information

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| aws-cli | >=2.0 | AWS CLOUDTRAIL management and enumeration |
| jq | >=1.6 | JSON output parsing |

# Risk Considerations

| Risk | Impact | Mitigation |
|------|--------|------------|
| High API call volume may trigger CloudWatch alarms | Low | Use --no-paginate and appropriate intervals |
| Read-only operations may still appear in CloudTrail | Low | Coordinate with SOC team beforehand |

# Inputs

| Name | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| profile | string | False | default | AWS CLI profile name |
| region | string | False | us-east-1 | AWS region |

# Expected Outputs

| Output | Type | Description |
|--------|------|-------------|
| findings | array | AWS AWS CloudTrail Hardening findings |

# Execution Workflow

```mermaid
flowchart TD

```

# Step-by-Step Procedure

## Configure AWS Profile

Set up the AWS CLI profile for the target account


```bash
aws configure list --profile {profile} || aws configure --profile {profile}
```


**Expected Output:**
```
AWS credentials configured successfully
```


**Validation:** Verify profile can list basic resources


## Enumerate AWS CloudTrail Resources

List all AWS CloudTrail resources in the target account


```bash
aws cloudtrail list --region {region} --profile {profile} --output json
```


**Expected Output:**
```
JSON list of all resources
```


**Validation:** Verify complete resource inventory


## Audit AWS CloudTrail Security Configuration

Review security settings for all AWS CloudTrail resources


```bash
aws cloudtrail describe --region {region} --profile {profile} --output json | jq '.',
```


**Expected Output:**
```
Security configuration details
```


**Validation:** Note any public access or misconfigurations



# Evidence Collection

- `aws_cloudtrail_hardening_*.json` — AWS CloudTrail audit results

# Validation

## Self-Checklist

- [ ] All resources enumerated successfully
- [ ] Security findings documented with severity
- [ ] Evidence collected for each finding


# Detection Opportunities

## CloudTrail
List/Describe API calls for CLOUDTRAIL from unexpected IPs or accounts

## GuardDuty
Anomalous CLOUDTRAIL API patterns


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Defense Evasion | Impair Defenses | T1562 |

# Sigma Rules

```yaml
title: AWS CLOUDTRAIL Enumeration Detection
id: e623208-3163-1981-2258-751307a
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: 'cloudtrail.amazonaws.com'
    eventName|startswith: ['List', 'Describe', 'Get']
  condition: selection
level: low
tags:
  - attack.t1562
```

# YARA Rules

```yara

```

# KQL Examples

```kusto
AWSCloudTrail
| where EventSource == 'cloudtrail.amazonaws.com'
| where EventName startswith 'List' or EventName startswith 'Describe'
| summarize Count = count() by UserIdentityArn, SourceIpAddress
| where Count > 50
```

# Splunk Queries

```spl
index=aws sourcetype=cloudtrail eventSource=cloudtrail.amazonaws.com
| stats count by user_arn, src_ip
| where count > 50
```

# Elastic Queries

```json
{"query":{"bool":{"must":[{"term":{"eventSource":"cloudtrail.amazonaws.com"}},{"prefix":{"eventName":"List"}}]}}}
```

# Common Mistakes

- Not specifying correct region for CLOUDTRAIL resources
- Using incorrect IAM profile with insufficient permissions
- Not paginating through all results

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| Access Denied errors | Insufficient IAM permissions | Attach ReadOnlyAccess or specific service policies |
| No results returned | No resources exist in region or incorrect region | Verify region and check other regions |

# Remediation

- Apply least-privilege IAM policies for CLOUDTRAIL
- Enable encryption for all CLOUDTRAIL resources
- Implement CLOUDTRAIL resource tagging standards

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | boto3 library | Low |
| Terraform | Sentinel policies | Medium |
| AWS Config | Managed rules | Low |

# Agent Integration

## Agent Goals

1. Enumerate all AWS CloudTrail resources
2. Identify security misconfigurations
3. Generate compliance report

## Agent Inputs
```json
{"profile": "default", "region": "us-east-1"}
```

## Agent Outputs
```json
{"findings": [{"resource": "arn:aws:...", "issue": "public_access", "severity": "high"}], "total_resources": 25, "compliance_score": 85}
```

## Decision Points

- **If public access detected on CLOUDTRAIL**: Raise high-severity finding; recommend immediate restriction
- **If encryption disabled**: Flag for encryption enablement
- **If logging disabled**: Chain to cloudtrail-logging-review skill

## Success Criteria

- All CLOUDTRAIL resources enumerated
- All findings documented with severity
- Remediation steps provided

## Failure Conditions

- Insufficient IAM permissions
- Network connectivity issues to AWS API
- Account/region not accessible

## Escalation Conditions

- Publicly accessible CLOUDTRAIL with sensitive data
- Cross-account access misconfiguration
- Root account activity detected

## Human Approval Requirements

- Approval required for write/delete operations
- Approval required for cross-account assessment

## Automation Potential Score: 0.55
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*