---
id: cloud-aws-kms-hardening
title: AWS AWS KMS Hardening
version: 1.0.0
category: cloud-security
subcategory: encryption
difficulty: advanced
platforms:
  - cloud
mitre_attack:
  - id: T1552
    tactic: Credential Access
    technique: Unsecured Credentials
kill_chain:
  - defense-evasion
tags:
  - aws
  - kms
  - hardening
  - encryption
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
  - cloud-aws-kms-enumeration
  - cloud-aws-kms-audit
  - cloud-aws-kms-logging-review
  - cloud-aws-kms-incident-response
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
    description: AWS AWS KMS Hardening findings
cwe_classification:
  status: multi_cwe
  cwe_ids:
    - "CWE-327"
    - "CWE-321"
    - "CWE-522"
  mapping_fit: "contextual"
  confidence: "medium"
  rationale: "Key, certificate and secret-management controls concern cryptographic strength, key protection and credential confidentiality."
  source_path: "cloud-security/encryption/cloud-aws-kms-hardening.md"
---

# AWS AWS KMS Hardening

# Overview

Perform comprehensive AWS KMS hardening to identify security issues, misconfigurations, and compliance gaps in AWS environments.

# Purpose

Identify and remediate security issues in AWS KMS configurations to prevent data breaches and unauthorized access.

# When To Use

- Regular security assessment of AWS KMS
- Post-incident investigation of KMS issues
- Compliance auditing (CIS, SOC2, PCI DSS)

# Prerequisites

- [ ] AWS CLI installed and configured
- [ ] Appropriate IAM permissions for read-only access
- [ ] AWS account ID and region information

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| aws-cli | >=2.0 | AWS KMS management and enumeration |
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
| findings | array | AWS AWS KMS Hardening findings |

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


## Enumerate AWS KMS Resources

List all AWS KMS resources in the target account


```bash
aws kms list --region {region} --profile {profile} --output json
```


**Expected Output:**
```
JSON list of all resources
```


**Validation:** Verify complete resource inventory


## Audit AWS KMS Security Configuration

Review security settings for all AWS KMS resources


```bash
aws kms describe --region {region} --profile {profile} --output json | jq '.',
```


**Expected Output:**
```
Security configuration details
```


**Validation:** Note any public access or misconfigurations



# Evidence Collection

- `aws_kms_hardening_*.json` — AWS KMS audit results

# Validation

## Self-Checklist

- [ ] All resources enumerated successfully
- [ ] Security findings documented with severity
- [ ] Evidence collected for each finding


# Detection Opportunities

## CloudTrail
List/Describe API calls for KMS from unexpected IPs or accounts

## GuardDuty
Anomalous KMS API patterns


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Credential Access | Unsecured Credentials | T1552 |

# Sigma Rules

```yaml
title: AWS KMS Enumeration Detection
id: f232519-8168-4866-3925-448986d
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: 'kms.amazonaws.com'
    eventName|startswith: ['List', 'Describe', 'Get']
  condition: selection
level: low
tags:
  - attack.t1552
```

# YARA Rules

```yara

```

# KQL Examples

```kusto
AWSCloudTrail
| where EventSource == 'kms.amazonaws.com'
| where EventName startswith 'List' or EventName startswith 'Describe'
| summarize Count = count() by UserIdentityArn, SourceIpAddress
| where Count > 50
```

# Splunk Queries

```spl
index=aws sourcetype=cloudtrail eventSource=kms.amazonaws.com
| stats count by user_arn, src_ip
| where count > 50
```

# Elastic Queries

```json
{"query":{"bool":{"must":[{"term":{"eventSource":"kms.amazonaws.com"}},{"prefix":{"eventName":"List"}}]}}}
```

# Common Mistakes

- Not specifying correct region for KMS resources
- Using incorrect IAM profile with insufficient permissions
- Not paginating through all results

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| Access Denied errors | Insufficient IAM permissions | Attach ReadOnlyAccess or specific service policies |
| No results returned | No resources exist in region or incorrect region | Verify region and check other regions |

# Remediation

- Apply least-privilege IAM policies for KMS
- Enable encryption for all KMS resources
- Implement KMS resource tagging standards

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | boto3 library | Low |
| Terraform | Sentinel policies | Medium |
| AWS Config | Managed rules | Low |

# Agent Integration

## Agent Goals

1. Enumerate all AWS KMS resources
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

- **If public access detected on KMS**: Raise high-severity finding; recommend immediate restriction
- **If encryption disabled**: Flag for encryption enablement
- **If logging disabled**: Chain to cloudtrail-logging-review skill

## Success Criteria

- All KMS resources enumerated
- All findings documented with severity
- Remediation steps provided

## Failure Conditions

- Insufficient IAM permissions
- Network connectivity issues to AWS API
- Account/region not accessible

## Escalation Conditions

- Publicly accessible KMS with sensitive data
- Cross-account access misconfiguration
- Root account activity detected

## Human Approval Requirements

- Approval required for write/delete operations
- Approval required for cross-account assessment

## Automation Potential Score: 0.55
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*