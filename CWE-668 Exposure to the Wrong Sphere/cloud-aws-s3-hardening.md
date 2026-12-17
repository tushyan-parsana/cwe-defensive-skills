---
id: cloud-aws-s3-hardening
title: AWS AWS S3 Hardening
version: 1.0.0
category: cloud-security
subcategory: storage-security
difficulty: advanced
platforms:
  - cloud
mitre_attack:
  - id: T1537
    tactic: Exfiltration
    technique: Transfer Data to Cloud Account
kill_chain:
  - defense-evasion
tags:
  - aws
  - s3
  - hardening
  - storage-security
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
  - cloud-aws-s3-enumeration
  - cloud-aws-s3-audit
  - cloud-aws-s3-logging-review
  - cloud-aws-s3-incident-response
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
    description: AWS AWS S3 Hardening findings
cwe_classification:
  status: multi_cwe
  cwe_ids:
    - "CWE-668"
    - "CWE-732"
    - "CWE-311"
  mapping_fit: "contextual"
  confidence: "medium"
  rationale: "Cloud storage/backup configuration can expose resources, assign excessive permissions, or omit encryption."
  source_path: "cloud-security/storage-security/cloud-aws-s3-hardening.md"
---

# AWS AWS S3 Hardening

# Overview

Perform comprehensive AWS S3 hardening to identify security issues, misconfigurations, and compliance gaps in AWS environments.

# Purpose

Identify and remediate security issues in AWS S3 configurations to prevent data breaches and unauthorized access.

# When To Use

- Regular security assessment of AWS S3
- Post-incident investigation of S3 issues
- Compliance auditing (CIS, SOC2, PCI DSS)

# Prerequisites

- [ ] AWS CLI installed and configured
- [ ] Appropriate IAM permissions for read-only access
- [ ] AWS account ID and region information

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| aws-cli | >=2.0 | AWS S3 management and enumeration |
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
| findings | array | AWS AWS S3 Hardening findings |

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


## Enumerate AWS S3 Resources

List all AWS S3 resources in the target account


```bash
aws s3 list --region {region} --profile {profile} --output json
```


**Expected Output:**
```
JSON list of all resources
```


**Validation:** Verify complete resource inventory


## Audit AWS S3 Security Configuration

Review security settings for all AWS S3 resources


```bash
aws s3 describe --region {region} --profile {profile} --output json | jq '.',
```


**Expected Output:**
```
Security configuration details
```


**Validation:** Note any public access or misconfigurations



# Evidence Collection

- `aws_s3_hardening_*.json` — AWS S3 audit results

# Validation

## Self-Checklist

- [ ] All resources enumerated successfully
- [ ] Security findings documented with severity
- [ ] Evidence collected for each finding


# Detection Opportunities

## CloudTrail
List/Describe API calls for S3 from unexpected IPs or accounts

## GuardDuty
Anomalous S3 API patterns


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Exfiltration | Transfer Data to Cloud Account | T1537 |

# Sigma Rules

```yaml
title: AWS S3 Enumeration Detection
id: d323307-2029-5984-3356-820427d
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: 's3.amazonaws.com'
    eventName|startswith: ['List', 'Describe', 'Get']
  condition: selection
level: low
tags:
  - attack.t1537
```

# YARA Rules

```yara

```

# KQL Examples

```kusto
AWSCloudTrail
| where EventSource == 's3.amazonaws.com'
| where EventName startswith 'List' or EventName startswith 'Describe'
| summarize Count = count() by UserIdentityArn, SourceIpAddress
| where Count > 50
```

# Splunk Queries

```spl
index=aws sourcetype=cloudtrail eventSource=s3.amazonaws.com
| stats count by user_arn, src_ip
| where count > 50
```

# Elastic Queries

```json
{"query":{"bool":{"must":[{"term":{"eventSource":"s3.amazonaws.com"}},{"prefix":{"eventName":"List"}}]}}}
```

# Common Mistakes

- Not specifying correct region for S3 resources
- Using incorrect IAM profile with insufficient permissions
- Not paginating through all results

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| Access Denied errors | Insufficient IAM permissions | Attach ReadOnlyAccess or specific service policies |
| No results returned | No resources exist in region or incorrect region | Verify region and check other regions |

# Remediation

- Apply least-privilege IAM policies for S3
- Enable encryption for all S3 resources
- Implement S3 resource tagging standards

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | boto3 library | Low |
| Terraform | Sentinel policies | Medium |
| AWS Config | Managed rules | Low |

# Agent Integration

## Agent Goals

1. Enumerate all AWS S3 resources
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

- **If public access detected on S3**: Raise high-severity finding; recommend immediate restriction
- **If encryption disabled**: Flag for encryption enablement
- **If logging disabled**: Chain to cloudtrail-logging-review skill

## Success Criteria

- All S3 resources enumerated
- All findings documented with severity
- Remediation steps provided

## Failure Conditions

- Insufficient IAM permissions
- Network connectivity issues to AWS API
- Account/region not accessible

## Escalation Conditions

- Publicly accessible S3 with sensitive data
- Cross-account access misconfiguration
- Root account activity detected

## Human Approval Requirements

- Approval required for write/delete operations
- Approval required for cross-account assessment

## Automation Potential Score: 0.55
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*