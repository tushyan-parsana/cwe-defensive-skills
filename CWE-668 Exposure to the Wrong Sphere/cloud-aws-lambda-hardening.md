---
id: cloud-aws-lambda-hardening
title: AWS AWS Lambda Hardening
version: 1.0.0
category: cloud-security
subcategory: serverless-security
difficulty: advanced
platforms:
  - cloud
mitre_attack:
  - id: T1525
    tactic: Discovery
    technique: Cloud Infrastructure Discovery
kill_chain:
  - defense-evasion
tags:
  - aws
  - lambda
  - hardening
  - serverless-security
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
  - cloud-aws-lambda-enumeration
  - cloud-aws-lambda-audit
  - cloud-aws-lambda-logging-review
  - cloud-aws-lambda-incident-response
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
    description: AWS AWS Lambda Hardening findings
cwe_classification:
  status: multi_cwe
  cwe_ids:
    - "CWE-862"
    - "CWE-284"
    - "CWE-668"
  mapping_fit: "contextual"
  confidence: "medium"
  rationale: "Cloud application/event-service audits concern authorization and unintended exposure of resources or functions."
  source_path: "cloud-security/serverless-security/cloud-aws-lambda-hardening.md"
---

# AWS AWS Lambda Hardening

# Overview

Perform comprehensive AWS Lambda hardening to identify security issues, misconfigurations, and compliance gaps in AWS environments.

# Purpose

Identify and remediate security issues in AWS LAMBDA configurations to prevent data breaches and unauthorized access.

# When To Use

- Regular security assessment of AWS LAMBDA
- Post-incident investigation of LAMBDA issues
- Compliance auditing (CIS, SOC2, PCI DSS)

# Prerequisites

- [ ] AWS CLI installed and configured
- [ ] Appropriate IAM permissions for read-only access
- [ ] AWS account ID and region information

# Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| aws-cli | >=2.0 | AWS LAMBDA management and enumeration |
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
| findings | array | AWS AWS Lambda Hardening findings |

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


## Enumerate AWS Lambda Resources

List all AWS Lambda resources in the target account


```bash
aws lambda list --region {region} --profile {profile} --output json
```


**Expected Output:**
```
JSON list of all resources
```


**Validation:** Verify complete resource inventory


## Audit AWS Lambda Security Configuration

Review security settings for all AWS Lambda resources


```bash
aws lambda describe --region {region} --profile {profile} --output json | jq '.',
```


**Expected Output:**
```
Security configuration details
```


**Validation:** Note any public access or misconfigurations



# Evidence Collection

- `aws_lambda_hardening_*.json` — AWS Lambda audit results

# Validation

## Self-Checklist

- [ ] All resources enumerated successfully
- [ ] Security findings documented with severity
- [ ] Evidence collected for each finding


# Detection Opportunities

## CloudTrail
List/Describe API calls for LAMBDA from unexpected IPs or accounts

## GuardDuty
Anomalous LAMBDA API patterns


# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Discovery | Cloud Infrastructure Discovery | T1525 |

# Sigma Rules

```yaml
title: AWS LAMBDA Enumeration Detection
id: c168521-6188-7017-1413-220482e
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: 'lambda.amazonaws.com'
    eventName|startswith: ['List', 'Describe', 'Get']
  condition: selection
level: low
tags:
  - attack.t1525
```

# YARA Rules

```yara

```

# KQL Examples

```kusto
AWSCloudTrail
| where EventSource == 'lambda.amazonaws.com'
| where EventName startswith 'List' or EventName startswith 'Describe'
| summarize Count = count() by UserIdentityArn, SourceIpAddress
| where Count > 50
```

# Splunk Queries

```spl
index=aws sourcetype=cloudtrail eventSource=lambda.amazonaws.com
| stats count by user_arn, src_ip
| where count > 50
```

# Elastic Queries

```json
{"query":{"bool":{"must":[{"term":{"eventSource":"lambda.amazonaws.com"}},{"prefix":{"eventName":"List"}}]}}}
```

# Common Mistakes

- Not specifying correct region for LAMBDA resources
- Using incorrect IAM profile with insufficient permissions
- Not paginating through all results

# Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| Access Denied errors | Insufficient IAM permissions | Attach ReadOnlyAccess or specific service policies |
| No results returned | No resources exist in region or incorrect region | Verify region and check other regions |

# Remediation

- Apply least-privilege IAM policies for LAMBDA
- Enable encryption for all LAMBDA resources
- Implement LAMBDA resource tagging standards

# Automation Opportunities

| Tool | Integration | Effort |
|------|-------------|--------|
| Python | boto3 library | Low |
| Terraform | Sentinel policies | Medium |
| AWS Config | Managed rules | Low |

# Agent Integration

## Agent Goals

1. Enumerate all AWS Lambda resources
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

- **If public access detected on LAMBDA**: Raise high-severity finding; recommend immediate restriction
- **If encryption disabled**: Flag for encryption enablement
- **If logging disabled**: Chain to cloudtrail-logging-review skill

## Success Criteria

- All LAMBDA resources enumerated
- All findings documented with severity
- Remediation steps provided

## Failure Conditions

- Insufficient IAM permissions
- Network connectivity issues to AWS API
- Account/region not accessible

## Escalation Conditions

- Publicly accessible LAMBDA with sensitive data
- Cross-account access misconfiguration
- Root account activity detected

## Human Approval Requirements

- Approval required for write/delete operations
- Approval required for cross-account assessment

## Automation Potential Score: 0.55
Scale: 0.0 (fully manual) to 1.0 (fully autonomous)

---

*Skill generated by Open CyberSkills OS Generator v1.0.0*