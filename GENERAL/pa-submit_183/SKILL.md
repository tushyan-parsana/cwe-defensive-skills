---
name: submit
description: "Draft and submit a vulnerability report to the bug bounty platform. Reads scope.yaml for platform/program, uses brain + findings for content. Always drafts first for review."
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /submit with finding reference"
requires:
  - "scope.yaml with platform and program"
  - "rules/identities.md for researcher env vars"
  - "finding is validated (/validate PASS)"

## GRAPH

### 1. LOAD_IDENTITY
type: act
action: "Read rules/identities.md — get env vars for handle, email alias, API token. NEVER hardcode username or email"
run: |
  # Check required vars are set; abort with error if not
note: "HARD: always reference env-var symbol (${HACKERONE_EMAIL_ALIAS} etc), never literal"
→ 2. LOAD_FINDING

### 2. LOAD_FINDING
type: act
action: "Read scope.yaml for platform/program, locate finding in brain/findings/poc"
→ 3. PRE_SUBMIT_GATE

### 3. PRE_SUBMIT_GATE
type: gate
action: "Verify submission readiness"
conditions:
  - "/validate PASS or equivalent exists"
  - "/quality score acceptable"
  - "/dupcheck considered"
  - "all evidence paths exist on disk"
  - "platform taxonomy + CVSS version correct (3.1 for HackerOne, 4.0 otherwise)"
  - "no secrets/customer data/prohibited artifacts in report"
  - "remediation is actionable"
pass: → 4. DRAFT
fail: "fix missing items first"

### 4. DRAFT
type: act
action: "Create platform-formatted draft via MCP draft_report"
run: |
  # Use bounty-platforms MCP: draft_report(...)
  # Title formula: [Vuln] in [Component] Enables [Impact]
  # Include CVSS version per platform
note: "Map vuln type to platform taxonomy (H1 weakness IDs, Bugcrowd VRT)"
→ 5. USER_APPROVAL

### 5. USER_APPROVAL
type: gate
action: "Show draft to user and REQUIRE explicit confirmation before submitting"
pass: "user approves" → 6. SUBMIT
fail: "user rejects" → revise draft
note: "NEVER submit without explicit user confirmation"

### 6. SUBMIT
type: act
action: "Submit via MCP submit_report, then update brain and findings.json"
run: |
  # Use bounty-platforms MCP: submit_report(...)
  echo "{"target":"$TARGET","technique":"<technique>","report_id":"<id>","platform":"<platform>"}" >> engagements/$(cat .active)/evidence/_finding_bus.jsonl
