---
name: triage
description: "Batch-validate ALL findings through the 7-Question Gate. Kills weak findings in bulk. Usage: /triage"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /triage"
requires:
  - "findings.md or findings.json with >= 1 finding"
note: "ALL validator agents use model: inherit"

## GRAPH

### 1. LOAD_FINDINGS
type: act
action: "Read findings.md and/or findings.json, list all findings numbered"
→ 2. VALIDATE_LOOP

### 2. VALIDATE_LOOP
type: loop
over: "each finding in list"
body: → 3. DISPATCH_VALIDATOR
until: "all findings processed"

### 3. DISPATCH_VALIDATOR
type: dispatch
action: "Launch validator agent for this finding"
skill: validator (model: inherit)
args: "finding details"
on_complete: → 4. RECORD_RESULT

### 4. RECORD_RESULT
type: decide
action: "Process validator verdict"
conditions:
  - "PASS" → record as ready for /report
  - "KILL" → echo "EXHAUSTED: <finding> - <kill reason>" >> engagements/$(cat .active)/evidence/_exhausted.log
  - "DOWNGRADE" → record adjusted severity
  - "CHAIN REQUIRED" → record as chain-pending
  - "DUPCHECK REQUIRED" → flag for /dupcheck
  - "EVIDENCE REQUIRED" → flag missing proof
→ next iteration of 2. VALIDATE_LOOP

### 5. SUMMARY
type: report
severity: none
action: "Output triage table: # | Finding | Decision | Reason. Count PASSED vs KILLED. Suggest /report for PASSED, /hunt for more targets"
note: "Do not average weak findings into stronger story. Chain only when one finding provides capability the next consumes"
