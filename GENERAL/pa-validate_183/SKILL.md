---
name: validate
description: "Validate a finding through the 7-Question Gate + 4 gates. Kills weak findings FAST. Usage: /validate <finding description>"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /validate with finding description"
  - "finding exists before report writing"
note: "Run this BEFORE writing any report. 30 seconds to kill a bad lead vs 30 minutes on a report"

## GRAPH

### 1. IDENTIFY
type: act
action: "Read findings.md and brain, locate matching finding, show details for user confirmation"
→ 2. GATE_7Q

### 2. GATE_7Q
type: dispatch
action: "Launch validator agent with 7-Question Gate + 4-gate checklist"
skill: validator (model: inherit)
args: "Validate through 7-Question Gate. Check rules/hunting.md Rule 19 never-submit list AND rules/mistakes.md. Watch for: theoretical vs confirmed, hallucinated file paths, CVSS mismatch, status-code asymmetry != proven bug, single-account IDOR != cross-account leak"
on_complete: → 3. ROUTE_VERDICT

### 3. ROUTE_VERDICT
type: decide
action: "Act on validator result"
conditions:
  - "PASS" → 4. BUILD_POC
  - "KILL" → 7. RECORD_KILL
  - "DOWNGRADE" → 8. SHOW_DOWNGRADE
  - "CHAIN REQUIRED" → 9. CHAIN_NEEDED

### 4. BUILD_POC
type: dispatch
action: "Build PoC and capture evidence"
skill: poc-builder (model: inherit)
run: |
  scripts/capture.sh $FINDING_ID screenshot $URL
on_complete: → 5. DRAFT_REPORT

### 5. DRAFT_REPORT
type: dispatch
action: "Generate platform-ready report draft"
skill: report-writer (model: inherit)
on_complete: → 6. QUALITY_CHECK

### 6. QUALITY_CHECK
type: dispatch
action: "Score the draft — block if < 7"
skill: quality-check (model: inherit)
pass: "score >= 7" → show score, draft path, PoC path, suggest /dupcheck then /submit
fail: "score < 7" → show issues, iterate

### 7. RECORD_KILL
type: act
action: "Record kill in brain, tell user to move on"
run: |
  echo "EXHAUSTED: <finding> - <kill reason>" >> engagements/$(cat .active)/evidence/_exhausted.log
note: "Suggest /hunt or /surface for next target"

### 8. SHOW_DOWNGRADE
type: report
severity: none
action: "Tell user what's needed to prove higher impact, suggest specific test"

### 9. CHAIN_NEEDED
type: act
action: "Tell user what chain is needed, suggest /chain, record as partial in brain"

## VALIDATION

Hard checks before PASS:
- Finding demonstrates a capability, not just an anomaly
- Asset is in scope, policy allows the validation method
- PoC reproducible by another operator in under 10 minutes
- Evidence includes request/response or browser proof with clear readback marker
- Severity based on achieved impact, not potential
- Duplicate and never-submit classes considered
- Chaining attempted for low standalone classes
