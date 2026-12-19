---
name: correlate
description: "Run the finding correlation engine to discover attack chains from individual findings."
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /correlate"
  - "multiple confirmed findings exist in brain/findings.json"
requires:
  - "findings.json with >= 2 confirmed findings"

## GRAPH

### 1. SHOW_STATE
type: act
action: "Display current engagement state"
run: |
  grep -c "status: VERIFIED" engagements/$(cat .active)/findings/*.md 2>/dev/null || echo "0 verified"

### 2. DISPATCH_CORRELATOR
type: dispatch
action: "Launch correlator agent to build capability graph from all findings"
skill: correlator (model: inherit)
args: "Analyze ALL findings in brain and findings.json. Build capability graph (nodes=capabilities, edges=enables). Score chains by: final impact, proof reliability, policy safety, duplicate risk, report clarity"
on_complete: → 3. UPDATE_BRAIN

### 3. UPDATE_BRAIN
type: act
action: "Record discovered chains in brain"
run: |
  echo "{"target":"$TARGET","chain":"<summary>","status":"confirmed"}" >> engagements/$(cat .active)/evidence/_finding_bus.jsonl
→ 4. SHOW_CHAINS

### 4. SHOW_CHAINS
type: report
severity: none
action: "Show user any new high-impact chains. Prefer chains converting low-severity feeders into ATO, tenant escape, stored XSS+privilege, SSRF+cred disclosure, or config-write+exec"

## VALIDATION

- Edges require evidence that one capability enables the next (shared component is only a hint)
- Record killed chains too — prevents re-exploring failed edges
