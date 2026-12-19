---
name: sync
description: "Sync program scope, policy, and hacktivity from a bug bounty platform. Usage: /sync hackerone tesla or /sync bugcrowd uber"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /sync with platform and program handle"
requires:
  - "bounty-platforms MCP server available"

## GRAPH

### 1. SYNC_PROGRAM
type: act
action: "Fetch scope, policy, and hacktivity from platform"
run: |
  # Use bounty-platforms MCP: sync_program(<platform>, <program_handle>)
→ 2. INIT_BRAIN

### 2. INIT_BRAIN
type: decide
action: "Initialize or update brain"
conditions:
  - "brain not initialized" → create engagements dir with scripts/new-engagement.sh
  - "brain exists" → skip init
→ 3. EXTRACT_INTEL

### 3. EXTRACT_INTEL
type: act
action: "Read scope.yaml and hacktivity.md, extract hunting intelligence"
run: |
  echo "[$(date -Iseconds)] Synced program data from <platform>/<program>" >> engagements/$(cat .active)/evidence/_finding_bus.jsonl
note: "Extract: in-scope assets, wildcard rules, required headers, rate limits, forbidden actions, severity exclusions, payout hints from hacktivity"
→ 4. SUMMARIZE

### 4. SUMMARIZE
type: report
severity: none
action: "Output: scope overview, policy highlights, hacktivity patterns (common vuln types, bounties, duplicates), hunt bias (where program pays, where saturated)"
