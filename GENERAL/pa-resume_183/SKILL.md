---
name: resume
description: "Resume a previous hunt. Shows hunt history, untested endpoints, memory-informed suggestions. Usage: /resume target.com"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /resume with target"
requires:
  - "brain data exists for target"

## GRAPH

### 1. LOAD_STATE
type: act
action: "Read brain, exhausted entries, chain-pending, and recon data"
run: |
  ENG=$(cat .active 2>/dev/null); cat engagements/$ENG/recon/*.surface.md 2>/dev/null
  ENG=$(cat .active); cat engagements/$ENG/evidence/_exhausted.log 2>/dev/null
  cat .claude/agent-memory-local/chain-pending.md 2>/dev/null
→ 2. REFRESH_CHAIN_PLAN

### 2. REFRESH_CHAIN_PLAN
type: act
action: "Generate/refresh chain plan for pending feeders"
run: |
  ENG=$(cat .active); grep "applicable.*yes" engagements/$ENG/plan/coverage-matrix.csv 2>/dev/null | grep -v tested
note: "Read evidence/<target>/CHAIN_PLAN.md BEFORE picking next vuln class — proven feeders trump speculative untested surface"
→ 3. PRIORITIZE

### 3. PRIORITIZE
type: decide
action: "Order next actions by value, not chronology"
conditions:
  - "1. chain-pending confirmed feeders with clear next link"
  - "2. validated partials needing one proof artifact"
  - "3. changed assets from /monitor"
  - "4. untested P1 crown-jewel endpoints"
  - "5. high-confidence class hypotheses from prior wins"
  - "6. stale recon refresh"
→ 4. OUTPUT

### 4. OUTPUT
type: report
severity: none
action: "Show: brain status (confirmed/exhausted/effective counts), untested surface, suggestions based on brain patterns, top recommended action with specific vuln class and endpoint"
note: "Show what NOT to redo. Include exact blocker and matrix coverage for exhausted areas. Start with single best command, not menu of all commands"
