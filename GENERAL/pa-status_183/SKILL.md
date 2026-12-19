---
name: status
description: "Show engagement dashboard with program info, scope, brain state, findings, agent activity, and cost estimate."
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /status"

## GRAPH

### 1. SHOW_DASHBOARD
type: act
action: "Display full engagement status dashboard"
run: |
  ENG=$(cat .active); echo "Findings: $(ls engagements/$ENG/findings/*.md 2>/dev/null | wc -l), Verified: $(grep -rl VERIFIED engagements/$ENG/findings/ 2>/dev/null | wc -l)"
→ 2. RECOMMEND_NEXT

### 2. RECOMMEND_NEXT
type: decide
action: "Suggest next actions based on state"
conditions:
  - "no scope" → "suggest /sync"
  - "no brain" → "suggest /brain init"
  - "no findings" → "suggest /quickscan or /fullscan"
  - "findings but no reports" → "suggest /report"
  - "exhausted vectors high" → "suggest focusing on untested areas"
note: "Always surface: highest-value untested target, strongest unreported finding, chain-pending feeders, stale recon, blockers, cost burn vs output, evidence gaps. End with exactly 3 recommendations ordered by expected value"
