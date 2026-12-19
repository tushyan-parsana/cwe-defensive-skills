---
name: surface
description: "Show ranked attack surface for a target. Invokes recon-ranker agent. Usage: /surface target.com"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /surface with target"
requires:
  - "recon/ data exists for target"

## GRAPH

### 1. CHECK_RECON
type: detect
action: "Verify recon data exists in recon/ directory"
pass: "recon data found" → 2. LOAD_BRAIN
fail: "no recon data" → suggest /recon first

### 2. LOAD_BRAIN
type: act
action: "Read brain data for target"
run: |
  ENG=$(cat .active 2>/dev/null); cat engagements/$ENG/recon/*.surface.md 2>/dev/null
→ 3. RANK

### 3. RANK
type: dispatch
action: "Launch recon-ranker agent to rank attack surface"
skill: recon-ranker (model: inherit)
args: "Rank attack surface for $ARGUMENTS. Read recon/ and brain. Output P1/P2/Kill."
on_complete: → 4. OUTPUT

### 4. OUTPUT
type: report
severity: none
action: "Show P1/P2/Kill ranking. P1 requires 2+ of: crown-jewel function, weak boundary, novelty, short proof path. Every P1 includes best first vuln class and first request to try"
note: "Kill static marketing pages, hardened vendor panels with no program-owned data, exhausted endpoints with strong evidence"
