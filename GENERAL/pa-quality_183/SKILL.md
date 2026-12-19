---
name: quality
description: "Score a report draft before submission. Usage: /quality <draft-path-or-finding-description>"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /quality with draft path or finding description"

## GRAPH

### 1. LOAD_DRAFT
type: act
action: "Read draft file if path given, or use finding description"
→ 2. SCORE

### 2. SCORE
type: dispatch
action: "Launch quality-check agent to score the draft"
skill: quality-check (model: inherit)
args: "Score against: reproducibility, impact proof, severity fit, novelty, evidence hygiene, triage empathy"
on_complete: → 3. DECIDE

### 3. DECIDE
type: decide
action: "Act on quality score"
conditions:
  - "score >= 7" → 4. READY
  - "score < 7" → 5. FIX_NEEDED

### 4. READY
type: report
severity: none
action: "Confirm report ready for submission"

### 5. FIX_NEEDED
type: report
severity: none
action: "Show specific improvements needed. Name exact command or capture step to fix each missing artifact"
note: "Do not let fluent prose compensate for weak proof"
