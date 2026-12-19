---
name: monitor
description: "Monitor targets for changes. Usage: /monitor baseline (first run), /monitor check (detect changes), /monitor scope (check platform for scope updates)"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /monitor with mode"

## GRAPH

### 1. PARSE_MODE
type: decide
action: "Route to correct monitoring mode"
conditions:
  - "empty or 'baseline'" → 2. BASELINE_MODE
  - "'check'" → 3. CHECK_MODE
  - "'scope'" → 4. SCOPE_MODE

### 2. BASELINE_MODE
type: dispatch
action: "Capture current state of all in-scope targets"
skill: monitor agent (model: inherit)
args: "Baseline mode. Capture current state using recon/ data."
on_complete: → 5. LOG_RESULT

### 3. CHECK_MODE
type: dispatch
action: "Compare current state against baselines in monitor/"
skill: monitor agent (model: inherit)
args: "Check mode. Compare against baselines. Report all changes."
on_complete: → 5. LOG_RESULT

### 4. SCOPE_MODE
type: dispatch
action: "Check if platform updated program scope"
skill: monitor agent (model: inherit)
args: "Scope mode. Use MCP get_program_scope. Diff against local scope.yaml."
on_complete: → 5. LOG_RESULT

### 5. LOG_RESULT
type: act
action: "Log monitoring result to brain and suggest next actions"
run: |
  echo "[$(date -Iseconds)] Monitor ${mode}: ${summary}" >> engagements/$(cat .active 2>/dev/null)/evidence/_finding_bus.jsonl
note: "Prioritize changes touching auth, billing, admin, integrations, uploads, exports, webhooks, OAuth, AI/tool, tenant boundaries"
