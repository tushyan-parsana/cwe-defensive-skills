---
name: mindmap
description: "Generate a text-based attack surface mindmap. Shows tech stack → vuln class → endpoint relationships. Usage: /mindmap <target>"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /mindmap with target"
requires:
  - "recon/ data and/or brain data for target"

## GRAPH

### 1. GATHER_DATA
type: act
action: "Load brain, recon, and intel data"
run: |
  cat engagements/$(cat .active)/recon/*.surface.md 2>/dev/null
  ls recon/
  grep -l "applicable.*yes" engagements/$(cat .active)/plan/coverage-matrix.csv | head -20
→ 2. BUILD_TREE

### 2. BUILD_TREE
type: act
action: "Generate tree-format mindmap grouped by trust boundary"
note: "Group by: unauth, user, tenant, admin, integration, internal, CI/CD, AI/tool. Mark each node: P1, P2, Kill, Confirmed, Partial, Exhausted, Chain. Draw capability edges (export reads data, webhook sends SSRF, template renders input). Surface blind spots: no second-account test, no browser verify, no sibling replay, no chain attempt"
→ 3. OUTPUT

### 3. OUTPUT
type: report
severity: none
action: "Show mindmap with TESTED/UNTESTED/CONFIRMED/EXHAUSTED markers per endpoint. End with top 3 routes where one more test could change severity or reportability. Suggest /hunt with specific vuln class"
