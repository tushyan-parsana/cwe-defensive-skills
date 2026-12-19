---
name: dupcheck
description: "Check if a vulnerability has already been reported. Searches platform hacktivity + local findings. Usage: /dupcheck <vuln_type> e.g. /dupcheck XSS in search endpoint"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /dupcheck with finding description"
requires:
  - "scope.yaml exists (for platform/program)"

## GRAPH

### 1. SEARCH_HACKTIVITY
type: act
action: "Search platform hacktivity and local findings for duplicates"
run: |
  # Use bounty-platforms MCP: search_hacktivity(<platform>, <program>, "$ARGUMENTS")
  ENG=$(cat .active 2>/dev/null); jq -s 'group_by(.title) | map(select(length>1))' engagements/$ENG/findings/*.json 2>/dev/null || echo "0 duplicates"
  grep -i "<related terms>" hacktivity.md 2>/dev/null
→ 2. SEARCH_WRITEUPS

### 2. SEARCH_WRITEUPS
type: act
action: "Cross-reference writeup database if MCP available"
run: |
  # Use writeup-search MCP: search_writeups("<finding description> <target>")
→ 3. CLASSIFY

### 3. CLASSIFY
type: decide
action: "Classify duplicate risk across four dimensions"
conditions:
  - "same_asset_same_primitive" → likely duplicate unless impact strictly stronger
  - "same_primitive_different_asset" → possible duplicate; explain scope difference
  - "same_asset_different_primitive" → usually unique; prove different root cause
  - "known_class_new_chain" → often worth reporting if chain reaches new impact tier
→ 4. VERDICT

### 4. VERDICT
type: report
severity: none
action: "Output: likely unique, possible duplicate, or high duplicate risk. Include prior art references"
note: "Check disclosed writeups for patch language and triage tone. If triagers historically close this class as N/A, require chain proof before submission"
