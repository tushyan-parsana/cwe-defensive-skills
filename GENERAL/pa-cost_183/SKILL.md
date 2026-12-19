---
name: cost
description: "Show cost tracking and ROI for this engagement."
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /cost"
requires:
  - "engagement active with findings"

## GRAPH

### 1. GATHER_COST
type: act
action: "Run cost summary and ROI tools"
run: |
  ENG=$(cat .active); echo "Findings: $(ls engagements/$ENG/findings/*.md 2>/dev/null | wc -l), Verified: $(grep -l VERIFIED engagements/$ENG/findings/*.md 2>/dev/null | wc -l)"
  echo "Skills tested: $(grep -c "tested" engagements/$(cat .active)/plan/coverage-matrix.csv 2>/dev/null), Findings per skill: $(echo "scale=1; $(ls engagements/$(cat .active)/findings/*.md 2>/dev/null | wc -l) / $(grep -c tested engagements/$(cat .active)/plan/coverage-matrix.csv 2>/dev/null)" | bc 2>/dev/null || echo N/A)"
→ 2. ANALYZE

### 2. ANALYZE
type: act
action: "Segment spend by phase and flag high-spend/low-output agents"
note: "Compare spend to expected value: bounty range, report probability, duplicate risk"
→ 3. RECOMMEND

### 3. RECOMMEND
type: report
severity: none
action: "Output one concrete budget move: continue, pivot class, reduce parallelism, raise min-score, skip noisy targets, or run a focused chain pass"
