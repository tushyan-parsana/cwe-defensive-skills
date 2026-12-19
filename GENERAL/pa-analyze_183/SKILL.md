---
name: analyze
description: "Analyze recon output with AI to suggest high-value targets and attack strategies. Usage: /analyze <target>"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "user invokes /analyze with target"
requires:
  - "recon/ data exists"
  - "brain data exists or can be initialized"

## GRAPH

### 1. GATHER_DATA
type: act
action: "Load all recon, brain, tech stack, and hacktivity data"
run: |
  ls recon/ && cat key files
  ENG=$(cat .active 2>/dev/null); cat engagements/$ENG/recon/*.surface.md 2>/dev/null
  grep -l "applicable.*yes" engagements/$(cat .active)/plan/coverage-matrix.csv 2>/dev/null | head -20
  ENG=$(cat .active); grep "VERIFIED|UNVERIFIED" engagements/$ENG/findings/*.md 2>/dev/null | wc -l
→ 2. CROWN_JEWELS

### 2. CROWN_JEWELS
type: act
action: "Map most valuable attacker targets: financial data → IDOR on billing, user PII → IDOR on profiles, admin access → auth bypass, infrastructure → SSRF+metadata"
→ 3. RANK_PATHS

### 3. RANK_PATHS
type: act
action: "Build weighted table ranking top 5 attack paths"
note: "Weight by: asset_value, exploit_likelihood (stack age, exposed methods, auth complexity, parser surface), novelty (low hacktivity overlap), proof_path (exact request needed), policy_friction (rate limits, forbidden access). Prefer short proof path over impressive theory"
→ 4. BLIND_SPOTS

### 4. BLIND_SPOTS
type: act
action: "Cross-reference recon output against brain tested endpoints. Flag untested high-value endpoints"
→ 5. OUTPUT

### 5. OUTPUT
type: report
severity: none
action: "Output: crown jewels, top 5 attack paths (endpoint x vuln class x likelihood x impact), blind spots, negative evidence (what looks valuable but is hardened), P1/P2/Kill classification, next command with exact first test"
note: "Every recommendation must name the next command AND the exact first test: endpoint pair, account pair, field to compare"
