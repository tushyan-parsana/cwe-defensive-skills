---
name: report
description: "Generate submission-ready reports for all confirmed findings. Runs dedup, PoC builder, quality check, and report writer. Usage: /report bounty or /report pentest"
disable-model-invocation: false
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "confirmed findings exist in findings.json after /pipeline run"
  - "target scope defined in scope.yaml with platform field"
  - "/report command invoked with bounty or pentest argument"
requires:
  - "findings.json database with confirmed findings"
  - "scope.yaml containing platform and target info"
  - "poc/ directory available for PoC storage"
  - "evidence/ directory available for screenshots"
  - "reports/drafts/ directory available for draft reports"
skip_if:
  - "no confirmed findings in findings.json"
  - "findings.json empty or contains only triaged items"
related_skills:
  poc-builder: "Create PoC files when missing for findings"
  report-writer: "Generate actual report content"
  quality-check: "Validate report quality before submission"
  global-brain: "Sync findings after report generation"

## GRAPH

### 1. DEDUP_INVENTORY
type: probe
action: "Run dedup tool and inventory confirmed findings"
run: |
  ENG=$(cat .active 2>/dev/null)
  grep -rl "VERIFIED" engagements/$ENG/findings/*.md 2>/dev/null | sort
  echo "Total verified: $(grep -rl VERIFIED engagements/$ENG/findings/ 2>/dev/null | wc -l)"
pass: "Found >=1 confirmed findings" → 2. PROCESS_FINDING
fail: "No confirmed findings found" → 5. SKIP
note: "Must run after /pipeline. Skips if no actionable findings."

### 2. PROCESS_FINDING
type: process
action: "Iterate through confirmed findings one at a time"
run: |
  # Get first confirmed finding slug
  FIRST_SLUG=$(cat findings.json | jq -r '.[] | select(.status == "confirmed") | .slug' | head -n 1)
  echo "Processing: $FIRST_SLUG"
  # Check PoC existence
  if [ ! -d "poc/$FIRST_SLUG" ]; then
    echo "Launch poc-builder: Create PoC for finding $FIRST_SLUG"
    # This would invoke poc-builder agent
  fi
  # Check evidence existence
  if [ ! -d "evidence/$FIRST_SLUG" ]; then
    echo "No evidence captured. Run /evidence screenshot first."
  fi
  # Determine CVSS version
  PLATFORM=$(cat scope.yaml | grep -A1 "^platform:" | tail -n 1 | sed 's/^[ \t]*//')
  if [ "$PLATFORM" = "hackerone" ]; then
    CVSS="3.1"
  else
    CVSS="4.0"
  fi
  echo "CVSS version: $CVSS"
pass: "PoC and evidence verified OR noted as pending, CVSS determined" → 3. DRAFT_REPORT
fail: "Critical missing: no PoC template available" → 5. SKIP
note: "Stops after first finding for demonstration. Real implementation loops."

### 3. DRAFT_REPORT
type: report
action: "Generate draft report for finding using report-writer"
run: |
  FINDING_SLUG=$(cat findings.json | jq -r '.[] | select(.status == "confirmed") | .slug' | head -n 1)
  PLATFORM=$(cat scope.yaml | grep -A1 "^platform:" | tail -n 1 | sed 's/^[ \t]*//')
  CVSS=$( [ "$PLATFORM" = "hackerone" ] && echo "3.1" || echo "4.0" )
  echo "Launch report-writer: Write report for $FINDING_SLUG"
  # Write to reports/drafts/
  mkdir -p reports/drafts
  # This would invoke report-writer agent to create file
  echo "Write report to reports/drafts/$FINDING_SLUG.md"
pass: "Draft report created successfully" → 4. QUALITY_CHECK
fail: "Report template unavailable" → 5. SKIP
note: "Must write actual file using Write tool, not output to terminal."

### 4. QUALITY_CHECK
type: validate
action: "Validate report quality score >= 7"
run: |
  FINDING_SLUG=$(cat findings.json | jq -r '.[] | select(.status == "confirmed") | .slug' | head -n 1)
  echo "Run quality-check on reports/drafts/$FINDING_SLUG.md"
  # This would invoke quality-check agent
  # Check score < 7 → ask user to fix
pass: "Report score >= 7/10" → 5. SYNC
fail: "Score < 7 → request user fixes and re-run" → 4. QUALITY_CHECK
note: "Score based on title, summary, steps, evidence paths, CVSS accuracy."

### 5. SYNC
type: terminal
action: "Sync findings and update statusline"
run: |
  ENG=$(cat .active 2>/dev/null)
  echo "Findings: $(ls engagements/$ENG/findings/*.md 2>/dev/null | wc -l), Verified: $(grep -rl VERIFIED engagements/$ENG/findings/ 2>/dev/null | wc -l)"
  echo "Reports ready for submission"
pass: "Sync completed" → 6. DONE
fail: "Sync failed" → 6. DONE
note: "Final step. Reports now ready for /dupcheck and /submit."

### 6. DONE
type: report
action: "Show summary and next steps"
run: |
  echo "=== Reports generated ==="
  ls reports/drafts/*.md | sed 's/.*\/\([^\/]*\)\.md/$1 — check reports/drafts\/\1.md/'
  echo ""
  echo "Ready for submission:"
  echo "  /dupcheck <finding> — check for duplicates"
  echo "  /submit <finding>   — submit to platform"
pass: "Summary displayed" → END
fail: "Display failed" → END
note: "Terminal state — process complete."

## PAYLOADS

poc-builder-command: "Create PoC for: [finding details]. Write files to poc/<finding-slug>/ with reproduce.sh and poc.html if client-side. Must write actual files using Write tool."
report-writer-command: "Write bug bounty report for: [finding details]. Format: $ARGUMENTS. Platform: [platform]. CVSS version: [3.1/4.0]. Title: [Vuln] in [Component] Enables [Impact]. Write to reports/drafts/<finding-slug>.md. Use env-vars for reporter identity: ${HACKERONE_EMAIL_ALIAS}, ${BUGCROWD_EMAIL_ALIAS}, ${INTIGRITI_EMAIL_ALIAS}, ${YESWEHACK_EMAIL}."
quality-check-command: "Validate report quality. Score must be >= 7. Check title, summary, steps, evidence paths, CVSS accuracy. Request fixes if score < 7."

data-dir: "findings.json — contains confirmed findings list"
scope-file: "scope.yaml — contains platform field for CVSS version"
poc-dir: "poc/<finding-slug>/ — PoC files directory"
evidence-dir: "evidence/<finding-slud>/ — screenshots/recordings"
reports-dir: "reports/drafts/<finding-slug>.md — draft report files"

## VALIDATION

Before proceeding, confirm ALL three:
1. findings.json contains confirmed findings with valid slug and status fields
2. scope.yaml contains platform field determining correct CVSS version
3. All required directories exist: poc/, evidence/, reports/drafts/

False positives to avoid:
- Running on findings without PoC/evidence (stop and send back to /validate or /chain)
- Using wrong CVSS version for HackerOne platform
- Referencing non-existent files in reports

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| report skill finds missing PoC | poc-builder | Complete pipeline: detection → reproduction → documentation |
| report skill needs evidence | evidence capture workflow | Reports include required screenshots/recordings |
| report skill determines CVSS | submission platform | Correct scoring vector for triage |
| report skill quality check fails | report-writer | Iterative improvement until standards met |
| report generation complete | global-brain sync | Findings marked as reported in knowledge base |

## REFERENCES

- jq + grep — findings processing and deduplication
- poc-builder agent — PoC creation specification
- report-writer agent — report formatting requirements
- quality-check agent — validation scoring criteria
- engagement evidence/_finding_bus.jsonl — knowledge base sync
- rules/identities.md — reporter identity variable mapping
- Top-Tier Report Standard — hard requirements checklist
