---
name: report-writing
description: Bug bounty report writing for H1/Bugcrowd/Intigriti/Immunefi — report templates, human tone guidelines, impact-first writing, CVSS 3.1 scoring, title formula, impact statement formula, severity decision guide, downgrade counters, pre-submit checklist. Validation gates and the submittability/always-rejected decision are owned by triage-validation; this skill owns the written report itself (templates, tone, formulas). Use after validating a finding and before submitting. Never use "could potentially" — prove it or don't report.
sources: community, operator_experience
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Finding validated by triage-validation skill"
  - "Target program identified (H1/Bugcrowd/Intigriti/Immunefi)"
  - "Impact demonstrated with reproducible proof"
requires:
  - "Valid security finding with confirmed impact"
  - "Platform-specific report requirements understood"
  - "Evidence captured and sanitized via evidence-hygiene"
skip_if:
  - "Finding failed triage-validation gate"
  - "Finding is theoretical without proof"
  - "Platform is red-team engagement (use redteam-report-template)"
related_skills:
  triage-validation: "Must pass 7-question gate before writing report"
  evidence-hygiene: "All PoC artifacts must be sanitized before inclusion"
  bugcrowd-reporting: "Platform-specific overlay for Bugcrowd programs"

## GRAPH

### 1. SELECT_PLATFORM_TEMPLATE
type: decision
action: "Choose platform-specific report template based on target program"
run: |
  if "$TARGET_PROGRAM" == "hackerone":
    use hackerone-template
  elif "$TARGET_PROGRAM" == "bugcrowd":
    use bugcrowd-template
  elif "$TARGET_PROGRAM" == "intigriti":
    use intigriti-template
  else:
    use immunefi-template
pass: "Platform template selected" → 2. SET_TITLE
fail: "Unsupported platform" → 5. SKIP
note: "Template determines required sections and severity format"

### 2. SET_TITLE
 type: prepare
 action: "Create impact-first title following platform formula"
 run: |
   title = "[Bug Class] in [Endpoint/Feature] allows [attacker] to [impact] [scope]"
   # Platform-specific adjustments
   if "$PLATFORM" == "bugcrowd":
     title = "[IDOR] [One-line impact] in [endpoint]"
 pass: "Title created with exact impact" → 3. WRITE_SUMMARY
 fail: "Impact not proven" → 5. SKIP
 note: "Title is triager's first impression - make it specific"

### 3. WRITE_SUMMARY
 type: prepare
 action: "Write one-paragraph impact summary with required elements"
 run: |
   summary = "[Bug] at [endpoint] allows [access] to [data]. Confirmed using [test accounts]. [Quantified impact]."
   include: endpoint, method, parameter, data exposed, access level
 pass: "Summary complete with exact impact" → 4. ADD_DETAILS
 fail: "Impact unclear" → 5. SKIP
 note: "First paragraph triagers read - state exact impact"

### 4. ADD_DETAILS
 type: prepare
 action: "Add platform-specific report sections"
 run: |
   if "$PLATFORM" == "hackerone":
     add vulnerability-details, steps, impact, fix, supporting-materials
   elif "$PLATFORM" == "bugcrowd":
     add description, steps, proof, expected-vs-actual, severity-justification, remediation
   elif "$PLATFORM" == "intigriti":
     add description, steps, impact, remediation, attachments
   else:
     add summary, vulnerability-details, proof, impact, fix
 pass: "Platform sections added" → 5. INCLUDE_EVIDENCE
 fail: "Template incomplete" → 5. SKIP
 note: "Follow platform template exactly"

### 5. INCLUDE_EVIDENCE
 type: prepare
 action: "Add sanitized PoC and supporting materials"
 run: |
   evidence = "[Screenshot/HAR/video] after PII redaction via evidence-hygiene"
   include: exact HTTP request, exact response showing bug
   include: two test accounts demonstrating impact
 pass: "Evidence added and sanitized" → 6. CALCULATE_CVSS
 fail: "No proof of impact" → 7. NOT_VULNERABLE
 note: "Never paste raw cookies or PII - use evidence-hygiene first"

### 6. CALCULATE_CVSS
 type: decision
 action: "Calculate CVSS 3.1 score using quick reference guide"
 run: |
   use cvss-quick-scoring from skill content
   assign metrics based on finding characteristics
   compute final score
 pass: "CVSS score calculated" → 7. SET_SEVERITY
 fail: "CVSS calculation failed" → 7. NOT_VULNERABLE
 note: "Include full vector string for newer programs requiring CVSS 4.0"

### 7. SET_SEVERITY
 type: decision
 action: "Claim appropriate severity based on impact assessment"
 run: |
   assess using severity-self-assessment checklist
   align with platform default severity
   add severity-justification paragraph if platform rates lower
 pass: "Severity set and justified" → 8. FINAL_REVIEW
 fail: "Severity mismatch" → 7. NOT_VULNERABLE
 note: "Platform-specific severity mechanisms vary - follow related_skills"

### 8. FINAL_REVIEW
 type: decision
 action: "Run 60-second pre-submit checklist"
 run: |
   verify title formula compliance
   confirm impact-first writing
   check exact HTTP requests/responses included
   validate CVSS score present
   ensure report < 600 words
   confirm no "could potentially" language
 pass: "Checklist passed" → 9. SUBMIT_REPORT
 fail: "Checklist failed" → 7. NOT_VULNERABLE
 note: "One failure means rework, not submission"

### 9. SUBMIT_REPORT
 type: terminal
 action: "Submit report through platform API"
 run: |
   POST "$PLATFORM_API/submit"
   Authorization: "Bearer $SESSION_COOKIE"
   body: report content
 pass: "Report submitted successfully"
 fail: "Submission rejected" → 10. DOCUMENT_OUTCOME
 note: "Platform response logged for engagement records"

### 10. DOCUMENT_OUTCOME
 type: terminal
 action: "Record submission outcome for engagement tracking"
 run: |
   write to engagement log: timestamp, report_id, platform_response
 pass: "Outcome documented"
 fail: "Logging failed"
 note: "Used by bb-methodology for engagement completion"

## PAYLOADS

### TITLE FORMULA
"[Bug Class] in [Exact Endpoint/Feature] allows [attacker role] to [impact] [victim scope]"

### IMPACT-FIRST PARAGRAPH TEMPLATE
"[Bug] at [endpoint] allows [access] to [data]. Confirmed using [test accounts]. [Quantified impact]."

### HACKERONE SUMMARY TEMPLATE
"The `[endpoint]` endpoint does not verify [ownership]. An attacker can [action] by [method]. Confirmed with [accountA] accessing [accountB]'s [data]."

### BUGCROWD SEVERITY REQUEST
"CVSS 3.1 [score]: [vector] = [severity]. Platform default [default_severity] is insufficient because [business_impact]. Requesting [requested_severity]."

### CVISS QUICK REFERENCE
Use metrics from skill content CVSS table. Include full vector string.

## VALIDATION

Before writing report, confirm ALL three:
1. Finding passed triage-validation 7-question gate
2. Impact demonstrated with two distinct test accounts
3. All evidence sanitized via evidence-hygiene before inclusion

False negatives:
- Skipping severity justification when platform rates below CVSS
- Using "could potentially" language (triage-validation catch)
- Omitting exact HTTP request/response (triager cannot reproduce)
- Report > 600 words (triagers skip detailed reading)

## CHAINS

| From this skill | Chain to | Combined impact |
|---|---|---|
| Report writing completes | triage-validation | Full finding lifecycle closed |
| Evidence included | evidence-hygiene | PII-safe submission |
| Platform template used | bugcrowd-reporting | Proper VRT mapping |
| Severity justified | bb-methodology | Accurate engagement metrics |

## REFERENCES

sources: community, operator_experience
related: triage-validation, evidence-hygiene, bugcrowd-reporting, bb-methodology
manual: "Never use theoretical language - proof required"
