---
name: redteam-report-template
description: Client-facing red-team deliverable format — codifies 6-section finding structure for external enterprise engagements. Built from authorized engagement where 14 findings packaged into MD+DOCX with embedded evidence. Use when generating final client report, not bug-bounty submissions.
sources: authorized-engagement-deliverable, enterprise-redteam-report-conventions
report_count: 1
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "findings validated through triage-validation skill with complete PoCs"
  - "external red-team engagement with signed SOW"
  - "client requires DOCX/PDF deliverable with embedded screenshots"
requires:
  - "target findings have reproducible steps and evidence"
  - "engagement context includes scope, timeline, team details"
  - "evidence organized per evidence-hygiene discipline"
skip_if:
  - "bug-bounty platform submission (use report-writing instead)"
  - "internal team writeup or quick memo"
  - "no embedded evidence capability"
related_skills:
  triage-validation: "Validates findings before template application"
  evidence-hygiene: "Provides organized screenshot/evidence folder"
  redteam-mindset: "Ensures findings have impact-first framing"
  mid-engagement-ir-detection: "Provides client capability observations"

## GRAPH

### 1. VALIDATE_INPUT
 type: prerequisite
 action: "Confirm findings meet 7-question triage gate"
 run: |
   # Verify each finding has:
   # - Subject statement, Observations, Description, Impact, Recommendation, PoC
   # - Screenshot or HTTP evidence
   # - Proper severity/status classification
 pass: "ALL findings pass triage-validation" → 2. SELECT_TEMPLATE
 fail: "Findings incomplete → abort report generation" → TERMINATE
 note: "Template requires pre-validated findings with complete PoCs"

### 2. SELECT_TEMPLATE
 type: configure
 action: "Choose report structure based on engagement type"
 run: |
   if [ "$ENGAGEMENT_TYPE" == "external" ]; then
     cp templates/enterprise_redteam.md REPORT.md
   else
     echo "Invalid engagement type for this template" >&2
     exit 1
   fi
 pass: "Enterprise template selected" → 3. POPULATE_FINDINGS
 fail: "Wrong engagement type" → TERMINATE
 note: "Only external red-team engagements use this template"

### 3. POPULATE_FINDINGS
 type: generate
 action: "Fill 6-section format for each finding"
 run: |
   # For each finding F## in triage-validated list:
   # - Fill F##: Title
   # - Severity, Status, CVSS, Affected Asset
   # - Subject (1 line)
   # - Observations (bulleted facts)
   # - Description (2-4 paragraphs)
   # - Impact (business outcome + technical detail)
   # - Recommendation (specific, actionable)
   # - PoC (numbered steps with curl requests)
   # - Add screenshot reference: ![F##_desc](screenshots/F##_desc.png)
 pass: "All findings populated with 6 sections" → 4. ADD_DOCUMENTATION
 fail: "Template field missing" → 5. SKIP_FINDING
 note: "Template enforces consistent client-facing structure"

### 4. ADD_DOCUMENTATION
 type: augment
 action: "Add engagement context and risk summary"
 run: |
   # Insert:
   # - Executive Summary (1 page)
   # - Engagement Details (scope, methodology, timeline)
   # - Risk Summary Table (F# | Title | Severity | Status)
   # - Attack Surface Appendix
   # - IoCs (source IPs, user-agents, test accounts)
   # - Cleanup Statement
 pass: "Documentation sections added" → 5. GENERATE_OUTPUT
 fail: "Missing required section fields" → TERMINATE
 note: "Template includes mandatory deliverable sections"

### 5. GENERATE_OUTPUT
 type: transform
 action: "Convert MD to DOCX with embedded evidence"
 run: |
   pandoc REPORT_FINAL.md \
     -o REPORT_FINAL.docx \
     --resource-path=screenshots/ \
     --reference-doc=~/.claude/skills/redteam-report-template/templates/reference.docx \
     --toc \
     --highlight-style=tango
   # Verify image count matches MD references
   python3 -c "
   from docx import Document
   d = Document('REPORT_FINAL.docx')
   imgs = [r for r in d.part.rels.values() if 'image' in r.target_ref]
   print(f'Embedded: {len(imgs)}')
   "
 pass: "DOCX generated with embedded evidence" → 6. DELIVER_REPORT
 fail: "Pandoc conversion failed" → TERMINATE
 note: "Template requires DOCX output with embedded screenshots"

### 6. DELIVER_REPORT
 type: report
 severity: none
 action: "Final client deliverable packaging"
 run: |
   # Create zip package:
   # - REPORT_FINAL.docx
   # - screenshots/
   # - engagement_log/
   # - README_delivery.md
   # Generate checksum
   sha256sum REPORT_FINAL.docx > CHECKSUM
 pass: "Client deliverable ready" → WRITE_FINDING
 fail: "Packaging failed" → TERMINATE
 note: "Template produces complete deliverable package"

### 7. WRITE_FINDING
 type: record
 severity: none
 action: "Document template usage in engagement log"
 run: |
   echo "$(date): redteam-report-template applied to $ENGAGEMENT_ID" >> engagement_log/template_usage.log
   # Record decisions made during template application
 pass: "Template usage logged" → NOT_VULNERABLE
 fail: "Logging failed" → NOT_VULNERABLE
 note: "Tracks template adoption across engagements"

### 8. NOT_VULNERABLE
 type: report
 severity: none
 action: "Template application complete, no vulnerability finding"
 run: |
   echo "Template application successful - no new finding to report"
 pass: "Template workflow completed" → END
 fail: "Workflow error" → END
 note: "Terminates successful template execution"

## PAYLOADS

The template provides:
- 6-section finding structure (Subject/Observations/Description/Impact/Recommendation/PoC)
- Severity discipline table (Critical/High/Medium/Low/Informational with business definitions)
- Status field options (Confirmed/Patched mid-engagement/etc.)
- DOCX generation pipeline with pandoc commands
- Screenshot filename convention (F<NN>_<desc>.png)
- Writing tone guidelines per section
- Document-level structure (Executive Summary → Findings → Attack Surface → IoCs → Cleanup)
- Quality checklist (6 questions before delivery)

## VALIDATION

Before applying template, answer ALL three:
1. Are findings pre-validated through triage-validation with complete PoCs and evidence?
2. Is this an external red-team engagement (not bug-bounty) requiring DOCX/PDF deliverable?
3. Is all evidence organized per evidence-hygiene discipline with timestamped screenshots?

False applications:
- Bug-bounty submissions (wrong audience format)
- Internal team reports (different deliverable requirements)
- Findings without reproducible PoCs (template requires evidence)
- Missing screenshot references (template expects embedded images)

## CHAINS

| From this skill | Chain to | Combined impact |
|---|---|---|
| triage-validated findings | redteam-report-template | Deliverable contains only confirmed findings |
| evidence-hygiene organized screenshots | redteam-report-template | Embedded images match MD references |
| redteam-mindset applied findings | redteam-report-template | Impact statements are business-focused |
| mid-engagement-ir-detection events | redteam-report-template | Client capability observations included |
| redteam-report-template output | report-writing | Different context, different deliverable format |

## REFERENCES

triage-validation, evidence-hygiene, redteam-mindset, mid-engagement-ir-detection, report-writing, bugcrowd-reporting