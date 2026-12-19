---
name: recon-scope-triage
description: Triage ASM/recon output for ownership before testing — separate the target's real assets from namespace-collision noise. Automated recon keyword-matches on the brand name, so for any target whose name is a common/dictionary word, the output is dominated by assets belonging to UNRELATED same-named companies (repos, cloud buckets, mobile apps, breach corpora, typosquats). Built from an authorized engagement where an ASM report's "Criticals" were overwhelmingly false positives and the combo/repos/mobile/bucket lists were polluted with unrelated same-named orgs. Use at the START of any engagement, immediately on receiving any ASM/recon/OSINT dataset, BEFORE testing anything.
sources: authorized-engagement
report_count: 1
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "target brand is common/dictionary word (apex, summit, vertex, nova, core, orbit, pulse, unity)"
  - "ASM report, recon export, breach combo, repo list, bucket list, or mobile-app list received"
  - "Critical count implausibly high (hundreds) for org size"
  - "Asset ownership asserted but not proven by scanner"
requires:
  - "canonical owned-domain set (SOW domain + verified subdomains + tenant brand)"
  - "ASM/recon/OSINT dataset to process"
  - "ownership verification criteria per asset class"
skip_if:
  - "target is API-only (no HTML assets to triage)"
  - "all assets already verified owned and confirmed legitimate"
  - "engagement scope explicitly excludes ownership triage"
related_skills:
  triage-validation: "Ownership triage precedes finding validity triage"
  redteam-mindset: "Defines which surfaces are owned for aggressive testing"
  hunt-spa-api: "Next step after API host passes ownership triage"
  offensive-osint: "Feeds ownership anchors into this triage"

## GRAPH

### 1. RECEIVE_DATA
 type: start
 action: "Receive ASM/recon/OSINT dataset"
 run: |
   # Load dataset, identify target brand, canonical domain set
   # Extract asset lists: repos, buckets, apps, combos, urls
   # Flag high Critical count as noise indicator
 pass: "Dataset loaded, target brand identified" → 2. CHECK_BRAND_PATTERN
 fail: "No dataset or cannot parse" → 5. NOT_VULNERABLE
 note: "Always run at engagement start before any testing"

### 2. CHECK_BRAND_PATTERN
 type: detect
 action: "Verify target brand is common word requiring triage"
 run: |
   # Check if brand matches dictionary/common terms
   # If NOT common word → skip triage, test directly
   # If common word → proceed to ownership verification
 pass: "Brand is common word → continue ownership triage" → 3. VERIFY_OWNERSHIP
 fail: "Brand is unique term → skip to testing" → 5. NOT_VULNERABLE
 note: "Dictionary-word brands generate 90%+ false-positive noise"

### 3. VERIFY_OWNERSHIP
 type: probe
 action: "Verify ownership for each asset class using criteria"
 run: |
   # GitHub: check repo owner, commit emails, code references
   # Buckets: verify content matches target domain patterns
   # Apps: check publisher, package reverse-DNS, API calls
   # Combos: exact domain match only (@target.com)
   # Typosquats: defensive only, mark skip
   # Soft-404s: run junk-path control for each finding
 pass: "All assets verified owned OR clearly not owned" → 4. BUILD_FILTERED_LIST
 fail: "Ownership ambiguous on critical asset" → 5. NOT_VULNERABLE
 note: "Guilty-until-proven: only concrete signals count as owned"

### 4. BUILD_FILTERED_LIST
 type: process
 action: "Create owned-assets list and quarantine collisions"
 run: |
   # Write owned_assets.txt with verified targets
   # Write quarantined_<source>.txt for collisions
   # Calculate delta: original Critical count → verified count
 pass: "Filtered list built, collisions quarantined" → 6. REPORT_FINDINGS
 fail: "No owned assets found" → 5. NOT_VULNERABLE
 note: "Auditable quarantine shows what was discarded"

### 5. NOT_VULNERABLE
 type: report
 severity: none
 action: "No actionable targets found after triage"
 run: |
   # Document triage results, delta, meta-finding
   # Recommend proceeding with other skills if owned assets exist
   # Log false-positive rate for program improvement
 pass: "Triage complete, findings documented" → END
 fail: "Unexpected error in triage" → END
 note: "Terminal node - triage ends here"

### 6. REPORT_FINDINGS
 type: report
 severity: Medium
 title: "Scope Triage: {original_criticals} → {verified_criticals} after ownership filter"
 evidence:
  - "quarantined_<source>.txt files showing discarded collisions"
  - "owned_assets.txt with verification notes"
  - "soft-404 verification logs for each critical finding"
  - "meta-finding: false-positive rate = {percentage}%"
 note: "Severity rises to High if critical asset was missed or third party attacked"

## VALIDATION

Before reporting, confirm ALL three:
1. Every asset in owned_assets.txt has concrete ownership proof (repo owner matches org, bucket content references target domains, app publisher is org)
2. All collisions were quarantined with clear reason (different org, generic content, typosquat, soft-404)
3. Soft-404 control was run on EVERY original critical finding and documented (junk path matches body/size)

False positives prevented:
- Third-party repos/apps with same name
- Cloud buckets from unrelated organizations
- Breach emails from different domains containing brand word
- Defensive typosquats and brand-protection findings
- Soft-404 catch-alls mistaken for exposures

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Scope triage reveals 90% false positives | triage-validation | Prevents wasted testing on collisions |
| Owned API host identified after triage | hunt-spa-api | Enables targeted API testing |
| Meta-finding: ASM tool low confidence | redteam-mindset | Shifts to manual discovery tradecraft |
| Ownership anchors extracted | offensive-osint | Feeds OSINT verification loop |

## REFERENCES

- ASM ownership verification criteria per asset class
- Soft-404 detection methodology (junk-path control)
- Ownership-guilty-until-proven principle
- Dictionary-word brand collision statistics
- Quarantine audit requirements
- Triage delta reporting format
