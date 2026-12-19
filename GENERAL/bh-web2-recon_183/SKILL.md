---
name: web2-recon
description: "Web2 recon pipeline — subdomain enumeration, live host discovery, URL crawling, JS analysis, directory fuzzing, continuous monitoring. Use when starting recon on any web2 target or asked about asset discovery."
sources: community, public_research
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "target is web2 application with unknown attack surface"
  - "need subdomain enumeration or asset discovery"
  - "starting new engagement on any web2 target"
requires:
  - "target domain or IP"
  - "network access to target"
  - "tools installed: subfinder, httpx, dnsx, nuclei, katana, waybackurls, gau, ffuf, gf, linkfinder, secretfinder"
  - "CHAOS_API_KEY configured for enhanced subdomain discovery"
skip_if:
  - "target is API-only with no HTML pages"
  - "target is single static marketing site with no dynamic content"
  - "target already fully enumerated within last 7 days"
  - "no network connectivity to target"
related_skills:
  hunt-subdomain: "for subdomain takeover validation on discovered assets"
  offensive-osint: "for deeper OSINT probes on discovered subdomains"
  security-arsenal: "for active vulnerability testing on discovered URLs"

## GRAPH

### 1. SETUP_PREP
type: setup
action: "Configure environment and verify required tools"
run: |
  # Set Chaos API key
  export CHAOS_API_KEY="${CHAOS_API_KEY:-your-key-here}"
  echo 'export CHAOS_API_KEY="${CHAOS_API_KEY}"' >> ~/.zshrc
  
  # Verify tools
  which subfinder httpx dnsx nuclei katana waybackurls gau ffuf gf linkfinder secretfinder
pass: "All tools present and configured" → 2. SUB_ENUM
fail: "Missing tools or config" → 6. NOT_VULNERABLE
note: "One-time setup; run before each engagement"

### 2. SUB_ENUM
type: enum
action: "Passive subdomain discovery"
run: |
  # Certificate transparency (no API key needed)
  curl -s "https://crt.sh/?q=%.${TARGET}&output=json" | jq -r '.[] | .name_value' | sed 's/\*\.//g' | sort -u > /tmp/subs.txt
  
  # Chaos API (requires key)
  curl -s "https://dns.projectdiscovery.io/dns/${TARGET}/subdomains" -H "Authorization: $CHAOS_API_KEY" | jq -r '.[]' >> /tmp/subs.txt
  
  # Additional passive sources
  subfinder -d ${TARGET} -silent | anew /tmp/subs.txt
  assetfinder --subs-only ${TARGET} | anew /tmp/subs.txt
pass: "Subdomains discovered" → 3. DNS_LIVE
fail: "No subdomains found" → 6. NOT_VULNERABLE
note: "Combine multiple sources for maximum coverage"

### 3. DNS_LIVE
type: probe
action: "Resolve subdomains to live hosts"
run: |
  cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect | tee /tmp/live.txt
pass: "Live hosts identified" → 4. URL_CRAWL
fail: "No live hosts resolved" → 6. NOT_VULNERABLE
note: "Filters out dead hosts before crawling"

### 4. URL_CRAWL
type: crawl
action: "Discover URLs and paths on live hosts"
run: |
  cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -jc -kf all -silent | anew /tmp/urls.txt
  echo ${TARGET} | waybackurls | anew /tmp/urls.txt
  gau ${TARGET} --subs | anew /tmp/urls.txt
pass: "URL list generated" → 5. NUCLEI_SCAN
fail: "No URLs discovered" → 6. NOT_VULNERABLE
note: "Historical URLs increase attack surface coverage"

### 5. NUCLEI_SCAN
type: scan
action: "Run vulnerability scan on discovered assets"
run: |
  nuclei -l /tmp/live.txt -t ~/nuclei-templates/ -severity critical,high,medium -o /tmp/nuclei.txt
pass: "Findings identified" → 7. WRITE_FINDING
fail: "No findings" → 7. WRITE_FINDING
note: "Even empty results are valuable for baseline"

### 6. NOT_VULNERABLE
type: report
severity: none
action: "No assets discovered; target appears dead or out of scope"

### 7. WRITE_FINDING
type: report
severity: Medium
title: "Web2 Recon — ${TARGET} — $(wc -l < /tmp/live.txt) live hosts, $(wc -l < /tmp/urls.txt) URLs, $(wc -l < /tmp/nuclei.txt) nuclei findings"
evidence:
  - "${RECON_DIR}/subdomains.txt"
  - "${RECON_DIR}/live-hosts.txt"
  - "${RECON_DIR}/urls.txt"
  - "${RECON_DIR}/nuclei.txt"
note: "Pipeline complete; assets ready for hunting in subsequent skills"

## PAYLOADS

### SETUP_PREP
```bash
export CHAOS_API_KEY="${CHAOS_API_KEY:-your-key-here}"
echo 'export CHAOS_API_KEY="${CHAOS_API_KEY}"' >> ~/.zshrc
which subfinder httpx dnsx nuclei katana waybackurls gau ffuf gf linkfinder secretfinder
```

### SUB_ENUM
```bash
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" | jq -r '.[] | .name_value' | sed 's/\*\.//g' | sort -u > /tmp/subs.txt
curl -s "https://dns.projectdiscovery.io/dns/${TARGET}/subdomains" -H "Authorization: $CHAOS_API_KEY" | jq -r '.[]' >> /tmp/subs.txt
subfinder -d ${TARGET} -silent | anew /tmp/subs.txt
assetfinder --subs-only ${TARGET} | anew /tmp/subs.txt
```

### DNS_LIVE
```bash
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect | tee /tmp/live.txt
```

### URL_CRAWL
```bash
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -jc -kf all -silent | anew /tmp/urls.txt
echo ${TARGET} | waybackurls | anew /tmp/urls.txt
gau ${TARGET} --subs | anew /tmp/urls.txt
```

### NUCLEI_SCAN
```bash
nuclei -l /tmp/live.txt -t ~/nuclei-templates/ -severity critical,high,medium -o /tmp/nuclei.txt
```

### WRITE_FINDING
```bash
TARGET="target.com"
RECON_DIR="recon/${TARGET}
mkdir -p $RECON_DIR
/tmp/subs.txt         → $RECON_DIR/subdomains.txt
/tmp/live.txt         → $RECON_DIR/live-hosts.txt
/tmp/urls.txt         → $RECON_DIR/urls.txt
/tmp/nuclei.txt       → $RECON_DIR/nuclei.txt
```

## VALIDATION

Before reporting, confirm ALL three:
1. All required tools are installed and the CHAOS_API_KEY is set (or the tool fallback works)
2. At least one live host was discovered and processed through the full pipeline
3. Output files are created in the recon directory and contain expected content (non-empty lists where appropriate)

False positives:
- Empty asset lists do not constitute a finding; they indicate target is dead or out of scope
- Missing tools should result in SKIP, not a failed pipeline

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Web2 recon discovers subdomains | hunt-subdomain | Validate for takeover/cname hijacking |
| Web2 recon discovers interesting URLs | offensive-osint | Run OSINT probes on high-value endpoints |
| Web2 recon yields nuclei findings | security-arsenal | Apply active exploits to vulnerable assets |
| Web2 recon discovers admin paths | hunt-auth-bypass | Test authentication on privileged endpoints |
| Web2 recon discovers API endpoints | hunt-api-misconfig | Test for insecure direct object references |

## REFERENCES

- Original skill documentation: `.claude/skills/bh-web2-recon/SKILL.md` (historical)
- ProjectDiscovery tools documentation: https://github.com/projectdiscovery
- Nuclei templates repository: https://github.com/projectdiscovery/nuclei-templates
- Subdomain enumeration best practices: https://owasp.org/www-project-subdomain-enumeration/