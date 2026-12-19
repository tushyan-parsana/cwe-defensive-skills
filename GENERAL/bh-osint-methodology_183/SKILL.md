---
name: osint-methodology
description: "OSINT methodology for external red-team operations. 5-stage pipeline (seed discovery → asset expansion → enrichment → exposure analysis → reporting) covering 29 asset types, severity rubric (CRITICAL/HIGH/MEDIUM/LOW/INFO), confidence workflows, identity fabric mapping, API discovery, JavaScript analysis, mobile/cloud attack surface, breach×identity correlation, detection-aware probing, vulnerability prioritization. Use for authorized external reconnaissance, attack surface mapping, threat investigation, crypto tracing, or attribution."
sources: community, public_research
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "external reconnaissance need"
- "attack surface mapping engagement"
- "threat actor investigation"
- "crypto/trace/forensics requirement"
- "authorized target scope confirmed"

requires:
  - "target authorization (red-team rules, bug bounty in-scope, ASM contract)"
- "legal clearance for data collection"
- "network access for active probes (within agreed limits)"

skip_if:
  - "target is internal/owned network without explicit permission"
- "engagement is purely defensive/blue-team"
- "no authorization provided and target ownership unclear"
- "target is out-of-scope third party"

related_skills:
  hunt-subdomain: "Subdomain discovery feeds Stage 2"
  hunt-cloud-misconfig: "Cloud bucket findings feed Stage 4"
  bb-methodology: "Bug bounty pivot mode"
  offensive-osint: "Companion for detailed probes"

## GRAPH

### 1. SEED_DISCOVERY
type: probe
action: "Establish target ground truth"
run: |
  whois $TARGET
  dig +short $TARGET any
  curl -s "https://crt.sh/?q=%.$TARGET&output=json" | jq -r '.[].name_value' | sort -u
pass: "WHOIS, DNS, CT data retrieved" → 2. ASSET_EXPANSION
fail: "Network unreachable" → 5. NOT_VULNERABLE
note: "Stage 1: passive only; no active probes"

### 2. ASSET_EXPANSION
type: detect
action: "Discover all target-owned assets"
run: |
  subfinder -d $TARGET -o /tmp/subdomains.txt
  assetfinder --subs-only $TARGET | sort -u > /tmp/assets.txt
  dnstwist $TARGET > /tmp/typos.txt
  jq -r '.[].name_value' crt.sh?output=json | grep -E "\\.($TARGET|www\\.$TARGET)" > /tmp/wildcards.txt
pass: "≥10 unique assets discovered" → 3. ENRICHMENT
fail: "No new assets found" → 5. NOT_VULNERABLE
note: "Passive sources first; add permutations later"

### 3. ENRICHMENT
type: probe
action: "Add depth to each discovered asset"
run: |
  httpx -l /tmp/subdomains.txt -status -title -tech -cdn -location -timeout 5s -threads 20
  nmap -iL /tmp/ips.txt --top-ports 100 -p 80,443,22,3389 -T4 -oN /tmp/ports.txt
  curl -s "https://shodan.io/search?query=domain:$TARGET" | jq '.matches[].ip_str' > /tmp/shodan_ips.txt
pass: "≥50% assets alive and categorized" → 4. EXPOSURE_ANALYSIS
fail: "<30% assets alive" → 5. NOT_VULNERABLE
note: "Crawl only alive hosts; respect rate limits"

### 4. EXPOSURE_ANALYSIS
type: detect
action: "Identify misconfigurations, secrets, vulnerabilities"
run: |
  nuclei -t /opt/nuclei-templates/all-templates -l /tmp/live.txt -o /tmp/nuclei.txt -rl 50
  grep -Eo "[a-zA-Z0-9]{20,}=|secret|api[_-]?key|password" -R . -o /tmp/secrets.txt
  curl -s "https://api.github.com/search/code?q=repo:$TARGET+filename:.env" | jq '.items[].html_url' > /tmp/github_env.txt
pass: "≥1 finding identified" → 5. WRITE_FINDING
fail: "No findings in Nuclei/secrets/GitHub" → 5. NOT_VULNERABLE
note: "Run breach lookup on emails before this stage"

### 5. WRITE_FINDING
type: report
action: "Document finding with evidence"
run: |
  echo "Finding:" > /tmp/finding_$RUN_ID.json
  echo "  id: $(uuidgen)" >> /tmp/finding_$RUN_ID.json
  echo "  asset_key: $ASSET_KEY" >> /tmp/finding_$RUN_ID.json
  echo "  category: $CATEGORY" >> /tmp/finding_$RUN_ID.json
  echo "  severity: $SEVERITY" >> /tmp/finding_$RUN_ID.json
  echo "  confidence: $CONFIDENCE" >> /tmp/finding_$RUN_ID.json
  echo "  title: $TITLE" >> /tmp/finding_$RUN_ID.json
  echo "  description: $DESC" >> /tmp/finding_$RUN_ID.json
  echo "  evidence:" >> /tmp/finding_$RUN_ID.json
  echo "    url: $EVIDENCE_URL" >> /tmp/finding_$RUN_ID.json
  echo "    timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> /tmp/finding_$RUN_ID.json
  echo "    sha256: $(sha256sum $EVIDENCE_FILE | cut -d' ' -f1)" >> /tmp/finding_$RUN_ID.json
  echo "  references: []" >> /tmp/finding_$RUN_ID.json
  echo "  remediation: $REMEDIATION" >> /tmp/finding_$RUN_ID.json
pass: "Finding documented in JSONL format" → 6. DONE
fail: "Evidence missing" → 5. NOT_VULNERABLE
note: "Terminal node: finding written to evidence store"

### 6. DONE
type: terminal
action: "Complete engagement"
run: |
  echo "Engagement $RUN_ID completed. Findings: $(cat /tmp/findings_$RUN_ID.jsonl | wc -l)" >> /var/log/osint_runs.log
pass: "Run logged" → END
fail: "Log write failed" → END
note: "Final node; no outgoing edges"

## PAYLOADS

```json
{
  "id": "<stable hash or UUID>",
  "asset_key": "<typed key e.g. sub:api.example.com>",
  "category": "<e.g. SECRET_LEAK, OPEN_GRAPHQL_API, SSO_EXPOSURE>",
  "severity": "<critical|high|medium|low|info>",
  "confidence": "<confirmed|firm|tentative>",
  "title": "<one-line summary>",
  "description": "<2-5 sentences>",
  "evidence": {
    "url": "<where found>",
    "timestamp": "<UTC ISO8601>",
    "sha256": "<hash of artifact>",
    "raw": "<truncated to 2 KiB>"
  },
  "references": ["<CVE-ID, advisory URL>"],
  "remediation": "<action owner can take>"
}
```

## VALIDATION

Before reporting, confirm ALL three:
1. The asset actually exists and is reachable from the internet (or within scope)
2. The finding is reproducible by the same technique used to discover it
3. Evidence is captured with timestamp, hash, and source attribution

False positives:
- Public read-only pages without sensitive actions (INFO severity only)
- Assets outside documented scope (skip and document)
- Header-absence alone without exploitable impact (not a finding)

## CHAINS

| Finding | Chain to | Combined impact |
|---|---|---|
| Open GraphQL API on prod | hunt-graphql | Full schema enables targeted attacks |
| Leaked AWS key | hunt-cloud | Cloud pivot and resource discovery |
| Subdomain takeover | hunt-subdomain | Trusted domain phishing |
| SSO tenant exposed | bb-methodology | Force victim to authorize attacker app |
| Mobile app debuggable | hunt-mobile | RCE on client-side |

## REFERENCES

- OSINT Community Best Practices (2023)
- NIST SP 800-115 Technical Guide to Information Security Testing
- MITRE ATT&CK Enterprise (external-recon techniques)
- CISA KEV Catalog (active exploits)
- EPSS Framework documentation
- Hudson Rock Cavalier breach corpus methodology
- HackerOne Bug Bounty Playbook

---
