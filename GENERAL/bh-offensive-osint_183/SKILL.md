---
name: offensive-osint
description: "Operational arsenal for authorized external red-team and bug-bounty recon. Concrete probes, wordlists, regexes, dorks, curl one-liners for: subdomain enum, GraphQL/Swagger/REST discovery, identity fabric (Entra/Okta/ADFS/Google/SAML/M365 deep — Teams/SharePoint/OneDrive), cloud bucket enum (S3/GCS/Azure), CDN/WAF bypass, origin discovery, vendor fingerprinting (Citrix/F5/Pulse/Fortinet/PaloAlto/Cisco/VMware), CI/CD exposure, 48-pattern secret-scan catalog (AWS/GCP/GitHub/Stripe/Slack/Anthropic/OpenAI/Atlassian/DataDog/npm/PyPI), Postman workspaces, breach correlation (HudsonRock/HIBP/DeHashed/IntelX), TLS/JA3 audit, certificate transparency, JS endpoint extraction, package registry leaks, mobile/APK recon, sat imagery, sector-specific recon (healthcare DICOM, finance SWIFT, ICS/SCADA Modbus/BACnet). Detail content in 15 modular reference files, loaded on demand. Use for any authorized recon: scoping, asset discovery, attack-path mapping, secret triage, severity scoring."
sources: hackerone_public, community, public_research
version: 3.0.0
format: roadmap-v1
triggers:
  - external recon
  - external red team
  - red team external
  - attack surface management
  - ASM
  - bug bounty recon
  - bug bounty
  - reconnaissance
  - footprinting
  - asset discovery
  - swagger discovery
  - openapi discovery
  - graphql introspection
  - graphql discovery
  - subdomain enumeration
  - subdomain takeover
  - cloud bucket enumeration
  - bucket enum
  - S3 enum
  - GCS enum
  - Azure blob enum
  - identity fabric
  - SSO discovery
  - IdP fingerprinting
  - tenant fingerprinting
  - okta enum
  - entra enum
  - azure AD enum
  - ADFS enum
  - SAML metadata
  - mobile recon
  - APK analysis
  - mobile attack surface
  - secret scanning
  - secret leak
  - leaked credential
  - github dorking
  - google dorking
  - bing dorking
  - DDG dorking
  - postman workspace
  - stack exchange OSINT
  - breach lookup
  - have I been pwned
  - HudsonRock cavalier
  - infostealer
  - dehashed
  - intelx
  - shodan recon
  - censys recon
  - certificate transparency
  - crt.sh
  - JARM
  - favicon mmh3
  - JS endpoint extraction
  - sourcemap leak
  - copy paste probes
  - curl one-liner
  - email security analysis
  - SPF DMARC DKIM
  - origin discovery
  - CDN bypass
  - WAF bypass
  - vendor product fingerprints
  - Citrix Netscaler
  - F5 BIG-IP
  - Pulse Secure
  - FortiGate
  - PaloAlto GlobalProtect
  - Cisco AnyConnect
  - VMware vCenter
  - cloud native fingerprint
  - Lambda function URL
  - Cloud Run
  - kubernetes exposure
  - kubelet
  - etcd
  - CI CD exposure
  - Jenkins recon
  - GitLab self-hosted
  - GitHub Actions secrets
  - documentation leak
  - Notion public
  - Confluence anonymous
  - Trello board
  - WHOIS RDAP
  - DNS record catalog
  - Wayback CDX
  - LinkedIn enumeration
  - job posting tech stack
  - Slack workspace discovery
  - Discord server discovery
  - npm token leak
  - PyPI token leak
  - Docker Hub leak
  - sat imagery physical recon
  - TLS deep audit
  - JA3 JA4
  - reverse DNS sweep
  - IPv6 enumeration
  - CVE prioritization
  - EPSS scoring
  - CISA KEV
  - vulnerability prioritization
  - tooling install
  - sector specific recon
  - healthcare DICOM
  - finance SWIFT
  - ICS SCADA
  - Modbus
  - BACnet
  - post discovery workflow
  - JWT triage
  - AWS key triage
  - GraphQL field suggestion
  - Anthropic API key
  - OpenAI API key
  - Microsoft 365 deep
  - Teams federation
  - SharePoint enum
  - OneDrive enum
  - hackerone reference
  - h1 hacktivity
  - disclosed reports
  - community bug reports
  - prior disclosures
  - bug bounty reference
---

## PRECONDITIONS

signals:
  - "external recon triggers (bug bounty, red team, ASM)"
  - "target has internet-facing web presence"
  - "scope includes external asset discovery"
  - "reconnaissance phase initiated"
requires:
  - "operator has written authorization for external reconnaissance"
  - "target assets are in scope and legally permissible to assess"
  - "use only passive techniques unless explicitly authorized for active probes"
skip_if:
  - "target is internal-only or air-gapped"
  - "no authorization for external reconnaissance"
  - "target is purely API-only with no HTML endpoints for typical OSINT findings"
related_skills:
  web2-recon: "Provides the execution pipeline for the probe paths and wordlists defined here"
  osint-methodology: "Provides the planning framework and 5-stage pipeline for this arsenal"
  hunt-subdomain: "When stale CNAMEs are discovered during subdomain enumeration"
  hunt-cloud-misconfig: "When listable buckets or exposed endpoints are found"
  m365-entra-attack: "When Entra/Okta fingerprinting reveals exploitable configurations"
  okta-attack: "When Okta enumeration uncovers vulnerable SSO setups"

## GRAPH

### 1. INITIATE_RECON
type: probe
action: "Initialize external reconnaissance based on target scope"
run: |
  # Load relevant reference modules per task
  # Verify authorization per §1
  # Confirm target has internet-facing assets
pass: "Scope verified and authorization confirmed" → 2. DISCOVER_ASSETS
fail: "Authorization missing or scope invalid" → 5. NOT_VULNERABLE
note: "Always verify legal posture before any active probe"

### 2. DISCOVER_ASSETS
type: probe
action: "Discover external assets: subdomains, cloud buckets, identity endpoints"
run: |
  # Subdomain enumeration via references/recon-stack.md
  # Cloud bucket discovery via references/probes-and-wordlists.md
  # Identity fabric fingerprinting via references/identity-fabric.md
  # Passive sources: DNS records, WHOIS, certificate transparency
pass: "Assets identified and classified" → 3. PROBE_ENDPOINTS
fail: "No assets discovered" → 5. NOT_VULNERABLE
note: "Confidence levels: TENTATIVE for indirect evidence, FIRM for direct observation"

### 3. PROBE_ENDPOINTS
type: probe
action: "Probe discovered endpoints for vulnerabilities and secrets"
run: |
  # Swagger/OpenAPI discovery via references/probes-and-wordlists.md
  # GraphQL introspection via references/identity-fabric.md
  # Secret scanning via references/secret-patterns.md
  # Vendor fingerprinting via references/probes-and-wordlists.md
pass: "Endpoints classified and potential findings identified" → 4. VALIDATE_FINDINGS
fail: "All endpoints protected or no findings" → 5. NOT_VULNERABLE
note: "Use endpoint interest score rubric (§20) to prioritize"

### 4. VALIDATE_FINDINGS
type: detect
action: "Validate findings against false positive criteria"
run: |
  # Confirm asset ownership per §21
  # Verify secret validity via read-only validators (§23)
  # Check for legitimate functionality vs. misconfiguration
pass: "Finding confirmed as legitimate vulnerability" → 6. WRITE_FINDING
fail: "Finding is false positive or benign" → 5. NOT_VULNERABLE
note: "Three validation questions must be answered affirmatively"

### 5. NOT_VULNERABLE
type: report
severity: none
action: "No actionable vulnerabilities found. Document and move on."

### 6. WRITE_FINDING
type: report
severity: Medium
title: "OSINT Finding — {category} on {asset}"
evidence:
  - "discovery evidence (DNS record, certificate, etc.)"
  - "probe output or endpoint response"
  - "validation confirmation (ownership proof, secret verification)"
note: "Severity determined by endpoint interest score and attack-path potential"

## PAYLOADS

- Probe commands: curl one-liners for headers, directory listing, endpoint testing (references/probes-and-wordlists.md)
- Wordlists: subdomain brute force lists, cloud bucket naming patterns (references/probes-and-wordlists.md)
- Secret regexes: 48 patterns for AWS, GCP, GitHub, etc. (references/secret-patterns.md)
- Dorks: Google/Bing/DDG search templates (references/dork-corpus.md)
- Identity endpoints: Entra/Okta/ADFS discovery URLs (references/identity-fabric.md)
- Validation scripts: read-only secret validators (references/secret-validators.md)
- Attack-path templates: pre-defined hint patterns (references/helpers-and-automation.md)

## VALIDATION

Before reporting any finding, confirm ALL three:
1. The discovered asset actually belongs to the target organization (domain ownership, certificate CN, reverse DNS, or documented ownership proof).
2. The identified secret or vulnerability is valid and exploitable (can be verified via read-only validation or proof-of-concept without consuming quota/limiting impact).
3. The finding is not a benign configuration or false positive (distinguish between legitimate functionality and actual security issue per the skill's do-not guidelines).

False positives:
- Public read-only endpoints lacking sensitive functionality
- Legitimate vendor services intentionally exposed
- Assets belonging to a different organization with similar naming

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Subdomain takeover candidate discovered | hunt-subdomain | Takeover to phishing/content injection |
| Listable cloud bucket found | hunt-cloud-misconfig | Data exposure and further exploitation |
| Entra tenant misconfiguration identified | m365-entra-attack | Privilege escalation in M365 environment |
| Okta SSO weak config found | okta-attack | Account takeover and lateral movement |
| Secret key discovered in JS | post-exploitation workflow | Direct credential compromise |

## REFERENCES

| File | Coverage | Trigger phrases |
|---|---|---|
| `probes-and-wordlists.md` | API/Swagger/GraphQL paths, cloud-bucket arsenal, JS guess-paths, vendor & cloud-native fingerprints, K8s/CI-CD exposure, doc/wiki leaks, WHOIS/RDAP, DNS catalog, Wayback CDX, copy-paste curl probes, email security analysis, origin/CDN bypass | swagger discovery, graphql introspection, subdomain takeover, cloud bucket enum, S3/GCS/Azure enum, kubernetes exposure, CI CD exposure, vendor fingerprint, WHOIS RDAP, Wayback CDX, copy paste probes, curl one-liner |
| `identity-fabric.md` | Concrete endpoints for Entra/Okta/ADFS/Google/SAML, M365 deep (Teams federation, SharePoint, OneDrive), GraphQL field-suggestion enumeration, user-enum patterns | identity fabric, SSO discovery, IdP fingerprinting, okta enum, entra enum, azure AD enum, ADFS enum, SAML metadata, Microsoft 365 deep, Teams federation, SharePoint enum, OneDrive enum, graphql field suggestion |
| `secret-patterns.md` | 48-pattern secret-regex catalog (AWS, GCP, GitHub PATs, Stripe, Slack, JWT, private keys, Anthropic/OpenAI/HuggingFace, Cloudflare, DigitalOcean, npm, PyPI, Docker Hub, Atlassian, DataDog, Sentry, ngrok) with severity & FP notes | secret scanning, secret leak, leaked credential, JWT triage, AWS key triage, Anthropic API key, OpenAI API key |
| `secret-validators.md` | 9 read-only secret validators + post-discovery enumeration workflows for AWS/GitHub/Slack/Postman/JWT/Anthropic/OpenAI/npm/Atlassian/DataDog | secret validation, post discovery workflow, AWS key triage, JWT triage |
| `dork-corpus.md` | 80+ Google/Bing/DDG dork templates across 9 categories + 13 GitHub code-search dorks tailored for targets | google dorking, bing dorking, github dorking, dork corpus |
| `recon-stack.md` | Subdomain-source stack (passive & active), infrastructure & attack-surface OSINT (Shodan/Censys/crt.sh/JARM/favicon mmh3), TLS deep audit, reverse DNS, IPv6 enumeration | subdomain enumeration, certificate transparency, crt.sh, shodan recon, censys recon, JARM, favicon mmh3, TLS deep audit, JA3 JA4, reverse DNS sweep, IPv6 enumeration |
| `breach-and-credentials.md` | Breach & leak data sources (HudsonRock, HIBP, DeHashed, IntelX, infostealer logs), email-pattern inference, email-harvest source stack | breach lookup, have I been pwned, HudsonRock cavalier, infostealer, dehashed, intelx, email harvest |
| `people-osint.md` | Search engines, username & email investigation, people search, phone OSINT, social media, public records & company info | username investigation, people search, phone OSINT, social media OSINT, public records |
| `saas-public-surfaces.md` | Postman public workspace search (verified endpoint), Stack Exchange OSINT sweep, public SaaS dork stack (Notion, Confluence, Trello) | postman workspace, stack exchange OSINT, Notion public, Confluence anonymous, Trello board |
| `specialized-osint.md` | Threat intel & IOCs, cryptocurrency OSINT, media intelligence, geospatial intelligence, regional search engines, Telegram & messaging intelligence | threat intel, IOCs, cryptocurrency OSINT, media intelligence, geospatial OSINT, regional search, Telegram intelligence |
| `recon-techniques.md` | LinkedIn employee enumeration, job-posting tech-stack analysis, Slack/Discord/Telegram workspace discovery, package-registry leak hunting (npm/PyPI/Docker Hub/Quay/GHCR), sat imagery for physical recon | LinkedIn enumeration, job posting tech stack, Slack workspace discovery, Discord server discovery, npm token leak, PyPI token leak, Docker Hub leak, sat imagery physical recon |
| `severity-matrix.md` | 80+ worked examples mapping observed conditions → finding severity (CRITICAL/HIGH/MEDIUM/LOW/INFO) | severity decision, finding severity, severity matrix |
| `sector-notes.md` | Recon notes for healthcare (DICOM), finance (SWIFT), ICS/SCADA (Modbus/BACnet), IoT, government | sector specific recon, healthcare DICOM, finance SWIFT, ICS SCADA, Modbus, BACnet |
| `tooling-install.md` | Quick-install one-liners for Subfinder, Amass, httpx, nuclei, gau, katana, gowitness, dnsx, mapcidr, naabu, sslyze, testssl.sh, etc. | tooling install, install subfinder, install nuclei, install httpx |
| `helpers-and-automation.md` | AI-assisted OSINT, archiving & evidence preservation, automation & workflow patterns, cross-module sidecar coordination, runnable secret_scan.py / h1_reference.py / dashboard.py helper notes | AI-assisted OSINT, evidence preservation, automation, sidecar, hacktivity reference, recon console |
---