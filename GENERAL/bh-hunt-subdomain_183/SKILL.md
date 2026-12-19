---
name: hunt-subdomain
description: "Hunting skill for subdomain takeover vulnerabilities. Includes modern provider fingerprints — Microsoft Azure DevOps `cloudapp.azure.com` regional-pool re-issue (1-click OAuth ATO via wildcard `reply_to`, Binary Security), Zendesk help-desk takeover → email interception → password reset chain (0xprial writeup), Vercel `cname.vercel-dns.com` deleted-project takeover, plus general Fastly CDN service re-attach and S3 dangling-bucket cookie-scope techniques. Use when hunting subdomain takeover — emphasis on ATO-chain primitives (OAuth `redirect_uri`, cookie-domain, email DNS)."
sources: github, hackerone_public, binarysecurity_research, can-i-take-over-xyz_research
report_count: 3
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "state-changing pages: /transfer, /settings, /account, /authorize, /admin"
- "CNAME records pointing to deprovisioned third-party services"
- "NXDOMAIN responses on subdomain resolution"
- "OAuth redirect_uri allowlist containing takeover-candidate hostnames"
- "Parent domain cookies scoped to .target.com"
- "CSP script-src allowing takeover-candidate subdomains"
- "DKIM/SPF records pointing to abandoned provider infrastructure"
requires:
  - "target has active DNS records with CNAME chains to third-party providers"
  - "subdomain enumeration coverage across passive and active sources"
  - "ability to claim provider resources (GitHub, S3, Vercel, Azure, Zendesk)"
  - "authenticated access to parent application for cookie/CSRF analysis"
skip_if:
  - "all subdomains resolve to active, owned infrastructure"
  - "no CNAME chains to abandoned providers detected"
  - "target explicitly blocks takeover attempts via provider verification"
related_skills:
  hunt-oauth: "OAuth redirect_uri bypass chain"
  hunt-auth-bypass: "cookie-domain session fixation via sibling takeover"
  hunt-xss: "CSP bypass via trusted-origin JS injection"
  hunt-api-misconfig: "CORS allowlist exploitation"
  offensive-osint: "email DNS takeover for spoofing"

## GRAPH

### 1. ENUMERATE_TARGET_SURFACE
type: probe
action: "Enumerate all subdomains using passive + active sources"
run: |
  subfinder -d $TARGET -all
  amass enum -passive -d $TARGET
  assetfinder --subs-only $TARGET
  crt.sh/?q=%.$TARGET
pass: "Subdomain list generated with CNAME resolution"
fail: "Enumeration failed or no subdomains found" → 5. NOT_VULNERABLE
note: "Use dnsx to extract CNAMEs: dnsx -a -cname -d $TARGET"

### 2. RESOLVE_AND_FILTER
type: detect
action: "Resolve subdomains and filter for NXDOMAIN/CNAME patterns"
run: |
  dnsx -a -cname -d $TARGET -o resolved.txt
  # Extract NXDOMAIN and CNAME to third-party
  grep -E "NXDOMAIN|CNAME\.(github\.io|gitlab\.io|fastly\.net|herokudns\.com|zendesk\.com)" resolved.txt
pass: "NXDOMAIN or vulnerable CNAME found" → 3. VERIFY_TAKEOVER
fail: "All subdomains resolve to legitimate infrastructure" → 5. NOT_VULNERABLE
note: "NXDOMAIN means provider resource is unclaimed"

### 3. VERIFY_TAKEOVER
type: probe
action: "Verify takeover claimability via provider error strings"
run: |
  dig CNAME $SUBDOMAIN
  dig A $CNAME_TARGET
  curl -sk https://$SUBDOMAIN | grep -iE "there isn't a github pages|no such bucket|no such app|fastly error: unknown domain"
pass: "Provider error confirms unclaimed resource" → 4. CLAIM_RESOURCE
fail: "Provider shows active content or different error" → 5. NOT_VULNERABLE
note: "Test both HTTP and HTTPS for different error messages"

### 4. CLAIM_RESOURCE
type: probe
action: "Claim the resource to prove control"
run: |
  # GitHub Pages example
  if [ -z "$(dig +short $CNAME_TARGET)" ]; then
    gh api --paginate repos/$USERNAME/$REPO/pages || true
  fi
  # S3 bucket example
  aws s3api head-bucket --bucket $BUCKET_NAME 2>&1 | grep -i "NoSuchBucket"
  # Vercel project
  vercel projects list | grep -i "not found"
pass: "Resource is unclaimed and claimable" → 5. WRITE_FINDING
fail: "Resource already claimed by another party" → 5. NOT_VULNERABLE
note: "Create minimal HTML marker with username and timestamp"

### 5. WRITE_FINDING
type: report
severity: Medium
title: "Subdomain Takeover — $SUBDOMAIN via $PROVIDER"
evidence:
  - "dig output showing CNAME chain"
  - "curl response with provider error string"
  - "screenshot of claimed resource serving custom content"
  - "documentation of OAuth/Cookie/CSP chain if applicable"
note: "Severity: Critical if OAuth redirect_uri or cookie-domain chain present. High if CSP script-src allowlist includes taken-over host. Medium otherwise."

### 6. NOT_VULNERABLE
type: report
severity: none
action: "No valid takeover found — record and move on"

## PAYLOADS

**Provider Fingerprints:**
- GitHub Pages: "There isn't a GitHub Pages site here"
- S3: "NoSuchBucket" / "The specified bucket does not exist"
- Heroku: "No such app"
- Fastly: "Fastly error: unknown domain"
- Azure: "404 Web Site not found"
- Vercel: "DEPLOYMENT_NOT_FOUND"
- Zendesk: "This UserVoice subdomain is available"
- Shopify: "Sorry, this shop is currently unavailable"

**Claim Commands:**
- GitHub: `gh repo create USERNAME/REPO --public && gh pages update`
- S3: `aws s3api create-bucket --bucket BUCKET_NAME --region us-east-1`
- Vercel: `vercel projects add PROJECT_NAME --git GITHUB_REPO`
- Azure: `az vm create --resource-group RG --name SUBDOMAIN --location eastus`
- Fastly: `fastly service create --name SERVICE_NAME`

**Validation HTML:**
```html
<!DOCTYPE html>
<html>
<head><title>Takeover Proof</title></head>
<body>
  <h1>H1_USER</h1>
  <p>Timestamp: $(date)</p>
  <p>Resource: $SUBDOMAIN</p>
</body>
</html>
```

## VALIDATION

Before reporting, confirm ALL three:
1. The subdomain resolves via CNAME to a provider infrastructure that returns provider-specific error strings indicating the resource is unclaimed
2. You can successfully claim the resource (GitHub repo, S3 bucket, Vercel project, Azure VM, etc.) and serve your own content from the claimed subdomain
3. Evidence chain demonstrates downstream impact: OAuth redirect_uri bypass, cookie-domain session fixation, CSP script-src injection, or email spoofing capability

False positives:
- Public read-only pages lacking sensitive functionality are Low/Informational only
- APIs and non-HTML endpoints are not takeover targets
- Header-absence alone (without claimability) is NOT a finding

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Subdomain takeover on OAuth redirect_uri | hunt-oauth | 1-click ATO across all users via auth code theft |
| Takeover at sibling subdomain with .target.com cookies | hunt-auth-bypass | Session fixation without password reset or OAuth |
| Takeover host in CSP script-src allowlist | hunt-xss | Persistent stored XSS on main application |
| Takeover host in CORS allowlist regex | hunt-api-misconfig | Credentialed cross-origin API read with cookies |
| DKIM/SPF record takeover | offensive-osint | Trusted email spoofing for phishing campaigns |
| CNAME to Fastly with dangling service | Fastly CDN takeover | CSP bypass + JS injection via trusted CDN path |
| GitHub Pages takeover | hunt-subdomain | GitHub/GitLab ATO via Pages namespace control |
| S3 bucket takeover | hunt-cloud-misconfig | Data exfiltration + cookie manipulation via S3 origin |

## REFERENCES

- Binary Security writeup: Azure DevOps `cloudapp.azure.com` OAuth ATO chain (2022)
- 0xprial Zendesk takeover research (2023)
- Sifchain Vercel takeover disclosure (2022, Critical severity)
- GitHub Pages takeover patterns in H1 reports (multiple years)
- Fastly CDN dangling-service technique documentation
- S3 dangling-bucket cookie-scope research
- Nuclei templates: http/takeovers/ (github.com/projectdiscovery/nuclei-templates)
- Subjack fingerprints: github.com/haccer/subjack/fingerprints.json
- Certificate transparency: crt.sh/?q=%.target.com

---