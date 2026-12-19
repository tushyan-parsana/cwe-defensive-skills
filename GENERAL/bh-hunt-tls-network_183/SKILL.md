---
name: hunt-tls-network
description: "Hunt TLS/SSL and DNS misconfigurations — missing HSTS (downgrade attack), weak cipher suites, expired/invalid certificates, mTLS bypass, missing SPF/DKIM/DMARC (email spoofing), DNS Zone Transfer (AXFR), dangling CNAME subdomain takeover, CAA records. Focus on findings that deliver real impact (dangling-CNAME takeover, delivered DMARC spoof, AXFR internal hosts, mTLS bypass) rather than best‑practice noise."
report_count: 6
sources: portswigger_research, ssl_labs_research, hstspreload_org
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "TLS/SSL misconfigurations (missing HSTS, weak ciphers, expired certs)"
  - "DNS issues (AXFR reachable, dangling CNAME, missing SPF/DKIM/DMARC)"
  - "mTLS-protected internal services"
requires:
  - "target domain or subdomain and network access"
  - "ability to perform TLS handshakes and DNS queries"
  - "real browser for PoC validation (optional but recommended)"
skip_if:
  - "target is API‑only with no HTML endpoints"
  - "program explicitly marks TLS/DNS findings as out of scope"
  - "no sensitive state‑changing actions exist on target"
related_skills:
  hunt-subdomain: "dangling‑CNAME takeover extends subdomain hunting"
  hunt-csrf: "TLS‑related session hijacking can bypass CSRF tokens"
  hunt-oauth: "takeover can abuse OAuth redirect URIs"

## GRAPH

### 1. DETECT_TLS_DNS
type: probe
action: "Run TLS/SSL and DNS reconnaissance"
run: |
  testssl.sh --fast $TARGET 2>/dev/null | grep -E "CRITICAL|HIGH|MEDIUM"
  dig NS $TARGET +short | xargs -I {} dig AXFR $TARGET @{} 2>/dev/null | grep -v "^;"
  curl -sI "https://$TARGET/" | grep -i "strict-transport-security\|content-security-policy"
pass: "Any TLS/DNS issue detected → 2. CLASSIFY"
fail: "No detectable issues → 5. NOT_VULNERABLE"
note: "Detection alone is not a finding; validation required"

### 2. CLASSIFY
type: detect
action: "Identify finding type and impact level"
run: |
  if dig +short CNAME *.$TARGET | grep -q "."; then
    echo "type=dangling_cname"
  elif dig TXT _dmarc.$TARGET | grep -qi "p=none\|p=quarantine\|p=reject"; then
    echo "type=dmarc"
  elif dig NS $TARGET +short | grep -q "internal\|corp"; then
    echo "type=axfr"
  elif curl -sk "https://$TARGET/internal/" | grep -q "403\|401"; then
    echo "type=mtls"
  else
    echo "type=other"
  fi
pass: "Classification complete → 3. VALIDATE"
fail: "Unable to classify → 5. NOT_VULNERABLE"
note: "Prioritize dangling‑CNAME, delivered DMARC spoof, AXFR, mTLS bypass"

### 3. VALIDATE
type: probe
action: "Prove impact with real PoC"
run: |
  case $type in
    dangling_cname)
      CNAME=$(dig +short CNAME $ENDPOINT.$TARGET | head -1)
      curl -s -o /dev/null -w "%{http_code}" --max-time 8 "https://$ENDPOINT.$TARGET/" 2>/dev/null
      ;;
    dmarc)
      swaks --to your-tester@gmail.com \
            --from "CEO <ceo@$TARGET>" \
            --header "Subject: [TEST] DMARC spoof PoC for $TARGET" \
            --body "Authorized bug-bounty test. Spoofed from-domain: $TARGET" \
            --server localhost
      ;;
    axfr)
      dig AXFR $TARGET @$(dig NS $TARGET +short | head -1) 2>/dev/null | grep -v "^;"
      ;;
    mtls)
      curl -sk "https://$TARGET/internal/api" -H "X-SSL-Client-Verify: SUCCESS" -H "X-SSL-Client-S-DN: CN=admin" -o /dev/null -w "%{http_code}"
      ;;
  esac
pass: "PoC succeeds → 4. WRITE_FINDING"
fail: "PoC fails → 5. NOT_VULNERABLE"
note: "Each finding type has specific proof requirements"

### 4. WRITE_FINDING
type: report
severity: High
title: "$type - $TARGET"
evidence:
  - "PoC artifact (screenshot, email full headers, zone transfer output, or Burp request/response)"
  - "Proof of impact (canary file, privileged data access, state change confirmation)"
  - "Technical details (CNAME chain, DMARC policy, internal host list, bypass header)"
note: "Severity: Critical for OAuth/SSO redirect takeover; High for auth bypass; Medium for internal recon"

### 5. NOT_VULNERABLE
type: report
severity: none
action: "Document as protected or out of scope"

## PAYLOADS

- Dangling-CNAME: CNAME chain resolution, provider error fingerprint, canary file URL with screenshot
- DMARC: delivered email with raw Authentication-Results headers showing dmarc=none|fail, inbox folder screenshot
- AXFR: complete zone transfer output revealing internal hostnames/IPs, staging environments
- mTLS: Burp request/response pair showing spoofed client-verify header granting access to privileged resource

## VALIDATION

Before reporting, confirm ALL three:
1. The PoC demonstrates real impact (data access, state change, account takeover, or internal network visibility)
2. The finding is within program scope (verify scope document; quote the in-scope line if email-auth or TLS is listed)
3. Proof is complete and verifiable (screenshot, raw headers, full transcript, or canary file served over victim domain)

## CHAINS

| Finding | Chain to | Combined impact |
|---|---|---|
| Dangling-CNAME subdomain takeover | hunt-subdomain | Full subdomain takeover, cookie scope theft, phishing |
| Delivered DMARC spoof | hunt-email | Credential harvesting, phishing as CEO |
| AXFR internal hosts | internal-service-hunting | Lateral movement, additional findings |
| mTLS bypass to privileged resource | hunt-auth-bypass | Direct privilege escalation, data exfiltration |

## REFERENCES

- testssl.sh documentation: https://github.com/drwetter/testssl.sh
- SSL Labs SSL Test: https://www.ssllabs.com/ssltest/
- DNS Zone Transfer guide: https://tools.ietf.org/html/rfc1034
- DMARC validation: https://dmarc.org/dmarc-validation/
- Burp Suite mTLS bypass techniques: https://portswigger.net/burp/documentation