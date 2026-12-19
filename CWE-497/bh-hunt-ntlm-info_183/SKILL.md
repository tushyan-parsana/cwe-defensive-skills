---
name: hunt-ntlm-info
description: "Hunt NTLM/Negotiate information disclosure on internet-reachable IIS/SharePoint/Exchange. Anonymous NTLM Type-2 challenge capture leaks NetBIOS domain, internal DNS forest, computer name, AD timestamp via AV_PAIRS structure. Default Windows-installer hostnames (WIN-XXXXXXXXXXX pattern) signal lazy provisioning. Use when target advertises `WWW-Authenticate: NTLM` or `Negotiate` headers anonymously."
sources: github, authorized-engagement
report_count: 1
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "WWW-Authenticate: NTLM or Negotiate in response headers"
  - "Server: Microsoft-IIS/*, Microsoft-HTTPAPI/2.0"
  - "/_vti_bin/*.asmx, /EWS/Exchange.asmx, /owa/, /Autodiscover/"
  - "SharePoint, Exchange, OWA, Citrix NetScaler, Lync/SfB edge servers"
requires:
  - "internet-exposed endpoint returning WWW-Authenticate: NTLM anonymously"
skip_if:
  - "intranet-only target behind VPN (NTLM disclosure is intended behavior there)"
  - "no NTLM/Negotiate header on any probed endpoint"
related_skills:
  hunt-sharepoint: "SharePoint farms emit NTLM Type-2 on /_vti_bin/ by default"
  m365-entra-attack: "leaked UPN suffix → Entra tenant ROPC spray"
  hunt-aspnet: "IIS NTLM → ASP.NET ViewState/.axd enumeration on same host"
  hunt-auth-bypass: "NTLM-leaked UPN format feeds Legacy-Protocol Matrix brute-force"
  offensive-osint: "WIN-XXXXXXXXXXX hostname → low-maturity org → deep recon high-yield"
  triage-validation: "pure topology disclosure often dies at 7-Question Gate — chain or drop"

## CONTEXT

- NTLM Type-2 leak is RFC-compliant behavior, not a bug — the finding is exposure on internet-facing infra
- Default WIN-XXXXXXXXXXX hostname = server never renamed after install = lazy provisioning signal
- DNS Tree Name often reveals parent forest (e.g. customer.parent-corp.example → child domain inside corporate AD)
- Timestamp (AV[7]) useful for NTLMv2 hash cracking acceleration and Kerberos golden-ticket forging
- Dual-auth IIS bindings (Forms + NTLM) are the #1 root cause — NTLM left enabled on public zone
- IIS Extended Protection = Required mitigates the leak; default is None

## GRAPH

### 1. PROBE_NTLM_HEADER
type: probe
action: "Check if target endpoints return WWW-Authenticate: NTLM anonymously"
run: |
  for PATH in / /_api/web/CurrentUser /_vti_bin/Lists.asmx /EWS/Exchange.asmx \
    /Autodiscover/Autodiscover.xml /owa/ /Microsoft-Server-ActiveSync /PowerShell; do
    HDR=$(curl -sk -I "https://$TARGET$PATH" 2>/dev/null | grep -i "WWW-Authenticate")
    [ -n "$HDR" ] && echo "[$PATH] $HDR"
  done
pass: "WWW-Authenticate: NTLM or Negotiate present" → 2. SEND_TYPE1
fail: "no NTLM header on any endpoint" → 6. NOT_APPLICABLE

### 2. SEND_TYPE1
type: probe
action: "Send anonymous NTLM Type-1 message and capture Type-2 challenge"
run: |
  # Must use keep-alive connection — most one-shot curl runs close before Type-2
  # Option A: curl quick probe (may not get full Type-2)
  curl -sk -D /tmp/ntlm_resp -o /dev/null \
    -H "Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==" \
    -H "Connection: keep-alive" \
    "https://$TARGET/$NTLM_ENDPOINT"
  grep -i "WWW-Authenticate: NTLM " /tmp/ntlm_resp
  # Option B: Python raw socket (reliable for full Type-2 capture)
  python3 -I /tmp/ntlm_decode.py "$TARGET" "$NTLM_ENDPOINT"
pass: "Type-2 base64 blob returned in WWW-Authenticate header" → 3. DECODE_AVPAIRS
fail: "no Type-2 response (connection closed prematurely)" → 2b. RETRY_BURP
note: "Type-1 base64 is standard NTLMSSP with negotiate flags for Unicode/OEM/NTLM/AlwaysSign/KeyExch/56/128/TargetInfo. OS version field = Win7 build 7601 — accepted by virtually all NTLM responders"

### 2b. RETRY_BURP
type: probe
action: "Use Burp Repeater or raw socket for keep-alive Type-2 capture"
run: |
  # Burp send_http1_request handles keep-alive natively
  # Or use Python raw socket — see PAYLOADS.python_type2_decoder
pass: "Type-2 captured" → 3. DECODE_AVPAIRS
fail: "NTLM challenge never returned (endpoint may require pre-auth)" → 6. NOT_APPLICABLE

### 3. DECODE_AVPAIRS
type: extract
action: "Base64-decode Type-2 and parse AV_PAIRS for domain/hostname/forest/timestamp"
run: |
  # Use PAYLOADS.python_type2_decoder or manual decode:
  # Bytes 0-7: NTLMSSP\0, 8-11: MsgType 0x02, 12-19: TargetName SecurityBuffer
  # 24-31: ServerChallenge (8 bytes), 40-47: TargetInfo SecurityBuffer
  # AV_PAIRS: AV[1]=NetBIOS Computer, AV[2]=NetBIOS Domain, AV[3]=DNS Computer,
  #           AV[4]=DNS Domain, AV[5]=DNS Tree (forest root), AV[7]=Timestamp
  python3 -I /tmp/ntlm_decode.py "$TARGET" "$NTLM_ENDPOINT"
output: "NetBIOS domain, computer name, DNS domain, DNS tree name, timestamp"
→ 4. ASSESS_SEVERITY

### 4. ASSESS_SEVERITY
type: decide
action: "Map disclosed info to severity tier"
conditions:
  - "internet-exposed + default WIN-XXXXXXXXXXX hostname + corporate AD tree disclosed" → 5. WRITE_FINDING (Medium)
  - "internet-exposed + named hostname + corporate AD tree" → 5. WRITE_FINDING (Low-Medium)
  - "internet-exposed + only NetBIOS name, no tree" → 5. WRITE_FINDING (Low)
  - "intranet-only" → 6. NOT_APPLICABLE
note: "Check if program accepts info-disclosure without chained impact. If borderline, chain with hunt-auth-bypass finding on same host to upgrade severity"

### 5. WRITE_FINDING
type: report
severity: Medium (adjust per conditions in node 4)
title: "NTLM Information Disclosure — {leaked_fields} on {endpoint}"
evidence:
  - "Type-2 base64 blob from WWW-Authenticate header"
  - "Decoded AV_PAIRS showing internal domain/hostname/forest"
  - "Python script output with all decoded fields"
  - "Single curl + python reproduction steps"
escalate:
  - "WIN-XXXXXXXXXXX hostname → likely default service-account passwords"
  - "DNS Tree Name reveals parent corporate forest → cross-trust risk"
  - "UPN format + hunt-auth-bypass brute-force endpoint = credential spray ready"
  - "Timestamp AV[7] → NTLMv2 hash cracking acceleration"

### 6. NOT_APPLICABLE
type: report
severity: none
action: "No NTLM info disclosure surface on this target."

## PAYLOADS

### ntlm_type1
context: "Standard anonymous NTLM Type-1 message (base64)"
values: |
  TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==

### ntlm_probe_paths
context: "Common endpoints where NTLM is exposed"
values: |
  /_api/web/CurrentUser
  /_vti_bin/Lists.asmx
  /_vti_bin/Authentication.asmx
  /EWS/Exchange.asmx
  /Autodiscover/Autodiscover.xml
  /owa/
  /Microsoft-Server-ActiveSync
  /PowerShell
  /api/v3/
  /wsus/

### python_type2_decoder
context: "Full Type-2 capture + AV_PAIR decode via raw SSL socket"
values: |
  import socket, ssl, base64, struct, re
  from datetime import datetime, timezone
  import sys
  HOST = sys.argv[1]
  PATH = sys.argv[2] if len(sys.argv) > 2 else "/_api/web/CurrentUser"
  ctx = ssl.create_default_context()
  ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
  s = ctx.wrap_socket(socket.create_connection((HOST, 443)), server_hostname=HOST)
  s.sendall(f"GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\n"
    "Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==\r\n"
    "User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n".encode())
  data = b""
  while True:
      chunk = s.recv(8192)
      if not chunk: break
      data += chunk
      if b"\r\n\r\n" in data: break
  m = re.search(rb"WWW-Authenticate:\s*NTLM\s+([A-Za-z0-9+/=]{20,})", data, re.I)
  if not m: print("No Type-2 returned"); sys.exit(1)
  b = base64.b64decode(m.group(1).decode("ascii"))
  assert b[:8] == b"NTLMSSP\x00"
  tn_len, _, tn_off = struct.unpack_from('<HHI', b, 12)
  ti_len, _, ti_off = struct.unpack_from('<HHI', b, 40)
  print(f"TargetName: {b[tn_off:tn_off+tn_len].decode('utf-16-le', errors='ignore')!r}")
  av_types = {1:'NetBIOS Computer Name', 2:'NetBIOS Domain Name',
              3:'DNS Computer Name', 4:'DNS Domain Name',
              5:'DNS Tree Name', 7:'Timestamp', 9:'Target Name'}
  ti = b[ti_off:ti_off+ti_len]; i = 0
  while i < len(ti):
      av_id, av_len = struct.unpack_from('<HH', ti, i)
      if av_id == 0: break
      val = ti[i+4:i+4+av_len]
      if av_id == 7:
          ts = struct.unpack('<Q', val[:8])[0]
          vs = datetime.fromtimestamp((ts - 116444736000000000) / 10000000, tz=timezone.utc).isoformat()
      else: vs = val.decode('utf-16-le', errors='ignore')
      print(f"  AV[{av_id}] {av_types.get(av_id, '?'):28s}: {vs!r}")
      i += 4 + av_len

## VALIDATION

Before reporting, confirm:

1. **What can the attacker DO with this disclosure?** Must be internet-exposed AND leak at least one of: internal AD domain, corporate forest name, default WIN-XXXXXXXXXXX hostname, UPN format for credential spraying.

2. **Does the program accept info-disclosure findings?** Many enterprise VDPs accept internal AD topology leaks. Many web-focused programs (Shopify, GitHub) reject info-disclosure without chained impact. Read program scope first.

3. **Can you reproduce in <5 minutes?** The Python raw-socket script is the canonical reproduction. Include verbatim.

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| NTLM Type-2 on SharePoint /_vti_bin/ | hunt-sharepoint | AD topology + anonymous brute-force endpoint |
| DNS Tree Name reveals corporate forest | m365-entra-attack | cross-reference Entra tenant → AADSTS error-diff username enum |
| UPN format + unlimited auth endpoint | hunt-auth-bypass | credential spray with known UPN format, no rate limit |
| IIS + ASP.NET confirmed via NTLM | hunt-aspnet | ViewState / .axd enumeration on same host |
| WIN-XXXXXXXXXXX hostname → low maturity | offensive-osint | deep recon on low-maturity org = high yield |

## REFERENCES

- Authorized engagement: SharePoint portal leaked WIN-XXXXXXXXXXX + customer.parent-corp.example forest via /_api/web/CurrentUser Type-2 — chained with /_vti_bin/Authentication.asmx unlimited brute-force for combined Critical
- Exchange edge pattern: /EWS/Exchange.asmx Type-2 confirms domain-joined edge (not DMZ-isolated AD) — Low-Medium standalone
