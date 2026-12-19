---
name: hunt-grpc
description: "Hunt gRPC vulnerabilities — server reflection, missing auth/metadata-stripping, plaintext gRPC, proto leakage, gRPC-Web transcoding, HTTP/2 Rapid Reset DoS"
sources: hackerone_public, grpc_security_research, cert_cc_advisory
report_count: 6
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "target exposes gRPC ports (50051, 443/8443, 9090/8080) with HTTP/2"
  - "grpcurl/grpcui detects ServerReflection"
  - "Envoy/grpc-gateway proxy fronting microservice"
  - "microservice architecture visible in recon"
requires:
  - "network access to target ports"
  - "ability to run grpcurl, curl, nmap"
  - "TLS credentials if needed"
skip_if:
  - "target is API-only JSON, no HTTP/2 ports"
  - "all gRPC endpoints require authenticated metadata"
  - "DoS testing without explicit written authorization"
related_skills:
  - hunt-idor: "enumerable ID fields in gRPC"
  - hunt-auth-bypass: "edge-vs-backend trust boundary"
  - hunt-tls-network: "plaintext h2c exposure"
  - hunt-api-misconfig: "JWT alg=none in metadata"
  - cloud-iam-deep: "cloud credential leakage via RPC"
  - hunt-ssrf: "RPC takes URL/host argument"

## GRAPH

### 1. DETECT_GRPC
type: probe
action: "Identify gRPC ports and HTTP/2 support"
run: |
  nmap -sV -p 50051,443,9090 $TARGET 2>/dev/null | grep open
  echo | openssl s_client -alpn h2 -connect $TARGET:443 2>/dev/null | grep -i "ALPN.*h2"
pass: "gRPC ports found and ALPN h2 negotiated" → 2. ENUMERATE
fail: "No HTTP/2 or ports closed" → 5. NOT_VULNERABLE
note: "UNIMPLEMENTED on random path confirms transport only"

### 2. ENUMERATE
type: probe
action: "List services via reflection"
run: |
  grpcurl -plaintext $TARGET:50051 list
  grpcurl -insecure $TARGET:443 list
pass: "ServerReflection present and services listed" → 3. AUTHZ_TEST
fail: "Reflection disabled" → 4. CALL_KNOWN
note: "Reflection disabled still testable via leaked protos"

### 3. AUTHZ_TEST
type: detect
action: "Call sensitive method without auth"
run: |
  grpcurl -plaintext $TARGET:50051 -d '{}' admin.AdminService/ListUsers
pass: "RPC returns OK without auth" → 4. WRITE_FINDING
fail: "Unauthenticated/Forbidden" → 5. NOT_VULNERABLE
note: "Status code discrimination required"

### 4. WRITE_FINDING
type: report
severity: see validation
title: "gRPC {service}.{method} unprotected"
evidence:
  - "grpcurl output showing OK response without auth"
  - "curl HTTP/2 fingerprint confirming gRPC transport"
  - "metadata spoof test (x-user-id) success"
note: "Critical if admin method; High if PII; Medium if reflection-only"

### 5. NOT_VULNERABLE
type: report
severity: none
action: "Document protected status and move on"

## PAYLOADS

# No specific payload required for this skill

## VALIDATION

Before reporting, confirm ALL three:
1. The RPC returns grpc-status:0 (OK) without any authorization metadata
2. The vulnerable method is reachable from an external attacker (exposed port, proxy, or SSRF)
3. The finding is reproducible with a side-effect (state change or data exposure)

## CHAINS

| gRPC finding | Chain to | Combined impact |
|---|---|---|
| Reflection enabled | hunt-idor | Enumerate internal methods → IDOR |
| Admin RPC no auth | hunt-auth-bypass | Direct privilege escalation |
| Metadata spoofing | cloud-iam-deep | Cross-tenant impersonation |
| Plaintext h2c | hunt-tls-network | Credential interception |
| Proto leak | hunt-api-misconfig | Unauthenticated API calls |
| gRPC-Web expose | hunt-auth-bypass | External authz bypass |

## REFERENCES

- https://kb.cert.org/vuls/id/421644 (CVE-2023-44487)
- https://github.com/fullstorydev/grpcurl
- gRPC Authentication Best Practices documentation
- Envoy grpc-web transcoding guide
- HackerOne gRPC security research reports
