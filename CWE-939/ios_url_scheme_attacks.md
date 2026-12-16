---
name: "ios_url_scheme_attacks"
source_path: "VULNERABILITIES/MOBILE/ios_url_scheme_attacks.md"
classification: "CWE folder assignment"
cwe_id: "CWE-939"
cwe_name: "Improper Authorization in Handler for Custom URL Scheme"
mapping_fit: "Conditional"
classification_note: "Applies where the custom URL-scheme handler lacks authorization/validation; scheme hijacking alone may be a platform routing issue."
---
# SKILL: iOS URL Scheme Attacks
## Version: 1.0 | Domain: mobile

---

## IDENTITY
Custom URL schemes (`target://`) can be hijacked by malicious apps (no verification unlike Universal Links).

## EXPLOITATION
```
target://login?token=ATTACKER_TOKEN
target://oauth/callback?code=STOLEN_CODE
target://settings?debug=1
```

### URL scheme hijacking
Register same scheme in malicious app → iOS may route to attacker's app (first-installed wins for non-Universal Links).

### Universal Link bypass
If app also has Universal Links but URL scheme is not disabled, bypass the verified domain check by using the custom scheme.

## REFERENCES
OWASP MASTG
