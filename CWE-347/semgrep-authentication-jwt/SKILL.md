---
name: semgrep-authentication-jwt-cwe-347
description: Review token signature verification for CWE-347.
---

# Token signature verification

Check that token verification uses trusted keys and permitted algorithms before claims influence access decisions.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/authentication-jwt.md) · [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
