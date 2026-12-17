---
name: semgrep-insecure-crypto-cwe-327
description: Review cryptographic algorithm selection for CWE-327.
---

# Cryptographic algorithm selection

Identify the algorithm and mode used to protect each sensitive value. Replace obsolete primitives with maintained library defaults appropriate to that purpose.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/insecure-crypto.md) · [CWE-327](https://cwe.mitre.org/data/definitions/327.html)
