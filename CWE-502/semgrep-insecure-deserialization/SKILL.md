---
name: semgrep-insecure-deserialization-cwe-502
description: Review safe data decoding for CWE-502.
---

# Safe data decoding

Identify decoders that instantiate arbitrary classes from external data. Replace them with data-only decoding and validate the resulting schema.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/insecure-deserialization.md) · [CWE-502](https://cwe.mitre.org/data/definitions/502.html)
