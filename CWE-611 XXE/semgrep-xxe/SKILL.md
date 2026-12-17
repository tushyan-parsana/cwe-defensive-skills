---
name: semgrep-xxe-cwe-611
description: Review xml parser configuration for CWE-611.
---

# XML parser configuration

Review every parser used for uploaded XML. Disable external entity resolution and external document loading before parsing.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/xxe.md) · [CWE-611](https://cwe.mitre.org/data/definitions/611.html)
