---
name: semgrep-memory-safety-cwe-119
description: Review buffer bounds for CWE-119.
---

# Buffer bounds

Compare each read or write length with the actual buffer capacity. Check arithmetic and bounds before accessing memory.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/memory-safety.md) · [CWE-119](https://cwe.mitre.org/data/definitions/119.html)
