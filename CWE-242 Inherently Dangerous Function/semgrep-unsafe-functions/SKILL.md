---
name: semgrep-unsafe-functions-cwe-242
description: Review unsafe library functions for CWE-242.
---

# Unsafe library functions

Find library calls whose contracts cannot enforce destination bounds. Replace them with alternatives that receive and enforce the actual capacity.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/unsafe-functions.md) · [CWE-242](https://cwe.mitre.org/data/definitions/242.html)
