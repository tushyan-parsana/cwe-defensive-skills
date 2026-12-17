---
name: semgrep-prototype-pollution-cwe-1321
description: Review object property updates for CWE-1321.
---

# Object property updates

Inspect recursive merges and computed property writes. Restrict accepted keys to the expected schema at every nesting level.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/prototype-pollution.md) · [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html)
