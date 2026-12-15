---
name: semgrep-path-traversal-cwe-22
description: Review file path containment for CWE-22.
---

# File path containment

Resolve the requested path against the intended root. Check containment after normalization and account for symbolic links.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/path-traversal.md) · [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
