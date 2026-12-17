---
name: semgrep-code-injection-cwe-94
description: Review dynamic code evaluation for CWE-94.
---

# Dynamic code evaluation

Review calls that interpret strings as code. Replace externally selected behavior with a fixed dispatch table of permitted operations.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/code-injection.md) · [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
