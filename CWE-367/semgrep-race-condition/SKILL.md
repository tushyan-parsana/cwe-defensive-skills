---
name: semgrep-race-condition-cwe-367
description: Review resource checks and use for CWE-367.
---

# Resource checks and use

Look for separate validation and use of a mutable path or object. Bind the operation to the verified handle or use an atomic primitive.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/race-condition.md) · [CWE-367](https://cwe.mitre.org/data/definitions/367.html)
