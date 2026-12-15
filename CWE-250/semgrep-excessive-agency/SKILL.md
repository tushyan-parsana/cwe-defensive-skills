---
name: semgrep-excessive-agency-cwe-250
description: Review agent tool permissions for CWE-250.
---

# Agent tool permissions

List the operations each tool identity needs. Remove excess grants and require explicit authorization for consequential operations.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/llm-security/rules/excessive-agency.md) · [CWE-250](https://cwe.mitre.org/data/definitions/250.html)
