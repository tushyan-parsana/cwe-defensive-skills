---
name: semgrep-sql-injection-cwe-89
description: Review sql parameters for CWE-89.
---

# SQL parameters

Check database calls for values interpolated into query strings. Bind each value through the driver and use an allowlist for dynamic identifiers.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/sql-injection.md) · [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
