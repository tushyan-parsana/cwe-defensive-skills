---
name: semgrep-csrf-cwe-352
description: Review state-changing browser requests for CWE-352.
---

# State-changing browser requests

Review endpoints that rely on browser cookies. Verify that each state-changing request has a server-validated anti-CSRF control.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/csrf.md) · [CWE-352](https://cwe.mitre.org/data/definitions/352.html)
