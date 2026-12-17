---
name: semgrep-ssrf-cwe-918
description: Review outbound request destinations for CWE-918.
---

# Outbound request destinations

Constrain destinations using an explicit policy. Apply it to resolved addresses and every redirect before opening the connection.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/ssrf.md) · [CWE-918](https://cwe.mitre.org/data/definitions/918.html)
