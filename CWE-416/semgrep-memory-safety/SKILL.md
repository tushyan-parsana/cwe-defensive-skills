---
name: semgrep-memory-safety-cwe-416
description: Review object lifetime for CWE-416.
---

# Object lifetime

Trace references past deallocation, including callbacks. Give ownership a single clear lifetime and reject use after release.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/memory-safety.md) · [CWE-416](https://cwe.mitre.org/data/definitions/416.html)
