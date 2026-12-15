---
name: semgrep-regex-dos-cwe-1333
description: Review regular expression complexity for CWE-1333.
---

# Regular expression complexity

Review nested repetition and ambiguous alternatives on externally supplied strings. Simplify the pattern and bound input length before matching.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/regex-dos.md) · [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html)
