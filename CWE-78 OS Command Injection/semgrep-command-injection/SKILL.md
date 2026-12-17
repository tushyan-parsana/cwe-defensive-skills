---
name: semgrep-command-injection-cwe-78
description: Review process invocation for CWE-78.
---

# Process invocation

Check process launches for strings assembled from user input. Use an argument array and a fixed executable. Check whether the executable interprets input as options.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/command-injection.md) · [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
