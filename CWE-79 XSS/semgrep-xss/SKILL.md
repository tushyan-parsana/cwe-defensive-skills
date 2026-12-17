---
name: semgrep-xss-cwe-79
description: Review browser output encoding for CWE-79.
---

# Browser output encoding

Follow values into HTML, attributes and script contexts. Use the encoder for the destination context and render plain text through a text API.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/code-security/rules/xss.md) · [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
