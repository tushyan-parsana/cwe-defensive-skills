---
name: semgrep-unbounded-consumption-cwe-400
description: Review llm resource limits for CWE-400.
---

# LLM resource limits

Check request size, output token limits and tool-call budgets. Enforce per-user quotas and verify that cancellation releases allocated resources.

Record the affected code location, the control inspected and any corrective change.

[Source guidance](https://github.com/semgrep/skills/blob/68177b8830f96cd9d10dacbb14dde2566360503d/skills/llm-security/rules/unbounded-consumption.md) · [CWE-400](https://cwe.mitre.org/data/definitions/400.html)
