---
name: <kebab-case-id>
category: <web|host-linux|host-windows|active-directory|access-pivoting|reverse-engineering|binary-exploitation|crypto|forensics-dfir|malware-analysis|stego-osint-misc>
triggers: [keyword1, keyword2, "multi word phrase", tool-name, error-signature]
tools: [primary, tools, referenced]
priority: high      # high = load early / common, medium, low = niche
tokens_budget: short  # keep each file focused; one technique family per file
description: <one sentence: what this playbook does and when to fire it>
---

# <Human Title>

## Trigger context
Concrete signals that should make an AI agent load THIS file:
- File/service/port indicators (e.g. "port 445 open", "GraphQL endpoint", "SUID binary found")
- Keywords in the challenge prompt or scan output
- Preconditions (what access/foothold you must already have)

## Objective
One line: what "solved" looks like for this technique in a CTF.

## Methodology (decision tree — follow in order)
1. **Recon/confirm** — how to prove the vuln/condition exists before spending effort.
2. **Enumerate** — what to gather.
3. **Exploit** — the actual technique, branching by what you find.
4. **Escalate/loot** — post-exploitation for this technique.
5. **Capture** — where the flag typically lives; how to prove it.

## Commands & payloads (copy-paste ready)
```bash
# minimal, correct, annotated commands
```

## Branching logic (if/then)
- If <observation> → go to <technique/file>.
- If blocked by <defense> → try <bypass>.

## Common pitfalls
- Real mistakes that waste time; false positives; rabbit holes to avoid.

## Proof / verification
How to confirm success and capture the flag (don't claim success without this).

## Cross-references
- Related playbooks: [[other-file-name]]

## Credible sources
- <Name> — <URL>
