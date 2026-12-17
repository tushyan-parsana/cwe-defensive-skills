# CTF Methodology Knowledge Base — Agent Instruction Set

A trigger-routed library of **methodology-only** playbooks for an autonomous CTF/offensive-security agent.
Each file is a self-contained decision tree: *when to fire, what to do in order, exact commands, how to branch, how to prove the flag.*

## How trigger routing works
Every playbook begins with YAML frontmatter:

```yaml
---
name: sql-injection
category: web
triggers: [sqli, "sql injection", "union select", sqlmap, "syntax error near", "quotes break the page"]
tools: [sqlmap, ghauri, burp]
priority: high
description: Detect and exploit SQL injection in CTF web challenges.
---
```

The host agent should:
1. **Index** every file's `triggers`, `category`, `description`, and `priority` at startup.
2. **Match** incoming signals — scan output, challenge prompt, file type, error strings, obtained access level — against `triggers`.
3. **Load** the matched file(s) as the active playbook, highest `priority` first, and follow its Methodology section in order.
4. **Fall through** to `_meta/00-global-methodology.md` when nothing matches, then re-route.

> Triggers are matched as case-insensitive substrings/keywords. Multi-word phrases in quotes are exact-ish signals (error messages, tool names, port/service indicators).

## Operating principle
Start with `_meta/00-global-methodology.md` on **every** target. It classifies the challenge and dispatches to a category below. Re-run enumeration after every privilege change.

## Category map
| Folder | Covers | Multiple methodologies = |
|---|---|---|
| `_meta/` | Global loop, template, routing | The dispatcher |
| `web/` | Recon, CMS/version→exploit, SQLi, XSS, SSTI, cmd-inj, SSRF, LFI/RFI, XXE, deserialization, upload, JWT/auth, IDOR, API/GraphQL/DRF, NoSQLi | One file per vuln class |
| `host-linux/` | linpeas enum, sudo/GTFOBins, SUID/SGID, cron/PATH, capabilities, kernel & misc | Each file = an independent **root** path |
| `host-windows/` | winPEAS enum, service misconfig, token/Potato, credential hunting, UAC/registry | Each file = an independent **SYSTEM/admin** path |
| `active-directory/` | BloodHound enum, Kerberoast, AS-REP, NTLM relay/coerce, DCSync, ADCS ESC, PtH/PtT lateral | Each file = an independent **domain-admin** path |
| `access-pivoting/` | SSH access/keys, tunneling & port-forwarding, proxychains/chisel pivoting | Access + movement |
| `reverse-engineering/` | Static triage, dynamic GDB, Ghidra, anti-debug/packing, angr | RE approaches |
| `binary-exploitation/` | pwn methodology, stack overflow, ROP, format string, heap | Exploit classes |
| `crypto/` | Triage, RSA, AES/block, XOR/classical, hash cracking | Attack families |
| `forensics-dfir/` | Triage, memory/Volatility, disk, pcap, event logs, Sherlock investigation, SOC alert triage, threat hunting | Blue-team + forensics |
| `malware-analysis/` | Static triage, dynamic sandbox, unpacking/deobfuscation, YARA/IOCs, maldocs | Analysis stages |
| `stego-osint-misc/` | Steganography, OSINT, jail escapes | Misc categories |

## Conventions
- **Methodology only.** No history, no theory dumps. Ordered, falsifiable steps.
- **Copy-paste commands** are correct and minimal; placeholders in `<angle brackets>`.
- **Proof before success.** No playbook reports a solve without displaying the flag / verification.
- **Cross-links** use `[[file-name]]` (matches another file's `name:` slug).
- **Rabbit-hole guard:** each file lists pitfalls; time-box per the global loop.

## Suggested agent enhancements (built in)
- `priority` field lets the agent load common playbooks first.
- `triggers` include real error signatures and tool names, not just topic words.
- Global loop enforces re-enumeration after privilege changes.
- Every category has a triage/entry file that routes deeper.
