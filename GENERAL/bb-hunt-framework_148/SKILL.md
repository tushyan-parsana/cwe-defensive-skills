---
name: bb-hunt-framework
description: Permukaan spesifik stack — Next.js, Node.js, Laravel, Spring Boot, ASP.NET, SharePoint, plus CVE via nuclei dan malformed-input/exceptional conditions.
---

# Framework & CVE Hunting

## Fingerprint dulu
Dari `bb-recon` (`-tech-detect`) + header + error page + path khas. Jangan asal tebak.

## Next.js
- `__NEXT_DATA__`, `/_next/static/`, source maps.
- Server Actions (`Next-Action` header) — validasi input, IDOR di action.
- Middleware bypass (path normalization, `x-middleware-subrequest`).
- ISR/cache: data user ter-cache?

## Node.js
- Prototype pollution → gadget RCE (lihat `bb-hunt-client` + `bb-hunt-ssti-xxe-deser`).
- `trust proxy` salah → IP spoof di rate limit/audit.
- Express static/path handling.

## Laravel
- `APP_DEBUG=true` → stack trace + env; `/telescope`, `/horizon`, `/_ignition`.
- Signed URL lemah; mass assignment (`$fillable`).

## Spring Boot
- `/actuator/*` (env, heapdump, mappings, gates).
- SpEL injection di parameter.
- Spring4Shell-class CVE sesuai versi.

## ASP.NET / SharePoint
- ViewState tanpa MAC, machineKey predictable, `__VIEWSTATE` deserialization.
- SharePoint: ToolShell/deser class CVE sesuai versi.

## CVE pass
```bash
nuclei -list recon/$SLUG/live.txt -tags cve -severity medium,high,critical -rate-limit 10 -c 5
```
Verifikasi manual sebelum klaim — template bisa false positive.

## Exceptional conditions
- Input salah tipe, field besar, null byte, JSON rusak, array vs string, unicode aneh.
- Tujuan: error leak / bypass validasi, bukan crash.

## Gate 0
- CVE: versi terkonfirmasi + endpoint rentan + bukti dampak (bukan hanya template match).
- Debug/actuator: data sensitif benar-benar terbaca.

## Tier-2
`playbooks/framework/` (semua), `playbooks/web-edge/waf-bypass-techniques/`,
`knowledge/strix-skills/frameworks/`, `knowledge/strix-skills/technologies/`.
