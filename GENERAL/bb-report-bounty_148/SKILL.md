---
name: bb-report-bounty
description: Report submission bug bounty (H1/Bugcrowd/Intigriti/Immunefi) — English, impact-first, CVSS 3.1, repro steps, evidence, remediation, chain narrative.
---

# Bug Bounty Report (English)

## Aturan bahasa
Report **dalam English**, walau chat berbahasa Indonesia (aturan eksplisit operator —
lihat `playbooks/reporting-and-evidence/bug-bounty-reporting-workflow/`).

## Struktur
```markdown
# <Impact-first title: "IDOR on Invoice API exposes any tenant's billing data">

## Summary
Satu paragraf: apa, di mana, dampak.

## Severity
High — CVSS 3.1: 7.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N) — CWE-639

## Steps to Reproduce
1. Login sebagai akun A ...
2. Kirim request berikut ... (curl redacted)
3. Amati respons berisi data akun B

## Impact
Data siapa, berapa, bisa ditulis?, eskalasi?

## Proof of Concept
# link ke pocs/poc_*.py + evidence

## Remediation
Perbaikan konkret: cek kepemilikan per objek, jangan andalkan ID tidak tertebak, dst.

## References
CWE, OWASP, disclosed report serupa.
```

## Platform — beda mekanisme, beda form
Baca `references/platform-matrix.md` (H1 · Bugcrowd · Intigriti · YesWeHack · Immunefi · in-house).
Ringkas:
- **HackerOne** → CVSS; state N/A/Informative/Duplicate memengaruhi validity ratio.
- **Bugcrowd** → **VRT dropdown** + P1–P5; salah pilih node = severity turun otomatis.
- **Intigriti** → researcher usul severity, triager konfirmasi.
- **YesWeHack** → mirip H1, tanpa hacktivity publik → duplikat cek manual. `playbooks/reporting-and-evidence/yeswehack-reporting/`.
- **Immunefi** → web3; deliverable = kode PoC (Foundry/Hardhat), severity berbasis dana berisiko.
- **In-house/VDP** → no platform triage, sering tanpa safe harbor, duplikat dicek manual.
  Discovery: `python3 scripts/harness/program-finder.py --url https://<target>`.

Kalau target in-house dan policy tidak menyebut safe harbor → **tanyakan ke operator sebelum submit**.

## Prinsip
- **Judul = dampak**, bukan "IDOR di /api/orders".
- Klaim hanya yang dibuktikan; sebutkan batasan.
- Jangan sertakan token/PII; lampirkan bukti redacted.
- Severity proporsional; chain yang belum end-to-end jangan diklaim sebagai satu finding.
- Platform: H1 pakai severity CVSS; Bugcrowd pakai VRT + P-level; sesuaikan.

## Gate keluar
- Report lolos `bb-validate` (semua klaim ada bukti).
- `poc.py` jalan.
- `report-aggregate.sh <slug>` dijalankan supaya SUMMARY sinkron.
- **Jangan submit otomatis** — operator yang menekan kirim.

## Tier-2
`playbooks/reporting-and-evidence/{report-writing,bugcrowd-reporting,bug-bounty-reporting-workflow}/`,
`commands/report.md`.
