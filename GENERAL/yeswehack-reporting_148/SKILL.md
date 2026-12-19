---
name: yeswehack-reporting
description: YesWeHack-specific submission guidance — program discovery, report structure, severity proposal, disclosure rules, VDP vs bounty, and differences from HackerOne. Use when the program lives on YesWeHack or when no platform-specific playbook exists.
sources: community, operator_experience
---

# YESWEHACK REPORTING — Program-Specific Notes

> Companion to `report-writing`. Struktur report YesWeHack dekat dengan HackerOne,
> tapi aturan program dan alur disclosure berbeda. **Selalu baca policy program yang aktif**;
> bagian di bawah adalah pola umum, bukan kontrak.

## 1. Menemukan program

- Program bisa berupa **bug bounty** (reward) atau **VDP** (tanpa reward) — bedanya menentukan
  apakah worth dikejar.
- Sebagian program hanya menerima laporan dalam periode tertentu ("time-boxed"), bukan permanen.
- Scope sering dipisah per **asset type** (web, API, mobile, IP range). Pastikan aset yang diuji
  persis ada di daftar, bukan hanya "satu organisasi".
- Kalau program juga ada di platform lain, cek mana yang resmi — jangan submit ganda.

## 2. Struktur report

Ikuti template H1 sebagai basis (Summary → Steps → Impact → Remediation), dengan penekanan:

1. **Summary** — satu paragraf, dampak dulu.
2. **Steps to Reproduce** — copy-paste ready, akun/role yang dipakai.
3. **Impact** — apa yang bisa dilakukan penyerang, data siapa.
4. **Affected asset** — host/path persis sesuai scope program.
5. **Remediation** — saran perbaikan konkret.
6. **Attachments** — bukti redacted (screenshot/log), bukan token mentah.

## 3. Severity

- Umumnya CVSS-based; researcher mengusulkan, triager memutuskan.
- Jangan naikkan severity melebihi dampak yang dibuktikan — downgrade lebih sering
  disebabkan klaim berlebihan daripada triager yang salah.
- Kalau program punya tabel reward sendiri, baca tabel itu; mapping CVSS→reward tidak universal.

## 4. Disclosure

- Sebagian besar program YesWeHack **tidak** mempublikasikan laporan secara default.
  Akibatnya: **tidak ada hacktivity publik** untuk cek duplikat.
- Ganti dengan: changelog, release notes, blog security, disclosed report di platform lain,
  dan pola bug yang sudah pernah dibayar di program serupa.
- Jangan mengungkap temuan secara publik sebelum ada izin tertulis.

## 5. VDP vs Bug Bounty

| | VDP | Bug Bounty |
|---|---|---|
| Reward | tidak ada (sering sertifikat/credit) | reward sesuai tabel |
| Prioritas | rendah untuk hunting komersial, berguna untuk reputasi | prioritas utama |
| Scope | biasanya lebih sempit | lebih luas |
| Ekspektasi triage | lebih longgar, tapi tetap butuh bukti | ketat |

## 6. Perbedaan dari HackerOne

- Tidak ada `Hacktivity` publik yang setara → duplikat lebih sulit dicek.
- Sebagian program berbahasa lokal (Prancis/Inggris) — ikuti bahasa yang diminta policy;
  kalau tidak disebut, English.
- Beberapa program menuntut **format laporan tertentu** (field wajib di form). Isi semua;
  form yang setengah kosong sering ditolak sebelum triage.

## 7. Sebelum submit (checklist)

- [ ] Aset persis ada di scope (host/path), bukan hanya domain induk.
- [ ] Lolos `bb-validate` (bukti reproducible + dampak).
- [ ] Duplikat dicek lewat changelog/laporan publik platform lain.
- [ ] Bahasa sesuai policy.
- [ ] Bukti ter-redaksi (`scripts/harness/redact.py --check`).
- [ ] Satu laporan per bug, tanpa embel-embel teori.

## Terkait
- `skills/bb-report-bounty/references/platform-matrix.md` — perbandingan semua platform.
- `playbooks/reporting-and-evidence/report-writing/` — template & tone.
- `playbooks/reporting-and-evidence/triage-validation/` — gate sebelum submit.
