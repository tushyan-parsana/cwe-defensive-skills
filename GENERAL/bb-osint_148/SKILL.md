---
name: bb-osint
description: OSINT organisasi/teknologi/program untuk target BB — disclosed report, tech stack, akuisisi, GitHub org, permukaan publik. Data publik saja, tanpa harass orang.
---

# OSINT untuk BB

## Tujuan
Bukan "cari data pribadi", tapi **mempersempit hipotesis**: apa yang baru dirilis, apa yang pernah bocor,
teknologi apa yang dipakai, di mana program mendokumentasikan ekspektasinya.

## Checklist
1. **Disclosed reports** platform (H1/Bugcrowd/Intigriti): cari nama target + produk.
   Pola bug yang pernah diterima = prioritas tertinggi.
2. **Tech stack**: header, `_next/`, `/api/`, cookie names, JS bundle, error page, favicon hash.
3. **Aset publik**: crt.sh (transparency log), GitHub org (repo publik, workflow, secret di history),
   npm/PyPI namespace, S3/GCS naming.
4. **Perubahan terbaru**: changelog, blog rilis, job posting (menyebut teknologi internal).
5. **Program & policy**: cari jalur pelaporan resmi —
   `/.well-known/security.txt`, `/security`, `/bug-bounty`, `/vulnerability-disclosure`,
   footer/legal, halaman platform.
   ```bash
   python3 scripts/harness/program-finder.py --url https://<target>
   ```
   Catat: kanal, safe harbor, larangan scanner otomatis, host yang dikecualikan, rate limit.

## Batas
- Hanya data publik. Jangan dox, jangan social engineering, jangan akses akun orang.
- Secret yang ketemu di repo publik: catat **lokasi + prefix**, jangan simpan nilainya.

## Tier-2
| path | isi |
|---|---|
| `playbooks/recon-osint/osint-methodology/` | metodologi 95KB, kanonik |
| `playbooks/recon-osint/offensive-osint/` | + `references/` (dork, people, secret patterns/validators) |
| `playbooks/methodology/bug-bounty-target-prioritization/` | pilih target yang worth |

## Gate keluar
`recon/<slug>/osint.md`: 5-10 hipotesis terprioritas + alasan (mis. "pernah ada IDOR di endpoint invoice").
