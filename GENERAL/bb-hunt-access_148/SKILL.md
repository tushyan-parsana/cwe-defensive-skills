---
name: bb-hunt-access
description: IDOR/BOLA, function-level authz, 401/403 bypass, tenant boundary, mass assignment, hidden writable fields — kelas dengan payout tertinggi. Termasuk harness diff dua akun.
---

# Access Control Hunting

## Signal — load kalau melihat
- ID/objek di URL (`/users/{id}`, `/orders/{id}`), body JSON, header (`X-User-Id`), GraphQL `node(id:)`.
- Parameter peran/tenant: `role`, `org_id`, `account`, `is_admin`, `owner`.
- Endpoint admin/internal yang "disembunyikan" dari UI tapi masih hidup.
- Respons yang berubah saat field tambahan dikirim (mass assignment).

## Prasyarat: 2 akun (BUKAN opsional)

IDOR/BOLA tidak bisa dibuktikan dengan 1 akun atau tanpa akun. Kalau belum ada:
1. **Minta ke program/client**: 2 akun role sama (A dan B), 1 akun role lebih tinggi.
   Ini permintaan standar — program serius selalu menyediakan.
2. Kalau tidak bisa: catat `open_proof_gap` dengan alasan "no second account",
   dan **jangan** klaim "sudah diuji" untuk kelas ini.

Simpan kredensial di luar workspace (`~/.bb-creds/<slug>.env`, mode 600),
**jangan** di `recon/` atau `reports/`.

## Metode (greybox = 2 akun wajib)
1. **Baseline** — akun A akses objek milik A. Catat status/size/hash body.
2. **Cross-user** — akun A akses objek milik B (ID dari akun B).
3. **Cross-tenant** — akun A akses objek tenant lain (kalau ada multi-tenant).
4. **ID enumeration** — ubah ID secara terurut/berpola; catat yang membocorkan data.
5. **Function-level** — user biasa panggil endpoint admin (`/admin/*`, method PUT/DELETE).
6. **401/403 bypass** — path normalisasi (`/..;/`), header spoof (`X-Forwarded-*`, `X-Original-URL`),
   method override, trailing dot/slash, case.
7. **Mass assignment** — tambah `role`, `is_admin`, `verified`, `tenant_id` ke body update.
8. **Hidden fields** — field yang muncul di GET tapi tidak diterima di PUT (atau sebaliknya).

## Harness diff dua akun (pakai script)
```bash
A_TOKEN=... python3 scripts/harness/diff.py \
  --base https://app.example.com \
  --path '/api/orders/{id}' \
  --object-a 1001 --object-b 1002 \
  --marker-a alice@example.com --marker-b bob@example.com
```
Output: status/size/hash per request + verdict `PROTECTED` / `INCONCLUSIVE` / `REVIEW` / `LIKELY IDOR`.
Script menolak base URL di luar `scope/active.yaml` (exit 2). Token tidak pernah dicetak.
`LIKELY IDOR` **bukan** finding — lanjut `bb-validate`.

## Wajib pakai harness, bukan curl manual
```bash
# A_TOKEN / B_TOKEN dari ~/.bb-creds/<slug>.env
A_TOKEN=... python3 scripts/harness/diff.py --base https://app.target \
  --path '/api/orders/{id}' --object-a <ID_A> --object-b <ID_B> \
  --marker-a <string milik A> --marker-b <string milik B>
```
Exit 3 (`LIKELY IDOR`) = lanjut `bb-validate`. Exit 0 (`PROTECTED`) = catat
`ruled_out` **dengan kontrol spesifik** ke `coverage.py`.

Harness ini **belum pernah dipakai** di engagement sebelumnya — itu sebabnya
0 temuan di kelas ini. Jalankan minimal 10 pasangan objek per endpoint
(user, order, invoice, file, message, tenant).

## Gate 0 (sebelum klaim)
- Objek B benar-benar milik akun/peran lain (bukan objek publik/cache).
- Respons berisi data B yang berbeda dari A (bukan sekadar 200 template).
- Ulangi 2x; pastikan bukan cache/CDN.
- Tunjukkan field pembeda: email/ID/tenant lain.

## Dampak yang perlu disebut
Data siapa, berapa banyak, bisa ditulis atau hanya dibaca, bisa eskalasi ke admin?

## Tier-2
`playbooks/web-access-control/{hunt-idor,idor-broken-object-authorization,401-403-bypass-techniques,api-authorization-and-bola,hunt-api-misconfig}/`,
`playbooks/api/{hunt-graphql,hunt-fintech-graphql}/`.

## Jangan
- Dump tabel/daftar user besar — bukti 1 objek cukup.
- Mengubah data target (kecuali akun test sendiri).
