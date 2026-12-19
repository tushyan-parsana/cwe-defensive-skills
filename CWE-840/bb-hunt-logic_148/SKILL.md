---
name: bb-hunt-logic
description: Business logic & race condition — manipulasi harga/qty/kupon, transfer/refund, quota, langkah yang bisa dilewati, TOCTOU pada operasi uang/one-time.
---

# Business Logic & Race

## Prasyarat
Business logic **butuh akun**. Tanpa akun, yang bisa diuji hanya alur publik
(registrasi, reset password, checkout tamu). Kalau tidak ada akun:
catat `open_proof_gap`, jangan klaim kelas ini selesai.

Untuk bug uang/kuota, **2 akun wajib** — satu untuk menyerang, satu sebagai korban/pembanding.

## Pemetaan alur
1. Tulis state machine: state → aksi legal → validasi server.
2. Cari **asumsi tersembunyi**: harga dari client, qty negatif, urutan langkah, status bisa di-set langsung.
3. Cek akun test dengan 2 peran (user vs admin; tenant A vs B).

## Checklist klasik
- **Harga/qty** — ubah `price`, `amount`, `qty` negatif/desimal, currency beda, rounding.
- **Kupon/promo** — stacking, reuse, kupon orang lain, kupon setelah refund.
- **Saldo/transfer** — transfer ke diri sendiri, nominal 0/negatif, race dua transfer.
- **Kuota/limit** — bypass limit harian, kuota trial, rate limit per akun.
- **State skip** — lompat langkah verifikasi/pembayaran; replay request lama.
- **Refund/chargeback** — refund > pembayaran, refund ganda.
- **Mass assignment** di flow (→ `bb-hunt-access`).

## Race condition
- Pendekatan: N request paralel di gate yang sama, tanpa rate besar (max ~20, sekali).
- Python `asyncio` lebih presisi daripada shell loop:
  ```python
  # kirim N request sedekat mungkin; bandingkan jumlah sukses vs yang seharusnya
  ```
- Target klasik: klaim kupon sekali pakai, withdraw, redeem gift card, follow/like counter,
  verifikasi email token, limit transfer.
- Bukti: dua/lebih sukses untuk operasi yang seharusnya sekali, dengan ID transaksi berbeda.

## Gate 0
- Dampak finansial/akses harus nyata dan terukur (mis. saldo bertambah 2x).
- Reproduksi 2x; pastikan bukan retry/idempotency yang wajar.
- Hanya akun test; jangan menyentuh saldo pengguna nyata.

## Tier-2
`playbooks/web-access-control/{business-logic-vulnerabilities,hunt-business-logic,race-condition,hunt-race-condition}/`,
`knowledge/PayloadsAllTheThings/{Business Logic Errors,Race Condition,Brute Force Rate Limit}/`,
`knowledge/strix-skills/vulnerabilities/{business_logic,race_conditions}.md`.

## Batas
- Race dengan ratusan request paralel = DoS. Cukup 10-20.
- Jangan mengeksploitasi saldo nyata sampai nilainya berarti; hentikan setelah terbukti.
