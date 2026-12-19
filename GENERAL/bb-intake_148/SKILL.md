---
name: bb-intake
description: Fase 0 engagement BB/pentest — ubah policy program jadi scope/active.yaml yang menegakkan guard, tentukan mode (blackbox/greybox/whitebox), siapkan workspace. WAJIB sebelum probe apa pun.
---

# BB Intake — scope dulu, probe kemudian

## Prinsip
Scope **tidak dikarang** — tapi begitu scope ADA dan `authorized: true`, **jangan tanya izin lagi**.

- `active.yaml` ada + authorized → **langsung eksekusi**. Tidak perlu konfirmasi per-aksi.
- `active.yaml` belum ada → tanya daftar aset (sekali), lalu simpan.
- Host baru di luar daftar → tanya/laporkan, **jangan** diuji.

Guard menolak command jaringan tanpa `authorized: true`. Kalau guard lolos, artinya
host sudah terotorisasi — lanjutkan tanpa bertanya.

## Langkah
0. **Cek dulu apakah scope sudah ada.** Kalau `scope/active.yaml` sudah `authorized: true`
   dan target ada di `in_scope`: **intake selesai, langsung ke fase 1 (recon)**.
   Jangan ulangi pertanyaan tentang jenis program/policy/safe harbor — sudah terjawab
   oleh file itu. Tanyakan hanya kalau file belum ada atau target tidak tercantum.

   Kalau belum ada, tentukan jenis program — ini mengubah seluruh alur:
   - **Platform** (HackerOne / Bugcrowd / Intigriti / YesWeHack / Immunefi) → policy & form platform
   - **In-house / VDP** di website target → akan ada langkah discovery + verifikasi safe harbor
   - **Client pentest** → **kontrak/SoW**, bukan policy publik. Template: `scope/EXAMPLE-pentest.yaml`.
     WAJIB ada sebelum uji aktif:
     - nomor SoW/PO + siapa yang menandatangani
     - `starts_at` **dan** `ends_at` (izin berakhir kapan)
     - out_of_scope tertulis (produksi? pihak ketiga? jam uji?)
     - kontak eskalasi (kalau menemukan kritis / tidak sengaja ubah data)
     Kalau client bilang "semua aset kami" → **minta daftar tertulis**. Itu bukan scope.
   Kalau targetnya in-house dan policy belum diberikan:
   ```bash
   python3 scripts/harness/program-finder.py --url https://<target>
   ```
   Cek `/.well-known/security.txt` (RFC 9116), halaman `/security`, dan link platform.
   **200 OK bukan bukti ada program** — baca isinya.

   Untuk in-house, wajib pastikan sebelum uji aktif:
   - safe harbor/izin eksplisit ada di teks policy (kalau tidak ada → risiko ditanggung operator)
   - kanal resmi (email/form/PGP)
   - `Expires` di security.txt belum kedaluwarsa

1. **Ambil policy** dari operator (URL policy, screenshot, teks scope).
2. **Normalisasi** ke daftar: domain induk, wildcard, URL spesifik, IP, out-of-scope.
   - domain induk → subdomain ikut
   - `*.x.com` → wildcard terpisah (apex tidak ikut)
   - out-of-scope → selalu menang
3. **Tulis `scope/active.yaml`** (contoh: `scope/EXAMPLE.yaml`). Isi `rules.max_rps` sesuai policy.
   Kalau policy berupa teks panjang, buat draft dulu lalu review manual:
   ```bash
   python3 scripts/harness/scope-draft.py policy.txt --root example.com --out scope/active.draft.yaml
   ```
   Draft **selalu** `authorized: false`; jangan aktifkan sebelum policy dipastikan.
4. **Verifikasi guard** — jangan asumsi:
   ```bash
   bash scripts/test-scope-guard.sh
   ```
   lalu smoke 1 host in-scope + 1 host luar scope (yang luar HARUS ditolak).
5. **Tentukan mode — dan MINTA AKUN**:
   - `greybox` — **default untuk pentest/client engagement**. Minta ke client:
     2 akun role sama (A/B) + 1 akun role lebih tinggi. Tanpa ini, kelas IDOR/BOLA/
     business-logic/privilege-escalation **tidak bisa diuji** — itu 60-80% bug bernilai.
   - `blackbox` — hanya kalau client menolak memberi akun. Catat di `scope.md` bahwa
     kelas akses tidak tercakup, supaya laporan tidak mengklaim "sudah diuji semua".
   - `whitebox` — source/repo in-scope → tambah `bb-whitebox`.
   Simpan kredensial di `~/.bb-creds/<slug>.env` (mode 600), **jangan** di workspace.
6. **Siapkan workspace**:
   ```bash
   mkdir -p recon/<slug> reports/<slug>/{findings,pocs,evidence}
   ```
7. **Threat model** — tulis `recon/<slug>/threat-model.md` (dipakai ulang sepanjang engagement):
   - siapa penyerangnya (unauth / user biasa / tenant lain / admin rendah)
   - trust boundary: mana input eksternal masuk ke mana
   - aset paling berharga (uang, PII, token, kontrol)
   - definisi "critical" untuk target ini
   Template & contoh: `knowledge/strix-skills/analysis/` dan `strix/strix/skills/...` (referensi).
8. **Catat aturan main** di `recon/<slug>/scope.md`: sumber scope, mode, akun test (role saja,
   **jangan simpan token**), rate limit, larangan khusus (mis. no automated scanner), reward/VDP.

## Gate keluar
- **Mode & akun tercatat**: greybox (2+ akun) atau blackbox (dengan alasan tertulis)
- `scope/active.yaml` valid + guard teruji
- `recon/<slug>/scope.md` berisi allowlist final & exclusions
- baseline control: satu response normal (status/ukuran/header) sebagai pembanding nanti

## Jangan
- Menambah host "karena mirip" atau "kelihatannya milik target".
- Menjalankan scanner sebelum gate ini selesai.
- Menyimpan kredensial mentah di workspace.

## Lanjut
`bb-recon` (pipeline recon) atau langsung `bb-surface` kalau inventaris aset sudah ada.
