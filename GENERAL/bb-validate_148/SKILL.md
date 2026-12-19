---
name: bb-validate
description: Gate fail-closed sebelum sesuatu jadi finding — 7 pertanyaan, kontrol baseline, pola false positive, reproduksi, skor CVSS 3.1, verdict CONFIRMED/HYPOTHESIS/REJECT.
---

# Finding Validation Gate

## 7 pertanyaan (semua harus bisa dijawab)
1. **Dampak persisnya apa?** data siapa, aksi apa, siapa yang bisa melakukannya.
2. **Penyerang bisa mencapainya?** tanpa akses istimewa / dengan akun biasa.
3. **Asetnya in-scope?** cocok dengan `scope/active.yaml`.
4. **Bisa direproduksi dari nol?** langkah minimal, tanpa state tersisa dari percobaan sebelumnya.
5. **Bukan perilaku yang disengaja?** bukan fitur publik, bukan admin yang memang admin.
6. **Bukan duplikat/known?** cek disclosed report & dokumentasi target.
7. **Bukti bersih?** redaksi token/PII; cocok antara klaim dan respons.

## Kontrol wajib
- **Baseline**: request normal (tanpa payload) — status, size, hash body.
- **Payload**: hasil berbeda (status/size/konten/waktu) yang **konsisten 2x**.
- **Negatif**: payload sama di parameter yang tidak diproses → tidak berubah.

## Pola false positive yang harus ditolak
- Reflection XSS tanpa eksekusi.
- 200 OK generik di path acak (soft 404).
- Error 500 tanpa kontrol dan tanpa dampak.
- "Server menerima URL" tanpa akses internal (bukan SSRF).
- Introspection GraphQL terbuka tanpa data sensitif (INFO).
- Missing header / versi / banner (INFO, bukan finding).
- Time-based yang tidak reprodusibel (jitter jaringan).
- Rate limit yang bisa di-bypass dengan akun baru — cek apakah memang berdampak.

## Closure state — wajib salah satu (tidak ada "sudah dilewati")
| state | syarat | akibat |
|---|---|---|
| `confirmed` | PoC/repro 2x + dampak nyata + 7/7 | boleh masuk `findings/` |
| `ruled_out` | **bisa sebut kontrol spesifik** di lokasi tertentu yang menutup jalur | catat di coverage; tidak boleh klaim aman tanpa ini |
| `open_proof_gap` | plausible, belum terbukti, **dan** tidak ada kontrol yang bisa disebut | catat di coverage + `recon_notes`; **jangan** dianggap aman |

Aturan yang mencegah kegagalan diam-diam: kalau ragu, itu `open_proof_gap`, **bukan** `ruled_out`.
Bentuk kalimat kontrol: *"aman karena `<kontrol>` di `<file:line / perilaku>` melakukan `<X>` sebelum `<sink>`, di semua jalur yang bisa dicapai penyerang."*
Tidak bisa melengkapi kalimat itu → bukan `ruled_out`.

### `open_proof_gap` wajib punya rencana pengejaran
Jangan tinggalkan gap tanpa langkah berikutnya. Tulis di `--note`:
> "Untuk membuktikan: <langkah konkret> butuh <akun/akses/tool>".

Contoh baik:
- "butuh akun kedua untuk cek objek B" → minta akun, lalu `diff.py`
- "butuh sesi terautentikasi untuk endpoint /api/identity/*" → login dengan akun operator
- "butuh OAST untuk blind SSRF" → `oast.sh start`

Gap tanpa rencana = kandidat temuan yang hilang. Ini penyebab utama
"0 temuan" padahal ada 8 gap terbuka.

Catat hasilnya secara mekanis:
```bash
python3 scripts/harness/coverage.py add --slug <slug> --surface "GET /api/orders/{id}" \
  --class IDOR --outcome ruled_out --control "ownership check OrdersController:42"
# ruled_out tanpa --control DITOLAK oleh script
```

## Severity — kalibrasi, bukan tebakan
Nilai **setelah** reachability + counterevidence, jangan sebelumnya. Pertanyaan penentu:
> Apakah ini akan diterima sebagai high/critical oleh triage yang serius dan mempertaruhkan reputasi?

Kalau jawabannya "hanya kalau menerima rantai asumsi", **bukan high**. Nilai kerentanan yang
dibuktikan, bukan skenario terburuk yang bisa dibayangkan. Detail rubrik:
`knowledge/strix-skills/analysis/severity_calibration.md`.

## Skor
- CVSS 3.1 vector lengkap (`AV/AC/PR/UI/S/C/I/A`).
- CWE yang tepat.
- Severity platform: jangan naikkan melebihi dampak yang dibuktikan.

## Output
`reports/<slug>/findings/<sev>_<nama>.md` (CONFIRMED saja) atau entri di `evidence/recon_notes.md`.
Setelah menulis → `report-aggregate.sh <slug>`.

## Tier-2
`playbooks/reporting-and-evidence/triage-validation/`, `playbooks/reporting-and-evidence/reporting/`,
`knowledge/hacktricks/src/generic-methodologies-and-resources/`.
