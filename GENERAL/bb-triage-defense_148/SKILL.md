---
name: bb-triage-defense
description: Pasca-submit — pahami closure state (Informative/N/A/Duplicate/Need more info), kapan banding, cara membela severity dengan bukti, respons triager, dan retest. Dipakai SETELAH report dikirim.
---

# Triage Defense (Pasca-Submit)

Menulis report bagus itu separuh. Separuh lain: **tidak kalah di triage**.

## Closure state — apa artinya

| State | Arti | Dampak | Sikap |
|---|---|---|---|
| `New` | belum disentuh | — | tunggu, jangan spam |
| `Need more info` | triager butuh bukti/langkah | netral | **balas cepat + konkret** |
| `Triaged` | diterima, sedang diproses | positif | jangan ubah scope klaim |
| `Resolved` | diperbaiki | payout | konfirmasi retest |
| `Informative` | valid tapi tidak dianggap bug/dampak | netral, tapi tidak dibayar | evaluasi: apakah dampak kurang dibuktikan? |
| `Not Applicable` | di luar scope / bukan bug / duplikat known | **negatif** (validity ratio) | cek alasan spesifik; banding hanya kalau ada bukti baru |
| `Duplicate` | sudah dilaporkan | mungkin tetap dapat sebagian | cek report asli; tambahkan dampak yang beda |
| `Spam` | kualitas sangat rendah | merusak reputasi | jangan pernah |

## Sebelum submit (cegah N/A)
1. Lolos `bb-validate` 7/7.
2. **Dedupe**: cari di hacktivity/disclosed reports program + changelog + release notes.
3. **Scope**: host & path persis ada di policy (bukan "mirip").
4. **Dampak**: tulis dalam bahasa bisnis, bukan "secara teori bisa".
5. **Repro**: bisa dijalankan triager dari akun baru tanpa bantuan kita.

## Kalau `Informative`
Penyebab paling umum:
- Dampak tidak dibuktikan (reflection, error, header).
- Bug dianggap intended behavior.
- Tidak ada keuntungan penyerang (self-XSS, logout CSRF di akun sendiri).
- Kelas bug yang dikecualikan program (mis. missing header, rate-limit tanpa dampak).

Respons yang benar (sekali, ringkas):
> "Terima kasih. Untuk memperjelas dampak: [langkah] memungkinkan [akun A] membaca [data B] tanpa izin. Bukti: [request/response redacted], [video]. Apakah ini masuk kategori yang dikecualikan, atau bukti tambahan ini mengubah penilaian?"

Jangan: mengulang klaim yang sama, menaikkan severity tanpa bukti, atau mengirim report baru untuk bug yang sama.

## Kalau `Not Applicable`
- Baca alasan **spesifik**. Kalau "out of scope": tunjukkan kutipan policy yang menyatakan in-scope. Kalau keliru, itu argumen kuat.
- Kalau "not a vulnerability": minta klarifikasi kriteria, lalu tambahkan bukti dampak — bukan argumen.
- **Satu** banding. Kalau ditolak lagi, catat sebagai pembelajaran, lanjut.

## Kalau `Duplicate`
- Cari report asli (kalau terlihat). Kalau punya **dampak/chain berbeda**, sampaikan sebagai tambahan — beberapa program memberi credit.
- Jangan mengklaim originalitas tanpa bukti.
- Simpan pelajaran: kelas bug itu sedang ramai → prioritas kelas lain.

## Membela severity
- Bedah CVSS per metrik: `AV/AC/PR/UI/S/C/I/A`. Tunjukkan metrik mana yang salah dan **mengapa** (dengan bukti).
- Dampak konkret: jumlah akun/tenant terdampak, data apa, apakah bisa ditulis.
- Jangan naikkan severity karena "RCE lebih mahal" — sesuaikan dengan yang dibuktikan.

## `Need more info` — template balasan
```
1. Environment: URL, akun (role), waktu (UTC)
2. Langkah: 1..n, copy-paste ready
3. Bukti: request/response redacted + video 30-60 detik
4. Yang saya ubah dari report: [daftar]
```

## Retest setelah fix
- Ulangi PoC yang sama; kalau sudah tidak bisa → konfirmasi fixed.
- Kalau masih bisa → balas dengan bukti baru + timestamp, jangan buka report baru.
- Update `reports/<slug>/findings/<file>.md` status → `retested-fixed` / `still-vulnerable`.

## Aturan komunikasi
- Satu pesan, padat, berbukti. Tanpa emosi, tanpa ancaman, tanpa "ini pasti dibayar".
- Jangan menghubungi di luar platform.
- Jangan pernah mengirim ulang report yang sama ke program lain tanpa cek aturan.

## Tier-2
`playbooks/reporting-and-evidence/{triage-validation,report-writing,bug-bounty-reporting-workflow,bugcrowd-reporting}/`.
