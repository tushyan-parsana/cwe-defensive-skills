# Platform Matrix — HackerOne · Bugcrowd · Intigriti · YesWeHack · Immunefi · In-house

> Dipakai oleh `bb-report-bounty` dan `bb-intake`. Angka/bentuk form **bisa berubah**;
> selalu baca policy program yang sedang aktif. Yang stabil adalah *mekanismenya*.

## Ringkasan

| | HackerOne | Bugcrowd | Intigriti | YesWeHack | Immunefi | In-house / VDP |
|---|---|---|---|---|---|---|
| **Severity** | CVSS 3.1 → Critical/High/Medium/Low/None | **VRT** → P1–P5 | CVSS (researcher proposes, triager confirms) | CVSS | Kelas web3 (Critical/High/Medium/Low) | Sering tidak ditentukan — pakai CVSS + dampak bisnis |
| **Kanal** | Web form platform | Web form platform | Web form platform | Web form platform | Platform khusus web3 | Email / portal milik target / PGP |
| **Duplicate check** | Hacktivity (disclosed) | Crowdstream | Laporan publik terbatas | Disclosure publik terbatas | Repo/audit publik | **Tidak ada** → changelog/release notes |
| **Safe harbor** | Per-program (umumnya ada) | Per-program | Umumnya ada | Per-program | Per-program | **Sering TIDAK ADA** → baca policy kata per kata |
| **PoC** | Wajib (langkah + bukti) | Wajib | Wajib (video membantu) | Wajib | **Kode PoC** (Foundry/Hardhat) | Sesuai instruksi kontak |
| **Bahasa** | English | English | English | English (bisa lokal) | English | Bisa lokal — ikuti policy |

## Yang berubah per platform

### HackerOne
- Severity dari CVSS; triager bisa override.
- State: New → Triaged → Resolved / Informative / N/A / Duplicate.
- **N/A merusak validity ratio**; Informative netral.
- Report body: Summary → Steps → Impact → Remediation (template: `report-writing`).

### Bugcrowd
- **VRT** wajib dipilih dari dropdown; default severity ikut node yang dipilih → salah pilih = P4 otomatis.
- Jika VRT default meremehkan dampak: pakai *severity-request paragraph* di awal body.
- OOS clause sering dipakai menolak (rate limit, debug info, user enumeration) → siapkan rebuttal berbasis dampak.
- Produksi vs QA: target selection menentukan apakah temuan dianggap valid.
- Detail: `playbooks/reporting-and-evidence/bugcrowd-reporting/`.

### Intigriti
- Researcher mengusulkan severity, triager mengonfirmasi.
- Format: Summary → PoC → Impact → Recommendation.
- Video untuk bug kompleks sangat membantu.

### YesWeHack
- Mirip H1 secara struktur (CVSS, program per-organisasi).
- Banyak program Eropa; sebagian punya aturan disclosure lebih ketat.
- Playbook: `playbooks/reporting-and-evidence/yeswehack-reporting/` (struktur dekat H1, disclosure berbeda).

### Immunefi
- **Hanya web3/smart contract** (dan kadang infrastruktur web3).
- Deliverable utama = **kode PoC yang jalan** (Foundry/Hardhat), bukan screenshot.
- Severity berbasis dampak dana yang berisiko, bukan CVSS klasik.
- Payout butuh KYC; sebagian program memakai escrow.

### In-house / VDP di website target
Ini yang paling berbeda dan paling berisiko.

**Penemuan program:**
```bash
python3 scripts/harness/program-finder.py --url https://target.example
```
Mengecek `/.well-known/security.txt` (RFC 9116), `security.txt`, dan halaman policy umum,
lalu mendeteksi link platform.

**Yang wajib dipastikan sebelum mengirim:**
1. **Safe harbor ada?** Kalau policy tidak menyebut safe harbor/izin eksplisit → risiko hukum
   ditanggung operator. Jangan asumsikan "ada program = boleh uji".
2. **Kanal resmi** persis (email? form? PGP key?). Salah kanal = tidak dianggap laporan.
3. **Scope**: sering hanya "core product", mengecualikan marketing/subdomain.
   Konversi teks policy → `scope-draft.py`, review manual.
4. **Aturan scanner otomatis**: banyak VDP melarang, atau membatasi rate.
5. **Batas waktu** (`Expires` di security.txt): policy kedaluwarsa = jangan pakai.

**Tanpa platform, tidak ada:**
- Hacktivity untuk cek duplikat → cek changelog, release notes, status page, disclosed writeup blog.
- SLA respons → jangan menunggu; kirim sekali, lanjut kerja lain.
- Triager berpengalaman → report harus **lebih** eksplisit (langkah, bukti, dampak bisnis).

**Etiket:**
- Satu laporan per bug; jangan spam.
- Bahasa: ikuti policy (banyak program lokal menerima Bahasa Indonesia; kalau ragu, English).
- Enkripsi kalau diminta (`Encryption:` di security.txt).
- Jangan pernah menguji host di luar scope hanya karena "masih satu organisasi".

## Alur memilih

```
program-finder.py
   ├─ ada link platform  → buka policy di platform → template platform itu
   ├─ security.txt + Contact → program in-house → verifikasi safe harbor & kanal
   └─ tidak ketemu → cari manual (footer, /legal, LinkedIn security page, email security@)
                     → kalau tetap tidak ada: JANGAN uji aktif
```

## Jangan
- Menganggap "ada halaman /security" = boleh uji.
- Memakai template Bugcrowd di HackerOne (VRT vs CVSS beda).
- Mengirim PoC mentah ke in-house tanpa membaca aturan PGP/kanal.
