---
name: bb-recon
description: Recon eksternal deterministik untuk target BB — subdomain, resolve, probe hidup, harvest URL/history, klasifikasi, nuclei pass pertama. Semua output ke disk, konteks cuma ringkasan.
---

# External Recon Pipeline

## WAJIB: jalankan pipeline lengkap, bukan per-command
Satu perintah menjalankan 12 fase recon unauth dan mencatat coverage:

```bash
python3 scripts/harness/recon-unauth.py --slug <slug> --domain <domain> --rate 10
```

Fase: subdomain → dns → probe → ports → crawl → history(gau/wayback) →
js bundle → endpoint dari JS → params/gf → content discovery (ffuf) →
nuclei → secret scan → **checklist coverage**.

**Aturan keras:** jangan klaim recon selesai sebelum `recon/<slug>/recon-coverage.json`
menunjukkan **nol `skipped` yang bisa dijalankan** dan **nol `failed`**.
Fase `skipped` karena tool tidak ada → catat, pasang tool-nya, ulangi fase itu.

Yang paling sering terlewat (dan paling sering berisi bug unauth):
- **js-endpoints** — endpoint yang tidak ada di HTML, hanya di bundle
- **content** — path tersembunyi (/api, /admin, /.git, /backup)
- **params** — URL ber-parameter dari history (bukan cuma hasil crawl)
- **nuclei** — CVE/exposure/misconfig pada stack yang terdeteksi

## Urutan (passive dulu, active terakhir)
```bash
SLUG=<slug>; T=<domain-induk>
mkdir -p recon/$SLUG

# 1 passive subdomain
subfinder -d "$T" -silent -o recon/$SLUG/subs_subfinder.txt
curl -s "https://crt.sh/?q=%25.$T&output=json" | jq -r '.[].name_value' | tr ',' '\n' | sort -u \
  > recon/$SLUG/subs_crtsh.txt
sort -u recon/$SLUG/subs_*.txt > recon/$SLUG/subs.txt

# 2 resolve (dnsx kalau ada; fallback dig)
command -v dnsx >/dev/null && dnsx -l recon/$SLUG/subs.txt -silent -o recon/$SLUG/resolved.txt \
  || while read -r h; do getent hosts "$h" >/dev/null 2>&1 && echo "$h"; done < recon/$SLUG/subs.txt > recon/$SLUG/resolved.txt

# 3 probe hidup — RATE WAJIB
httpx -l recon/$SLUG/resolved.txt -silent -t 30 -rate-limit 15 -timeout 8 \
  -status-code -title -tech-detect -server -follow-redirects \
  -o recon/$SLUG/live.txt

# 4 harvest URL / history
gau --subs "$T" > recon/$SLUG/urls_gau.txt 2>/dev/null || true
waybackurls "$T" > recon/$SLUG/urls_wayback.txt 2>/dev/null || true

# 5 crawl (hati-hati: lihat bb-stealth)
katana -list recon/$SLUG/live.txt -d 2 -rate-limit 8 -delay 1000 \
  -o recon/$SLUG/urls_katana.txt

# 6 nuclei pass pertama, rate rendah, template aman
nuclei -list recon/$SLUG/live.txt -severity low,medium,high,critical \
  -rate-limit 10 -c 5 -silent -o recon/$SLUG/nuclei.txt
```
Kalau output besar: `smart_pipe --target <slug> --tool <nama> --limit 40`.

## Dedup & klasifikasi
- Gabung URL unik → `recon/<slug>/urls.txt`.
- Kelompokkan: parameter-bearing, endpoint auth, upload, redirect, API path.
- `gf` kalau ada (`gf ssrf`, `gf xss`, `gf sqli`); kalau tidak, `grep -E` pola query/path.

## Gate keluar
- `live.txt` (host + status + tech), `urls.txt` unik, `nuclei.txt` (kalau ada temuan).
- Ringkasan 10-20 baris di konteks: jumlah host hidup, tech dominan, 5 endpoint paling menarik.
- Host ber-WAF/BM ditandai → `bb-stealth`.

## Tier-2 (baca sesuai kebutuhan)
| path | isi |
|---|---|
| `playbooks/recon-osint/web2-recon/` | pipeline eksekusi kanonik |
| `playbooks/recon-osint/recon-and-methodology/` | ladder teknik + urutan manual |
| `playbooks/recon-osint/hunt-subdomain/` + `subdomain-takeover/` | takeover saat enum |
| `playbooks/whitebox/supply-chain-attack-recon/` | kalau scope termasuk GitHub org/paket |

## Jangan
- Kirim subspaces dari wordlist besar ke host ber-WAF (pasti diblok).
- Simpan output mentah di konteks; tulis ke file.
- Jalankan nuclei `-severity info` dulu — itu noise, bukan temuan.
