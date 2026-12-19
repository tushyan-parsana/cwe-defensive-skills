---
name: bb-surface
description: Peta attack surface yang benar-benar dipakai hunting — endpoint, parameter, bundle JS, docs API, versi shadow, manifest terprioritas per (endpoint,param,class).
---

# Attack Surface Mapping

## Input
`recon/<slug>/{live.txt,urls.txt}` dari `bb-recon`.

## Yang dicari
1. **Endpoint** — crawl, sitemap, robots, route JS, form action, fetch/XHR di bundle.
2. **Parameter** — query string, body JSON, header kustom, GraphQL arg, path segment.
3. **Dokumentasi API** — `/swagger`, `/openapi.json`, `/api-docs`, `graphql` introspection.
4. **Aset tersembunyi** — source map (`*.js.map`), `__NEXT_DATA__`, endpoint di bundle
   yang tidak ada di UI, versi API lama (`/v1` vs `/v2`).
5. **Peran** — endpoint mana yang butuh auth, mana yang menerima object ID.

## Perintah (pakai yang ada)
```bash
# crawl + parameter-bearing
katana -list recon/$SLUG/live.txt -d 3 -jc -rate-limit 8 -delay 1000 -o recon/$SLUG/urls_deep.txt
grep -E '\?' recon/$SLUG/urls.txt | sort -u > recon/$SLUG/params.txt

# bundle JS
mkdir -p recon/$SLUG/js
grep -oE 'https?://[^"'"'"' ]+\.js[^"'"'"' ]*' recon/$SLUG/urls.txt | sort -u > recon/$SLUG/js/list.txt
# unduh bundle, lalu cari endpoint & secret:
# rg -o '(https?:)?//[a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]*' ; rg -i 'api[_-]?key|token|secret|authorization'

# docs API
for p in swagger.json openapi.json api-docs v3/api-docs; do curl -s -o /dev/null -w "%{http_code} $p\n" "https://$HOST/$p"; done
```
`arjun`/`paramspider` kalau terpasang; kalau tidak, pakai daftar parameter dari `bb-toolbox`.

## Output — manifest
`recon/<slug>/surface.md`, tabel:
| endpoint | method | param | auth? | class kandidat | confidence |
|---|---|---|---|---|---|
| `/api/v1/invoices/{id}` | GET | id | ya | IDOR/BOLA | tinggi |
| `/api/upload` | POST | file | ya | file upload | sedang |

## Prasyarat: surface tanpa auth ≠ surface lengkap

Endpoint yang hanya muncul **setelah login** tidak terlihat dari crawl anonim.
Kalau ada akun test, jalankan recon browser **dengan sesi**:

```bash
# login dulu, simpan state
python3 scripts/harness/recon-browser.py --url https://app.target/login \
  --fill "#user=$U" --fill "#pass=$P" --click "button[type=submit]" \
  --out recon/<slug>/browser-auth --wait 5
```
Bandingkan jumlah endpoint anonim vs terautentikasi. Selisihnya = attack surface
utama (IDOR, BOLA, privilege escalation) yang tidak akan terlihat tanpa akun.

Catat di `surface.md`: berapa endpoint **anonim** vs **terautentikasi**.

## Browser-driven recon (SPA / app ber-JS)
Untuk app yang render via JS, `curl`/katana tidak melihat endpoint sebenarnya.
```bash
python3 scripts/harness/recon-browser.py --url https://app.target --out recon/<slug>/browser \
    --wait 3 --click "button.login" --fill "#user=test@example.com"
```
Yang didapat: request **xhr/fetch** (endpoint tersembunyi), localStorage/sessionStorage
(token, api base), form + field tersembunyi, route SPA, console error.
Semua host keluar dicek ke scope — yang di luar scope **dilaporkan, tidak diuji**.

## Gate keluar
- Manifest terurut confidence; tiap baris menunjuk skill hunt yang sesuai.
- Endpoint tanpa parameter **tetap dicatat** (bisa jadi auth/logic/host-header).
- Catat baseline response untuk 3 endpoint teratas (pembanding nanti).

## Tier-2
`playbooks/api/api-recon-and-docs/`, `playbooks/web-client/hunt-dom/`,
`playbooks/api/hunt-spa-api/`, `playbooks/api/hunt-shadow-api/`, `playbooks/whitebox/hunt-source-leak/`.
