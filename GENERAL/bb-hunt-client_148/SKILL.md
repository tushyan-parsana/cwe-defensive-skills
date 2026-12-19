---
name: bb-hunt-client
description: XSS (reflected/stored/DOM), HTML injection, dangling markup, CSP bypass, prototype pollution, CSRF, CORS, clickjacking — bug sisi browser dengan bukti eksekusi.
---

# Client-side Hunting

## XSS
1. **Reflection map** — di mana input muncul: HTML, atribut, JS string, URL, DOM sink.
2. **Context payload** — sesuaikan: `<script>`, event handler, `javascript:`, template literal.
3. **DOM** — cari sink: `innerHTML`, `document.write`, `eval`, `location`, `postMessage`; telusuri source.
4. **Stored** — kirim ke field yang tampil ke user lain (profil, komentar, nama file); verifikasi di konteks korban.
5. **Bukti** — eksekusi nyata: `alert`/console log/`fetch` ke OAST **di browser target**, screenshot + console.
   Reflection saja **bukan** temuan.

Tool: `dalfox` (kalau ada), dan bukti browser deterministik:
```bash
python3 scripts/harness/browser-proof.py \
  --url 'https://app.example.com/search?q=<img src=x onerror=alert(1)>' \
  --out reports/<slug>/evidence --name domxss
```
Menangkap dialog (alert), console, page error, screenshot, JSON. Exit 3 = dialog terpicu.

## CSP bypass
- Cari JSONP endpoint, `unsafe-inline`/`unsafe-eval`, whitelist CDN yang bisa di-host,
  `base-uri` tidak diset, nonce reuse. Bukti: script jalan walau CSP aktif.

## Prototype pollution
- Client: `?__proto__[x]=y`, `constructor[prototype]`; cek gadget (DOM XSS, `srcdoc`).
- Server: JSON merge ke `__proto__` → perilaku/RCE (lihat `bb-hunt-ssti-xxe-deser`).
- Bukti: perilaku berubah (bukan sekadar `Object.prototype` tercemar).

## CSRF
- Endpoint state-changing tanpa token/Origin check; `SameSite=None`; subdomain sibling.
- Bukti: HTML PoC yang mengubah state akun test.

## CORS
- `Origin: https://evil.example` → `Access-Control-Allow-Origin` memantul + `Allow-Credentials: true`.
- Bukti: baca respons terautentikasi dari origin penyerang (harness Playwright).

## Clickjacking
- Frame-able (`X-Frame-Options`/`frame-ancestors` absen) **dan** ada aksi sensitif.
- Tanpa aksi sensitif = INFO, bukan finding.

## Gate 0
- XSS: eksekusi terbukti di browser (screenshot/console), bukan "payload muncul di response".
- CORS: data sensitif benar-benar terbaca.
- CSRF: state benar-benar berubah pada akun test.

## Tier-2
`playbooks/web-client/` (semua), `playbooks/web-edge/{hunt-cache-poison,web-cache-deception}/`,
`knowledge/PayloadsAllTheThings/{XSS Injection,Cross-Site Request Forgery,CORS Misconfiguration,Prototype Pollution,Clickjacking}/`.
