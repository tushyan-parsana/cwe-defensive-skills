---
name: bb-hunt-edge
description: Host header injection, web cache poisoning/deception, HTTP request smuggling (CL.TE/TE.CL/H2), HTTP/2 attacks, parameter pollution, WAF bypass.
---

# Edge / Infrastructure Hunting

## Host header
1. Kirim `Host: attacker.example` / `X-Forwarded-Host` / `X-Forwarded-For` / `X-Original-URL`.
2. Efek yang dicari: reset link poisoning, cache poisoning, routing ke vhost lain, redirect absolut.
3. Bukti: link/token berisi host penyerang **dan** benar-benar dipakai sistem.

## Cache poisoning
1. Identifikasi cache key (header/query yang di-ignore).
2. Kirim unkeyed header berbahaya → cek apakah respons ter-cache untuk user lain.
3. **Hati-hati**: poisoning bisa memengaruhi pengguna nyata. Uji di path unik (`/x-test-<rand>`),
   bukan homepage, dan segera verifikasi dengan cache-buster.
4. Web cache deception: path statis (`/account/x.css`) di-cache → data user terbaca orang lain.

## Request smuggling
- Varian: CL.TE, TE.CL, TE.TE obfuscation, H2.CL, H2.TE, h2c.
- Tool: `smuggler`/`h2csmuggler` kalau ada; kalau tidak, raw socket Python
  (`curl --http2-prior-knowledge` untuk probe awal).
- **Batas keras**: smuggling bisa merusak request pengguna lain. Lakukan hanya di path/endpoint sendiri,
  jumlah percobaan minimal, dan berhenti saat ada tanda anomali. Kalau ragu → jangan.
- Bukti: respons kedua request tercampur (differential), tanpa memengaruhi user nyata.

## HPP
- Duplikasi parameter (`?id=1&id=2`), parameter di query+body+header; cek mana yang dipakai backend vs WAF.

## WAF bypass
- Encoding, case, komentar SQL, content-type mismatch, chunked, unicode.
- Gunakan setelah ada bug nyata yang terblokir — **bukan** untuk memindai lebih keras.

## Gate 0
- Differential yang konsisten (2x), dengan kontrol.
- Cache: buktikan respons ter-cache berasal dari injeksi kita.
- Smuggling: bukti di request kita sendiri, bukan korban.

## Tier-2
`playbooks/web-edge/{http-host-header-attacks,hunt-host-header,web-cache-deception,hunt-cache-poison,request-smuggling,hunt-http-smuggling,http2-specific-attacks,http-parameter-pollution,waf-bypass-techniques}/`,
`knowledge/hacktricks/src/pentesting-web/{http-request-smuggling,cache-deception}/`.
