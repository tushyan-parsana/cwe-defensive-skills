---
name: bb-hunt-api
description: REST/GraphQL/gRPC — verb tampering, mass assignment, versi shadow/zombie, SPA-hidden API, introspection, batching, node/mutation IDOR.
---

# API Hunting

## REST
1. **Inventaris** dari `bb-surface` (OpenAPI/Swagger kalau ada).
2. **Method matrix** — GET/POST/PUT/PATCH/DELETE pada tiap endpoint; cek method yang "tidak didokumentasikan".
3. **Field exposure** — GET mengembalikan field sensitif (token, internal id, PII) yang tidak dipakai UI.
4. **Mass assignment** — kirim field tambahan (`role`, `tenant_id`, `verified`).
5. **Version drift** — `/v1` vs `/v2`; endpoint lama tanpa auth.
6. **Auth per endpoint** — object-level & function-level (→ `bb-hunt-access`).

## GraphQL
1. **Introspection** — kalau terbuka, ambil schema; kalau tertutup, coba field suggestion/`clairvoyance` (kalau ada).
2. **Batching** — array query untuk bypass rate limit / brute OTP.
3. **IDOR** — `node(id:)` dengan GID milik user lain; mutation dengan ID objek lain.
4. **Hidden field** — field ada di schema tapi tidak di UI (admin-only, internal).
5. **Error leak** — pesan error mengungkap tipe/relasi.

## gRPC
- Reflection terbuka → daftar service/method.
- Metadata auth yang lemah; `grpcurl` kalau ada.

## Gate 0
- Respons berisi data objek lain / aksi berhasil untuk peran yang tidak semestinya.
- GraphQL: buktikan data milik user lain, bukan sekadar introspection terbuka (itu INFO).

## Tier-2
`playbooks/api/{api-sec,api-recon-and-docs,hunt-graphql,hunt-grpc,hunt-shadow-api,hunt-spa-api,hunt-fintech-graphql}/`,
`knowledge/PayloadsAllTheThings/GraphQL Injection/`,
`knowledge/strix-skills/protocols/graphql.md`.

## Jangan
- Menjalankan introspection masal ke setiap host (bisa kena rate/WAF).
- Mengubah data lewat mutation kecuali pada akun test.
