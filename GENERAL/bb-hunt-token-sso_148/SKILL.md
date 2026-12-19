---
name: bb-hunt-token-sso
description: JWT crypto/claim abuse, OAuth2/OIDC misconfiguration (redirect_uri, state, PKCE), SAML assertion/signature — jalur ATO lewat token & SSO.
---

# Token & SSO Hunting

## JWT
1. **Decode** header+payload tanpa verifikasi; catat `alg`, `kid`, klaim peran.
2. **alg=none** — kirim ulang tanpa signature (server yang salah konfigurasi akan terima).
3. **Weak secret** — kalau HS256, coba wordlist kecil (hashcat/jwt_tool kalau ada); jangan brute besar.
4. **Key confusion** — RS256 → HS256 dengan public key sebagai secret.
5. **Claim abuse** — ubah `sub`, `role`, `tenant`, `email`, `exp`; cek apakah resource server percaya.
6. **Header injection** — `kid` path traversal/SQLi, `jku`/`x5u` ke host kita.
7. **Gate**: token diterima **resource server** (bukan cuma decode). Tunjukkan request yang berhasil.

## OAuth2 / OIDC
1. **redirect_uri** — path traversal, subdomain, `@`, parameter tambahan, wildcard, open redirect.
2. **state/nonce** — absen atau tidak diverifikasi → CSRF login.
3. **PKCE** — downgrade/absence pada public client.
4. **Token leakage** — di Referer, URL fragment, log, response_type=token.
5. **Mix-up / issuer confusion** — dua IdP, token dari IdP lain diterima.
6. **Gate**: dapat kode/token milik akun test kita di klien penyerang.

## SAML
1. Decode `SAMLResponse` (base64 → XML).
2. Signature wrapping, comment injection, XXE, assertion tanpa signature.
3. Ubah `NameID`/atribut; cek apakah diterima.
4. **Gate**: login sebagai user lain di SP.

## Tool
`jwt_tool`, `hashcat`, `python3` (re-sign/re-wrap XML), `curl` untuk chain authorize→token→callback.
Kalau tool tidak ada → harness Python sendiri.

## Tier-2
`playbooks/auth/{hunt-jwt-crypto,jwt-oauth-token-attacks,hunt-oauth,oauth-oidc-misconfiguration,hunt-saml,saml-sso-assertion-attacks,api-auth-and-jwt-abuse}/`,
`knowledge/PayloadsAllTheThings/{JSON Web Token,OAuth Misconfiguration,SAML Injection}/`.

## Jangan
- Menyimpan token asli di evidence — redaksi (`Bearer [REDACTED]`).
- Menguji IdP pihak ketiga (Google/Microsoft) — itu di luar scope, hanya aplikasi target.
