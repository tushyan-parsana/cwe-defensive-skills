---
name: bb-hunt-auth
description: Authentication & session — login bypass, registrasi, reset/recovery, MFA, session fixation, ATO taxonomy, brute-force/rate-limit scope, CAPTCHA.
---

# Auth & Session Hunting

## Signal
- Form login/register/reset, endpoint `/oauth`, `/sso`, `/verify`, `/magic`.
- Token di cookie/URL/localStorage, `Set-Cookie` tanpa flag, session yang tidak invalidate saat logout.
- Perbedaan respons login (user ada vs tidak) → enumeration.

## Checklist
1. **Enumeration** — register/reset: pesan & timing beda untuk email terdaftar.
2. **Rate limit & lockout** — hitung threshold. Bukti cukup: beberapa request lalu 429/lock; **jangan** brute paksa.
3. **Password reset** — token entropy, reuse, expiry, host header poisoning (→ `bb-hunt-edge`),
   reset link bocor via Referer, token bisa dipakai lintas user.
4. **Registration** — email verify bypass, role di body, tenant auto-join.
5. **Session** — fixation (token tidak berubah setelah login), tidak invalidate setelah logout,
   cookie tanpa `HttpOnly/Secure/SameSite`, session lintas device.
6. **MFA** — kode bisa di-bypass (respons bisa dilewati), OTP tidak expire, OTP dapat di-brute tanpa limit,
   backup code predictable, MFA tidak diminta di endpoint sensitif.
7. **Account lifecycle** — email change tanpa verify, delete tanpa re-auth, unlink provider.
8. **ATO taxonomy** — petakan jalur: reset poisoning, OAuth misconfig, JWT, XSS+CSRF, session leak.

## Gate 0
- Bukti harus end-to-end: login sebagai penyerang lalu dapat akses akun korban (akun test sendiri).
- Untuk rate-limit: tunjukkan threshold + respons 429/lock, bukan "sepertinya bisa brute".

## Tier-2
`playbooks/auth/{hunt-auth-bypass,authentication,authbypass-authentication-flaws,hunt-session,hunt-mfa-bypass,hunt-forgot-password,hunt-ato,hunt-brute-force,hunt-captcha-bypass}/`,
`skills/bb-auth-defenses/` (matrix defense + lockout), `skills/bb-account-abuse/` (abuse non-ATO).

## Batas
- Brute force hanya untuk mengukur threshold, dengan rate rendah; berhenti setelah terbukti.
- Jangan menyentuh akun pengguna nyata; pakai akun test yang operator sediakan.
