---
name: bb-hunt-mobile
description: Lapisan mobile dari program web/app — APK/IPA, decompile, secret & API base URL, SSL pinning bypass, exported component, deep link, lalu uji backend-nya.
---

# Mobile & Mobile-backend

## Cakupan
Hanya app milik target yang tercantum di scope. App pihak ketiga (mis. app Google) bukan target.

## Akuisisi & statis
```bash
# APK dari sumber publik/situs resmi; IPA butuh perangkat/decrypt (di luar cakupan umum)
apktool d app.apk -o recon/$SLUG/apk          # kalau ada
jadx -d recon/$SLUG/jadx app.apk              # kalau ada
rg -n -i 'api[_-]?key|secret|token|firebase|https?://' recon/$SLUG/jadx | head -50
```
Cari: base URL API (sering beda dari web), Firebase config, JWT hardcoded, endpoint admin.

## Dinamis
- SSL pinning bypass: frida/objection kalau ada; kalau tidak, catat sebagai keterbatasan.
- Proxy mitmproxy/Burp; cek traffic yang tidak lewat web.
- Exported component (`android:exported="true"`), deep link/Universal Link → IDOR/open redirect.

## Backend
Endpoint mobile biasanya:
- versi API lama tanpa hardening web
- auth token berbeda (long-lived)
- object ID lebih mudah dienumerasi
→ lanjut ke `bb-hunt-access`, `bb-hunt-api`.

## Gate 0
- Secret: benar-benar dipakai (bukan placeholder/demo key).
- Deep link: membuka layar internal tanpa auth atau membocorkan parameter.
- Backend: bukti akses data, bukan hanya endpoint ditemukan.

## Tier-2
`playbooks/mobile/{apk-redteam-pipeline,android-pentesting-tricks,ios-redteam-pipeline,ios-pentesting-tricks,mobile-ssl-pinning-bypass}/`,
`knowledge/hacktricks/src/mobile-pentesting/`, `knowledge/PayloadsAllTheThings/API Key Leaks/`.

## Batas
- Jangan memodifikasi app publik atau mendistribusikan ulang.
- Jangan menyerang backend di luar scope.
