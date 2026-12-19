---
name: bb-hunt-ssti-xxe-deser
description: Server-side template injection (semua engine), XXE (file/SVG/DOCX/SOAP/blind), dan insecure deserialization (Java/PHP/Python/.NET/Ruby).
---

# SSTI / XXE / Deserialization

## SSTI
1. **Polyglot probe** ke setiap input yang dirender: `${7*7}`, `{{7*7}}`, `<%= 7*7 %>`, `#{7*7}`, `@{7*7}`.
2. **Fingerprint engine** dari hasil (49 = evaluasi; error = engine tertentu).
3. **Eskalasi**: object access → `config`, `__class__`, `self`; sandbox escape.
4. **Bukti minimal**: hasil evaluasi aritmatika atau `id`/OAST — bukan dump environment.

## XXE
1. **Classic** — `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>` (file non-sensitif).
2. **Blind/OAST** — external DTD ke `interactsh-client`.
3. **Vektor** — body XML, SVG upload, DOCX/XLSX, SOAP, SAML (→ `bb-hunt-token-sso`).
4. **Filter bypass** — parameter entity, encoding, UTF-16, XInclude.

## Deserialization
1. **Identifikasi** — cookie/base64/Java serialized (`rO0AB`), PHP `O:`, Python pickle, .NET `AAEAAAD`.
2. **Tool kalau ada** — `ysoserial`, `phpggc`, `ysoserial.net`.
3. **Kalau tidak ada** — cari kelas/gadget dari source atau dependency, atau buktikan error deserialization
   (stack trace kelas) dulu; RCE hanya kalau benar-benar tercapai.
4. **PHP filter chain** — untuk LFI→RCE (lihat `bb-hunt-file`).

## Gate 0
- SSTI: output 49 **atau** eksekusi terbukti; reflection mentah bukan temuan.
- XXE: isi file/OAST callback berasal dari server target.
- Deser: ada eksekusi atau setidaknya gadget chain yang terverifikasi, bukan "sepertinya rentan".

## Tier-2
`playbooks/web-injection/{ssti-server-side-template-injection,hunt-ssti,xxe-xml-external-entity,hunt-xxe,deserialization-insecure,hunt-deserialization,hunt-rce}/`,
`knowledge/PayloadsAllTheThings/{Server Side Template Injection,XXE Injection,Insecure Deserialization}/`.

## Batas
- Jangan menulis file ke target; jangan meninggalkan webshell.
- OAST hanya milik sendiri (`interactsh-client`).
