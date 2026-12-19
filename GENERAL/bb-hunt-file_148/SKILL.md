---
name: bb-hunt-file
description: File upload (RCE/XSS/SSRF/traversal), LFI/RFI/path traversal, log poisoning, PHP filter chain, zip-slip, object access lewat endpoint download.
---

# File Access Hunting

## Upload
1. **Batas yang diuji** — ekstensi, MIME, magic bytes, ukuran, nama file, path.
2. **Bypass** — double extension (`shell.php.jpg`), `.phtml`, `.phar`, null byte, case, MIME spoof,
   magic bytes valid + payload, `.htaccess`/`web.config`, SVG dengan script.
3. **Efek** — eksekusi server, XSS tersimpan, SSRF dari parser, traversal lewat nama file.
4. **Bukti**: file benar-benar dapat dieksekusi/dibaca. **Jangan tinggalkan webshell** — hapus setelah bukti
   (kalau ada endpoint hapus), atau cukup buktikan eksekusi non-persistent.

## LFI / Path traversal
```bash
# traversal dasar (file non-sensitif dulu)
curl -s "https://$HOST/download?file=../../../../etc/hostname"
# encoding & bypass filter: %2e%2e%2f, ....//, ..%00, double-encode
```
- **php://filter** → baca source (`convert.base64-encode/resource=index.php`).
- **Log poisoning** → RCE hanya kalau terbukti dan diizinkan; bukti minimal.
- **Wrapper** — `data://`, `expect://`, `phar://` (deser).
- **RFI** — hanya ke OAST/host sendiri.

## Zip-slip / archive
- Upload ZIP dengan entry `../../` → tulis di luar direktori.
- Bukti: file muncul di path yang tidak seharusnya (bukan menimpa file penting).

## Gate 0
- Upload: akses ke file yang diunggah **dan** efeknya (eksekusi/render).
- LFI: isi file terbaca, bukan sekadar error path.
- Traversal: bandingkan dengan path normal (kontrol).

## Tier-2
`playbooks/web-access-control/{upload-insecure-files,hunt-file-upload,path-traversal-lfi,hunt-lfi,file-access-vuln,arbitrary-write-to-rce}/`,
`knowledge/PayloadsAllTheThings/{Upload Insecure Files,File Inclusion,Directory Traversal,Zip Slip}/`.

## Batas
- Jangan menulis ke direktori sistem target.
- Jangan menimpa file milik pengguna lain.
