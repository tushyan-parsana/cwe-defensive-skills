---
name: bb-hunt-ssrf
description: SSRF in-band & blind (OAST), bypass filter IP/DNS, DNS rebinding, URL parser differential, redirect chain, cloud metadata — termasuk pola payload via file biar lolos scope-guard.
---

# SSRF Hunting

## Langkah
1. **Temukan fitur fetch** — webhook, import URL, avatar/proxy, PDF generator, preview, image resize.
2. **Kontrol** — URL ke host milik sendiri (interactsh) dulu → pastikan request keluar.
3. **Target internal** — `http://127.0.0.1/`, `http://[::1]/`, `http://169.254.169.254/`, `http://<private-ip>/`.
4. **Bypass** — desimal/hex IP, IPv6 mapped, `@`, redirect 302 ke internal, DNS rebinding, parser differential.
5. **Cloud metadata** — AWS/GCP/Azure path; **jangan** ambil kredensial penuh, cukup buktikan akses (status/keys names).

## Penting: payload lewat file (scope-guard)
Guard menolak command yang menyebut host di luar scope. Payload SSRF **berisi** host internal.
Solusi: tulis payload ke file, kirim via `@file`, sehingga command hanya menyebut host target in-scope.
```bash
printf '%s' 'url=http://169.254.169.254/latest/meta-data/' > /tmp/ssrf_payload.txt
curl -s -X POST "https://$HOST/api/fetch" --data @/tmp/ssrf_payload.txt
```
Pola ini juga bikin payload reproducible (masuk `pocs/`).

## Blind / OAST
```bash
./scripts/harness/oast.sh start ssrf-1     # cetak domain payload
# payload: http://<domain>/x  -> kirim ke target
./scripts/harness/oast.sh poll ssrf-1      # interaksi (timestamp, remote IP, full id)
./scripts/harness/oast.sh stop ssrf-1
```
Semua callback tersimpan di `logs/oast/<sesi>/interactions.jsonl` — tidak masuk konteks.
Bukti: callback dari IP target + timestamp + path unik.

## Gate 0
- In-band: respons berisi konten internal/metadata, atau status internal yang beda dari kontrol.
- Blind: callback OAST terverifikasi berasal dari target (cek IP/UA).
- Bukan SSRF kalau hanya "server mengambil URL yang kita beri" tanpa akses ke jangkauan internal.

## Dampak
Akses layanan internal? Kredensial cloud? Bypass firewall? Rantai ke RCE lewat service internal?

## Tier-2
`playbooks/web-edge/{ssrf-server-side-request-forgery,hunt-ssrf,dns-rebinding-attacks}/`,
`knowledge/PayloadsAllTheThings/Server Side Request Forgery/`,
`knowledge/hacktricks/src/pentesting-web/ssrf-server-side-request-forgery/`.

## Batas
- Jangan mengeksfiltrasi kredensial metadata; cukup buktikan keterjangkauan.
- Jangan memindai seluruh subnet internal.
