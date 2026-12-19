---
name: bb-hunt-cloud
description: Eksposur cloud/aset dari kerja web — bucket publik, secret di JS/git history, CI, dependency confusion, namespace squatting.
---

# Cloud & Asset Exposure

## Bucket / storage
1. Identifikasi nama bucket dari JS, config, error, DNS (`*.s3.amazonaws.com`, `storage.googleapis.com`).
2. Uji **anonim read** saja (`--no-sign-request` untuk AWS CLI bila ada; kalau tidak, `curl`).
3. Bukti: satu objek non-sensitif terbaca + policy yang jelas (listing terbuka = lebih kuat).
4. **Jangan** mengunduh massal atau mengubah isi.

## Secret di JS / repo / history
```bash
rg -o -i '(api[_-]?key|secret|token|password)["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"']{8,}' recon/$SLUG/js/ | head
git log -p --all 2>/dev/null | rg -i 'api[_-]?key|secret|token' | head
```
- Catat **lokasi + prefix 6 karakter**; jangan simpan nilai penuh.
- Verifikasi bahwa secret masih valid? **Tidak** — cukup laporkan paparan; uji validitas bisa melanggar policy.

## CI / supply chain
- Workflow yang mengeksekusi PR dari fork dengan secret.
- Dependency confusion: paket internal di registry publik (bukti: nama paket terdaftar, bukan eksploitasi).
- Namespace squatting (npm/PyPI) — bukti kepemilikan namespace.

## Gate 0
- Bucket: objek nyata terbaca anonim.
- Secret: string yang jelas kredensial + konteks penggunaannya; bukan placeholder.
- Supply chain: konfirmasi paket publik dengan nama internal.

## Tier-2
`playbooks/cloud-asset/{hunt-cloud-misconfig,cloud-iam-deep,kubernetes-pentesting}/`,
`playbooks/whitebox/{hunt-source-leak,insecure-source-code-management,dependency-confusion,supply-chain-attack-recon,hunt-cicd,git-history-secret-mining}/`,
`knowledge/strix-skills/cloud/`.

## Batas
- Read-only. Tidak ada perubahan ACL, objek, atau repo.
- Jangan menyentuh data pelanggan; satu sampel cukup untuk bukti.
