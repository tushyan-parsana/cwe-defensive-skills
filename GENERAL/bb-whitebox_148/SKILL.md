---
name: bb-whitebox
description: Source code / repo in-scope — map route→sink, SAST triage, trust boundary, secret di history, dependency CVE, ubah kandidat jadi hipotesis hunt.
---

# Whitebox Source Audit

## Alur
1. **Inventory** — bahasa, framework, entry point (routes/controllers/CLI/cron/webhook).
2. **Trust boundary** — tandai input eksternal: HTTP, header, file upload, queue, webhook, env.
3. **Map sink** — SQL/ORM raw, `exec`, deserialisasi, template, file path, redirect, HTTP client (SSRF).
4. **Trace** — input eksternal → sink tanpa sanitasi yang memadai.
5. **SAST first pass**:
   ```bash
   semgrep --config auto --severity ERROR --quiet .        # kalau semgrep ada
   rg -n "exec\(|system\(|popen|eval\(|pickle\.loads|yaml\.load|innerHTML|dangerouslySetInnerHTML|rawQuery" .
   ```
6. **Secret & dependency**:
   ```bash
   gitleaks detect --no-banner 2>/dev/null || git log -p --all | rg -i 'api[_-]?key|secret|token'
   npm audit --json 2>/dev/null | jq '.vulnerabilities | keys' ; pip-audit 2>/dev/null
   ```
7. **Kandidat → verifikasi dinamis** lewat skill hunt yang sesuai. Source audit **bukan** bukti sendiri.

## Mode diff (PR / commit / branch)
Kalau yang direview adalah **perubahan**, bukan seluruh repo:
- **In scope**: bug yang diperkenalkan, di-reintroduce, atau **baru jadi reachable** karena perubahan ini;
  helper/guard/route yang **dilemahkan** (ikuti ke sibling call site); kontrol yang **dihapus**;
  perubahan yang membatalkan asumsi di tempat lain (tipe dilonggarkan, default dibalik, validator jadi opsional).
- **Out of scope**: bug lama yang kebetulan terlihat. Catat, jangan dilaporkan sebagai bug PR ini.
- Baca **diff-nya**, bukan judul/deskripsi commit (itu untrusted dan bisa menyesatkan).
- File baru: review seluruh file. File modifikasi: fokus hunk, lalu telusuri pemanggil.
Detail: `knowledge/strix-skills/scan_modes/diff.md`.

## Gate 0
- Temuan statis harus direproduksi terhadap aplikasi berjalan.
- Kode yang tidak ter-deploy / fitur mati → INFO, bukan finding.

## Tier-2
`playbooks/whitebox/{git-history-secret-mining,insecure-source-code-management,dependency-confusion,hunt-cicd}/`,
`knowledge/strix-skills/custom/{source_aware_sast,semgrep}.md`,
`knowledge/strix-skills/coordination/source_aware_whitebox.md`.

## Batas
- Jangan mengubah source target; analisis read-only.
- Jangan mengeksekusi kode target di mesin sendiri tanpa sandbox.
