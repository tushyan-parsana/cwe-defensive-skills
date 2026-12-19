---
name: bb-report-client
description: Deliverable client pentest — executive summary, findings matrix, per-finding Observation/Impact/Recommendation, remediation roadmap, retest.
---

# Client Pentest Report

## Struktur
1. **Executive Summary** — 1 halaman, bahasa non-teknis: risiko utama, skor keseluruhan, prioritas.
2. **Scope & Methodology** — aset, periode, mode (blackbox/greybox/whitebox), batasan.
3. **Findings Matrix** — severity, judul, endpoint, status (open/fixed), referensi.
4. **Per finding**:
   - **Observation** — apa yang diamati (fakta, bukan opini)
   - **Impact** — konsekuensi bisnis + teknis
   - **Evidence** — langkah repro + lampiran redacted
   - **Recommendation** — perbaikan spesifik + referensi (CWE/OWASP)
5. **Remediation Roadmap** — quick wins, jangka menengah, struktural.
6. **Retest** — apa yang akan diverifikasi ulang.

## Format
- Report client: **English** kecuali diminta lain (default sama dengan BB).
- Setiap finding punya ID stabil (`F-01`) supaya mudah dirujuk di retest.
- Severity konsisten dengan CVSS di finding.

## Coverage (ruang negatif — wajib untuk report client)
Report yang hanya berisi temuan terasa "kurang" bagi client. Yang membuatnya dipercaya:
**apa yang diuji dan bagaimana ditutup**.

```bash
python3 scripts/harness/coverage.py report --slug <slug> --write   # -> reports/<slug>/COVERAGE.md
```
Sertakan tabel coverage di report: `confirmed` / `ruled_out` / `open_proof_gap`.
`open_proof_gap` **wajib** muncul sebagai keterbatasan — jangan diklaim aman.
Sebut kontrol yang menutup (`ruled_out`) sebagai bukti area itu benar-benar diperiksa.

## Sumber data
- `reports/<slug>/findings/*.md` + `metadata.json` (hasil `report-aggregate.sh`).
- Jangan menulis manual ringkasan yang bertentangan dengan finding.

## Gate keluar
- Semua finding CONFIRMED punya PoC/evidence.
- Matrix cocok dengan file findings (jumlah & severity).
- `report-aggregate.sh <slug>` sudah dijalankan.

## Tier-2
`playbooks/reporting-and-evidence/{redteam-report-template,engagement-deliverables-and-validation}/`.
