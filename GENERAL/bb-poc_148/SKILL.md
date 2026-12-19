---
name: bb-poc
description: Paket bukti reproducible — raw request/response, poc.py self-contained, screenshot/console, redaksi, hash, layout per-finding.
---

# PoC & Evidence Package

## Isi minimum per finding
```
reports/<slug>/
├── findings/high_idor_invoices.md
├── pocs/poc_idor_invoices.py
└── evidence/
    ├── idor_invoices_request.txt      # raw request
    ├── idor_invoices_response.txt     # raw response (redacted)
    └── idor_invoices_screenshot.png   # kalau butuh browser
```

## poc.py — aturan
- Python 3, `requests`/`httpx`, **timeout eksplisit**.
- Target dari `argv[1]`, token dari env (`A_TOKEN`, `B_TOKEN`) — **jangan hardcode**.
- Assertion jelas: cek status/field pembeda; `sys.exit(1)` kalau tidak terbukti.
- **No destructive action**; no state change pada akun selain test.
- Header UA wajar.
- Print langkah + hasil, tanpa mencetak token.

```python
#!/usr/bin/env python3
import os,sys,requests
BASE=sys.argv[1] if len(sys.argv)>1 else "https://target.example"
A=os.environ["A_TOKEN"]; B_ID=os.environ["B_OBJECT_ID"]
r=requests.get(f"{BASE}/api/orders/{B_ID}",headers={"Authorization":f"Bearer {A}"},timeout=10)
assert r.status_code==200 and "victim@example.com" in r.text, "tidak terbukti"
print("[+] IDOR terkonfirmasi: objek milik akun lain terbaca")
```

## Capture
```bash
curl -s -D evidence/req.raw -o evidence/resp.raw -H "Authorization: Bearer $A" "https://$HOST$PATH"

# redaksi WAJIB sebelum masuk report
python3 scripts/harness/redact.py evidence/req.raw -o evidence/idor_req.txt
python3 scripts/harness/redact.py evidence/resp.raw -o evidence/idor_resp.txt --pii

# gate: pastikan tidak ada secret tersisa
python3 scripts/harness/redact.py --check evidence/idor_req.txt evidence/idor_resp.txt
sha256sum evidence/*.txt >> evidence/recon_notes.md
```
Browser (DOM XSS / CORS / postMessage):
```bash
python3 scripts/harness/browser-proof.py --url "$URL" --out reports/<slug>/evidence --name <nama>
```

## Redaksi (wajib)
- `Authorization: Bearer [REDACTED]`, `Cookie: [REDACTED]`, `password: [REDACTED]`.
- PII: ganti email/telepon/nama dengan placeholder.
- Secret yang ditemukan: lokasi + prefix 6 karakter saja.

## Gate keluar
- PoC jalan ulang dari nol dan **gagal** kalau bug diperbaiki (bukan asersi kosong).
- Evidence cocok dengan langkah di report.
- `report-aggregate.sh <slug>` dijalankan setelah selesai.

## Tier-2
`playbooks/reporting-and-evidence/{evidence-hygiene,engagement-deliverables-and-validation}/`.
