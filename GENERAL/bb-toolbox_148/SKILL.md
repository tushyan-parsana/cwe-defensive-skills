---
name: bb-toolbox
description: Pintu on-demand ke 216 playbook + 190MB corpus + payload index — cari teknik/payload, cek tool apa yang benar-benar ada di mesin, resolusi path.
---

# Knowledge & Toolbox

## Cari pengetahuan (offline, cepat)
```bash
kb-search.sh "indirect idor reference chain" --limit 3
kb-search.sh "request smuggling CL.TE" --limit 5
```
Wrapper sudah cd ke root config (binary aslinya resolusi relatif cwd — jangan panggil langsung).

Alternatif presisi (lebih murah untuk pola eksak):
```bash
rg -n "prototype pollution gadget" knowledge/ playbooks/ | head -20
rg -n "redirect_uri" knowledge/PayloadsAllTheThings/OAuth\ Misconfiguration/
```

## Peta isi
| sumber | isi | query |
|---|---|---|
| `playbooks/INDEX.md` | 216 playbook per domain | baca tabel |
| `playbooks/` | teknik + ladder per kelas | `rg`/Read by path |
| `knowledge/hacktricks/` | 1154 md, metodologi & web/API/cloud/mobile | `rg` |
| `knowledge/PayloadsAllTheThings/` | 67 topik payload | `rg` |
| `knowledge/hack-skills/` | playbook + `attack-surface-mapping` + `TEST_MATRIX`/`SOURCE_LEAK`/`CODE_AUDIT`/`EVIDENCE_REPORT` | `jq` |
| `knowledge/Claude-BugHunter/` | 83 `hunt-*` (report-grounded) + 37 pattern file `docs/disclosed-reports/` | `rg` |
| `knowledge/strix-skills/` | 9 skill: `web-app-penetration-testing`, `api-security-testing`, `owasp-top-10` | `rg` |
| `knowledge/claude-red-web/` | 4 pelengkap web: `waf-bypass`, `prototype-pollution`, `graphql-advanced`, `api-fuzzing` (MIT, SnailSploit) | Read |
| `knowledge/derived/payout-intel.md` | 70 kelas report-grounded, 1122 laporan publik | baca tabel |

## Cek tool yang benar-benar ada
```bash
for t in subfinder httpx katana gau nuclei ffuf feroxbuster dalfox nmap sqlmap waybackurls interactsh-client amass dnsx naabu arjun gf jwt_tool; do
  printf '%-20s %s\n' "$t" "$(command -v $t || echo MISSING)"
done
```
Yang MISSING → jangan ditulis sebagai langkah wajib. Pakai fallback (`bb-recon-fallback`) atau `curl`+`python3`.

## Payload index
`playbooks/methodology/security-arsenal/` — index payload & bypass. Buka saat butuh tabel,
bukan di awal sesi (29KB).

## Harness deterministik (`scripts/harness/`)
| script | fungsi |
|---|---|
| `diff.py` | dual-account differential (IDOR/BOLA), scope-aware |
| `redact.py` | buang token/cookie/JWT/email dari evidence (`--check` = gate) |
| `scope-draft.py` | teks policy → draft `active.yaml` (authorized: false) |
| `browser-proof.py` | dialog/console/screenshot untuk DOM XSS & CORS |
| `oast.sh` | sesi interactsh: start/domain/poll/stop |
| `coverage.py` | ledger surface→outcome; `ruled_out` wajib sebut kontrol |
| `diff.py` | **dual-account IDOR/BOLA** — wajib dipakai kalau ada 2 akun |
| `program-finder.py` | deteksi program in-house/VDP (`security.txt`, halaman policy, link platform) |

## Pipeline report publik (`scripts/research/`)
Ambang: harvest laporan disclosed → klasifikasi → deteksi gap → draft pola.
```bash
python3 scripts/research/harvest_h1.py --sort bounty --limit 50   # metadata + snippet publik
python3 scripts/research/report_coverage.py                       # -> gaps.md: kelas yang belum tercakup
python3 scripts/research/draft_patterns.py --skill hunt-idor      # skeleton, bukan isi final
python3 scripts/research/verify_citations.py                      # cek sitasi cocok dengan isinya
```
Batas yang jujur: body penuh butuh `--h1-cookie` (login); Bugcrowd metadata-only; Intigriti tanpa feed publik.
Jangan pernah menyalin verbatim — ambil pola + sitasi URL, generalisasi target menjadi `target.com`.

## Aturan
- Baca playbook **by path** saat butuh. Jangan muat semua.
- `kb-search` hasilnya snippet, bukan jawaban — verifikasi konteks sebelum dipakai.
- Corpus bisa berisi path lama (`/workspace/...`) — itu referensi upstream, bukan path kita.
