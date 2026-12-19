#!/usr/bin/env python3
"""
coverage.py — coverage ledger per engagement (inspirasi: Strix tools/coverage).

Finding menjawab "apa yang ketemu". Coverage menjawab "apa yang DIUJI, dan
bagaimana masing-masing ditutup" — ruang negatif yang bikin report client
bisa dipercaya, dan bikin kegagalan diam-diam kelihatan.

Tiga state penutupan (wajib salah satu):
  confirmed       — ada PoC / bukti reproducible
  ruled_out       — WAJIB sebut kontrol spesifik yang menutup jalur
  open_proof_gap  — plausible tapi belum terbukti, DAN tidak ada kontrol yang bisa disebut

Aturan keras: `ruled_out` tanpa `--control` DITOLAK. Itu yang mencegah
kandidat menarik ditutup diam-diam supaya meja kelihatan bersih.

Pakai:
  python3 scripts/harness/coverage.py add --slug acme --surface "GET /api/orders/{id}" \
      --class IDOR --outcome ruled_out --control "ownership check OrdersController:42" \
      --note "403 untuk objek B, repro 2x"
  python3 scripts/harness/coverage.py report --slug acme
  python3 scripts/harness/coverage.py list --slug acme --outcome open_proof_gap
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUTCOMES = ("confirmed", "ruled_out", "open_proof_gap")
SEV = ("critical", "high", "medium", "low", "info")


def path_for(slug):
    return os.path.join(ROOT, "reports", slug, "coverage.json")


def load(slug):
    p = path_for(slug)
    if not os.path.isfile(p):
        return {"slug": slug, "created": None, "entries": []}
    return json.load(open(p, encoding="utf-8"))


def save(slug, data):
    p = path_for(slug)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    data["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tmp = p + ".tmp"
    json.dump(data, open(tmp, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    os.replace(tmp, p)


def cmd_add(a):
    if a.outcome == "ruled_out" and not a.control:
        print("DITOLAK: outcome 'ruled_out' wajib menyebut --control spesifik.\n"
              "  Contoh: --control \"ownership check OrdersController:42 memeriksa user_id sebelum query\"\n"
              "  Kalau tidak bisa menyebut kontrol, pakai --outcome open_proof_gap.", file=sys.stderr)
        return 2
    if a.outcome == "confirmed" and not a.evidence:
        print("DITOLAK: outcome 'confirmed' wajib --evidence (path poc/evidence).", file=sys.stderr)
        return 2

    d = load(a.slug)
    entry = {
        "id": a.id or f"C{len(d['entries']) + 1:03d}",
        "surface": a.surface,
        "class": a.klass,
        "outcome": a.outcome,
        "control": a.control or "",
        "evidence": a.evidence or "",
        "note": a.note or "",
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    d["entries"].append(entry)
    d.setdefault("created", entry["recorded_at"])
    save(a.slug, d)
    print(f"OK {entry['id']} {entry['outcome']:<15} {entry['surface']} [{entry['class']}]")
    return 0


def cmd_list(a):
    d = load(a.slug)
    rows = [e for e in d["entries"] if not a.outcome or e["outcome"] == a.outcome]
    for e in rows:
        print(f"{e['id']:<5} {e['outcome']:<15} {e['class']:<18} {e['surface']}"
              + (f"  | control: {e['control']}" if e.get("control") else ""))
    if not rows:
        print("(kosong)")
    return 0


def cmd_report(a):
    d = load(a.slug)
    es = d["entries"]
    if not es:
        print(f"belum ada entri coverage untuk '{a.slug}'", file=sys.stderr)
        return 1
    counts = {o: sum(1 for e in es if e["outcome"] == o) for o in OUTCOMES}
    classes = {}
    for e in es:
        c = classes.setdefault(e["class"], {o: 0 for o in OUTCOMES})
        c[e["outcome"]] += 1

    lines = [
        f"# Coverage Ledger — {a.slug}",
        "",
        f"Total surface diuji: **{len(es)}** · updated: {d.get('updated', '-')}",
        "",
        "| outcome | jumlah | arti |",
        "|---|---:|---|",
        f"| confirmed | {counts['confirmed']} | terbukti, ada PoC |",
        f"| ruled_out | {counts['ruled_out']} | ditutup dengan kontrol spesifik |",
        f"| open_proof_gap | {counts['open_proof_gap']} | plausible, belum terbukti, tidak ada kontrol |",
        "",
        "## Per kelas",
        "",
        "| kelas | confirmed | ruled_out | open_proof_gap |",
        "|---|---:|---:|---:|",
    ]
    for c, v in sorted(classes.items()):
        lines.append(f"| {c} | {v['confirmed']} | {v['ruled_out']} | {v['open_proof_gap']} |")

    gaps = [e for e in es if e["outcome"] == "open_proof_gap"]
    if gaps:
        lines += ["", "## Open proof gaps (JANGAN diklaim aman)", ""]
        for e in gaps:
            lines.append(f"- **{e['id']}** `{e['class']}` {e['surface']} — {e.get('note') or 'tanpa catatan'}")

    ruled = [e for e in es if e["outcome"] == "ruled_out"]
    if ruled:
        lines += ["", "## Kontrol yang menutup (bukti aman)", ""]
        for e in ruled:
            lines.append(f"- **{e['id']}** {e['surface']} → {e['control']}")

    out = "\n".join(lines) + "\n"
    if a.write:
        p = os.path.join(ROOT, "reports", a.slug, "COVERAGE.md")
        open(p, "w", encoding="utf-8").write(out)
        print(f"OK: {p}", file=sys.stderr)
    sys.stdout.write(out)
    return 0


def main():
    ap = argparse.ArgumentParser(description="Coverage ledger per engagement")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a1 = sub.add_parser("add")
    a1.add_argument("--slug", required=True)
    a1.add_argument("--surface", required=True, help='mis. "GET /api/orders/{id}"')
    a1.add_argument("--class", dest="klass", required=True, help="kelas: IDOR, XSS, SSRF, ...")
    a1.add_argument("--outcome", required=True, choices=OUTCOMES)
    a1.add_argument("--control", default="", help="WAJIB untuk ruled_out")
    a1.add_argument("--evidence", default="", help="WAJIB untuk confirmed")
    a1.add_argument("--note", default="")
    a1.add_argument("--id", default="")
    a1.set_defaults(func=cmd_add)

    a2 = sub.add_parser("list")
    a2.add_argument("--slug", required=True)
    a2.add_argument("--outcome", choices=OUTCOMES)
    a2.set_defaults(func=cmd_list)

    a3 = sub.add_parser("report")
    a3.add_argument("--slug", required=True)
    a3.add_argument("--write", action="store_true", help="tulis ke reports/<slug>/COVERAGE.md")
    a3.set_defaults(func=cmd_report)

    a = ap.parse_args()
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
