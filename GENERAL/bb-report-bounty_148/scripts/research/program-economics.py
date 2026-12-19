#!/usr/bin/env python3
"""
program-economics.py — analisis ekonomi program dari laporan DISCLOSED yang sudah di-harvest.

Menjawab: kelas bug mana yang benar-benar dibayar, berapa, dan program mana yang
konsisten membayar. Semua angka diturunkan dari `scripts/research/raw/` — tidak ada
angka yang dikarang.

Batas yang harus dibaca sebelum memakai hasilnya:
  - Hanya laporan yang SUDAH DISCLOSED publik. Ini bias: program yang tidak
    mengizinkan disclosure tidak muncul sama sekali.
  - `bounty` bisa null (0) — itu bukan berarti laporannya buruk.
  - Mata uang campur; hanya USD yang dihitung dalam statistik uang.
  - `submitted_at` bisa null untuk record lama.

Pakai:
  python3 scripts/research/program-economics.py
  python3 scripts/research/program-economics.py --out knowledge/derived/program-economics.md
"""
import argparse
import glob
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.dirname(os.path.dirname(HERE))
RAW = os.path.join(HERE, "raw")
sys.path.insert(0, HERE)
import classify_reports as C  # noqa: E402


def money(rec):
    """USD saja; selain itu None."""
    b = rec.get("bounty")
    if b in (None, "", 0):
        return None
    try:
        b = float(b)
    except (TypeError, ValueError):
        return None
    cur = (rec.get("currency") or "USD").upper()
    return b if cur == "USD" else None


def parse_date(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


def pct(vals, q):
    if not vals:
        return None
    s = sorted(vals)
    i = min(len(s) - 1, max(0, round(q * (len(s) - 1))))
    return s[i]


def fmt(v):
    if v is None:
        return "—"
    if v >= 1000:
        return f"${v:,.0f}"
    return f"${v:,.0f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(CFG, "knowledge", "derived", "program-economics.md"))
    ap.add_argument("--days", type=int, default=365, help="jendela 'baru' (default 365)")
    ap.add_argument("--raw", default=RAW, help="direktori raw (default scripts/research/raw)")
    a = ap.parse_args()

    recs = []
    for f in glob.glob(os.path.join(a.raw, "**", "*.json"), recursive=True):
        try:
            r = json.load(open(f, encoding="utf-8"))
            if r.get("title"):
                recs.append(r)
        except Exception:
            continue

    if not recs:
        print(f"tidak ada data di {a.raw}. Jalankan dulu:\n"
              "  python3 scripts/research/harvest_h1.py --sort bounty --limit 250", file=sys.stderr)
        return 1

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=a.days)

    by_class = defaultdict(lambda: {"n": 0, "b": [], "votes": [], "sev": Counter(), "recent": 0})
    by_program = defaultdict(lambda: {"n": 0, "b": [], "classes": Counter(), "recent": 0})
    unclassified = []
    sev_all = Counter()
    dated = 0
    usd = 0

    for r in recs:
        usd_amt = money(r)
        if usd_amt is not None:
            usd += 1
        d = parse_date(r.get("submitted_at"))
        if d:
            dated += 1
        recent = bool(d and d >= cutoff)
        sev = (r.get("severity") or "unknown").lower()
        sev_all[sev] += 1

        cls = C.classify_one(r)
        if not cls:
            unclassified.append(r)
            continue

        c = by_class[cls]
        c["n"] += 1
        c["sev"][sev] += 1
        c["recent"] += recent
        if usd_amt is not None:
            c["b"].append(usd_amt)
        if r.get("votes"):
            c["votes"].append(float(r["votes"]))

        p = by_program[(r.get("program") or "?").lower()]
        p["n"] += 1
        p["classes"][cls] += 1
        p["recent"] += recent
        if usd_amt is not None:
            p["b"].append(usd_amt)

    lines = [
        "# Program Economics — derived dari laporan disclosed",
        "",
        f"**{len(recs)} laporan** · {len(by_class)} kelas · {len(by_program)} program · "
        f"{usd} dengan bounty USD · {dated} punya tanggal",
        "",
        "> **Bukan data live dan bukan jaminan payout.** Hanya laporan yang sudah *disclosed* publik —",
        "> program yang tidak mengizinkan disclosure tidak muncul. `bounty` null bukan berarti laporan buruk.",
        "> Regenerate: `python3 scripts/research/program-economics.py`",
        "",
        "## Cara pakai",
        "",
        "1. **Median > rata-rata** = distribusi normal; **rata-rata >> median** = didorong sedikit payout besar.",
        "2. Kelas dengan `n` kecil dan median tinggi = peluang lebih baik daripada kelas ramai.",
        "3. `recent` (12 bulan terakhir) menunjukkan kelas yang masih relevan/aktif.",
        "4. Program dengan `n` tinggi dan median rendah = volume tinggi, kompetisi tinggi.",
        "",
        "## Distribusi severity (semua laporan)",
        "",
        "| severity | jumlah |",
        "|---|---:|",
    ]
    for sev, n in sev_all.most_common():
        lines.append(f"| {sev} | {n} |")

    lines += [
        "",
        "## Per kelas bug",
        "",
        "| kelas | n | Ter-1 | median | p90 | maks | rata-rata | median votes | recent |",
        "|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    # map skill -> Tier-1 (pakai payout-intel bila ada)
    tier1 = {}
    pi = os.path.join(CFG, "knowledge", "derived", "payout-intel.md")
    if os.path.isfile(pi):
        for line in open(pi, encoding="utf-8"):
            m = line.split("|")
            if len(m) > 4 and m[2].strip().startswith("`"):
                tier1[m[2].strip().strip("`")] = m[3].strip().strip("`")

    def tier(skill):
        return "`" + tier1.get(skill, "—") + "`"

    rows = []
    for cls, c in by_class.items():
        b = c["b"]
        rows.append((
            cls, c["n"], b,
            statistics.median(b) if b else None,
            pct(b, 0.9), max(b) if b else None,
            sum(b) / len(b) if b else None,
            statistics.median(c["votes"]) if c["votes"] else None,
            c["recent"],
        ))
    rows.sort(key=lambda r: (-(r[3] or 0), -r[1]))
    for cls, n, b, med, p90, mx, avg, mv, recent in rows:
        lines.append(
            f"| `{cls}` | {n} | {tier(cls)} | {fmt(med)} | {fmt(p90)} | {fmt(mx)} | "
            f"{fmt(avg)} | {f'{mv:,.0f}' if mv else '—'} | {recent} |"
        )

    lines += [
        "",
        "## Program teratas (berdasarkan median bounty)",
        "",
        "| program | n | median | maks | total | kelas dominan | recent |",
        "|---|---:|---:|---:|---:|---|---:|",
    ]
    prows = []
    for prog, p in by_program.items():
        b = p["b"]
        if not b:
            continue
        prows.append((prog, p["n"], statistics.median(b), max(b), sum(b),
                      p["classes"].most_common(1)[0][0], p["recent"]))
    prows.sort(key=lambda r: -r[2])
    for prog, n, med, mx, tot, cls, recent in prows[:25]:
        lines.append(f"| `{prog}` | {n} | {fmt(med)} | {fmt(mx)} | {fmt(tot)} | `{cls}` | {recent} |")

    if unclassified:
        lines += [
            "",
            f"## Tidak terklasifikasi ({len(unclassified)})",
            "",
            "Kelas baru / judul tidak cocok pola mana pun. Ini kandidat skill baru —",
            "lihat `scripts/research/report_coverage.py`.",
            "",
        ]
        for r in sorted(unclassified, key=lambda x: -(x.get("bounty") or 0))[:15]:
            lines.append(f"- {fmt(money(r))} — [{r.get('title')}]({r.get('url')})")

    lines += [
        "",
        "## Batasan (baca sebelum mengambil kesimpulan)",
        "",
        "- Bukan sampling acak: hanya laporan disclosed.",
        "- Bounty kosong bisa berarti unpaid/VDP atau data tidak dipublikasikan.",
        "- Klasifikasi berbasis judul+CWE+summary — bisa salah bin, terutama `hunt-misc`.",
        "- Mata uang non-USD diabaikan di statistik uang.",
        "",
    ]

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    open(a.out, "w", encoding="utf-8").write("\n".join(lines))
    print(f"OK: {a.out}", file=sys.stderr)
    print(f"{len(recs)} laporan | {len(by_class)} kelas | {len(unclassified)} tak terklasifikasi", file=sys.stderr)

    print("\n=== 10 kelas teratas berdasarkan median bounty ===")
    for cls, n, b, med, p90, mx, avg, mv, recent in rows[:10]:
        print(f"  {cls:<28} n={n:<4} median={fmt(med):>9} p90={fmt(p90):>9} recent={recent}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
