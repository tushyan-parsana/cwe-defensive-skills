#!/usr/bin/env python3
"""
recon-diff.py — snapshot & diff hasil recon antar waktu.

Bug bounty dimenangkan oleh yang melihat **perubahan**: subdomain baru, endpoint
baru, tech baru, versi berubah. Host lama sudah diuji semua orang; host yang baru
muncul sering belum.

Pakai:
  python3 scripts/harness/recon-diff.py snapshot --slug acme
  # ... jalankan recon lagi nanti (bb-recon) ...
  python3 scripts/harness/recon-diff.py diff --slug acme
  python3 scripts/harness/recon-diff.py diff --slug acme --from 2026-10-01 --to 2026-10-17

Snapshot menyimpan salinan file recon yang relevan di
  recon/<slug>/snapshots/<timestamp>/
dan hanya menormalkan (sort -u, lowercase) — tidak mengarang data.
"""
import argparse
import difflib
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# file recon yang dibandingkan + cara menormalkan
SOURCES = {
    "subs.txt": "set",        # satu host per baris
    "resolved.txt": "set",
    "live.txt": "set",        # httpx: host status title tech
    "urls.txt": "set",        # satu URL per baris
    "nuclei.txt": "set",
}


def snapdir(slug):
    return os.path.join(ROOT, "recon", slug, "snapshots")


def stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def norm_line(line):
    return re.sub(r"\s+", " ", line.strip().lower())


def load_norm(path, kind):
    if not os.path.isfile(path):
        return None
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            n = norm_line(ln)
            if n:
                out.append(n)
    return sorted(set(out))


def cmd_snapshot(a):
    base = os.path.join(ROOT, "recon", a.slug)
    if not os.path.isdir(base):
        print(f"tidak ada recon/{a.slug}", file=sys.stderr)
        return 1
    ts = a.name or stamp()
    dst = os.path.join(snapdir(a.slug), ts)
    os.makedirs(dst, exist_ok=True)

    copied = []
    for name, kind in SOURCES.items():
        src = os.path.join(base, name)
        if not os.path.isfile(src):
            continue
        lines = load_norm(src, kind)
        out = os.path.join(dst, name)
        open(out, "w", encoding="utf-8").write("\n".join(lines) + ("\n" if lines else ""))
        copied.append((name, len(lines)))

    meta = {
        "slug": a.slug, "timestamp": ts, "taken_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": {n: c for n, c in copied},
    }
    json.dump(meta, open(os.path.join(dst, "snapshot.json"), "w", encoding="utf-8"), indent=2)

    if not copied:
        print(f"tidak ada file recon yang dikenali di recon/{a.slug} "
              f"({', '.join(SOURCES)}). Jalankan bb-recon dulu.", file=sys.stderr)
        return 1
    print(f"snapshot {dst}")
    for n, c in copied:
        print(f"  {n:<16} {c} baris")
    return 0


def list_snapshots(slug):
    d = snapdir(slug)
    if not os.path.isdir(d):
        return []
    return sorted(x for x in os.listdir(d) if os.path.isdir(os.path.join(d, x)))


def cmd_diff(a):
    snaps = list_snapshots(a.slug)
    if not snaps:
        print(f"belum ada snapshot untuk '{a.slug}'. Jalankan: "
              f"recon-diff.py snapshot --slug {a.slug}", file=sys.stderr)
        return 1

    if a.from_ or a.to:
        lo = a.from_ or snaps[0]
        hi = a.to or snaps[-1]
    elif len(snaps) >= 2:
        lo, hi = snaps[-2], snaps[-1]
    else:
        # hanya 1 snapshot: bandingkan dengan kondisi recon saat ini
        lo, hi = snaps[-1], "LIVE"

    print(f"=== recon diff: {a.slug} ===")
    print(f"  dari : {lo}")
    print(f"  ke   : {hi}" + ("  (file recon saat ini)" if hi == "LIVE" else ""))
    print()

    def read(side, name):
        p = (os.path.join(ROOT, "recon", a.slug, name) if side == "LIVE"
             else os.path.join(snapdir(a.slug), side, name))
        if not os.path.isfile(p):
            return None
        return set(load_norm(p, SOURCES.get(name, "set")))

    total_new = 0
    report = {"slug": a.slug, "from": lo, "to": hi, "sources": {}}

    for name in SOURCES:
        old = read(lo, name)
        new = read(hi, name)
        if old is None and new is None:
            continue
        old = old or set()
        new = new or set()
        added = sorted(new - old)
        removed = sorted(old - new)
        if not added and not removed:
            print(f"[{name}] tidak berubah ({len(new)} baris)")
            continue

        print(f"[{name}] +{len(added)} / -{len(removed)}")
        for x in added[: a.max]:
            print(f"  + {x[:200]}")
        if len(added) > a.max:
            print(f"  ... dan {len(added) - a.max} lagi")
        for x in removed[: min(a.max, 5)]:
            print(f"  - {x[:200]}")
        if len(removed) > min(a.max, 5):
            print(f"  ... dan {len(removed) - min(a.max, 5)} hilang lagi")
        print()

        report["sources"][name] = {"added": added, "removed": removed, "unchanged": len(new & old)}
        total_new += len(added)

    # --- sorotan: yang paling layak diuji ---
    print("=== sorotan ===")
    live_add = report["sources"].get("live.txt", {}).get("added", [])
    subs_add = report["sources"].get("subs.txt", {}).get("added", [])
    urls_add = report["sources"].get("urls.txt", {}).get("added", [])
    params = [u for u in urls_add if "?" in u]

    if subs_add:
        print(f"- {len(subs_add)} subdomain BARU → belum pernah diuji siapa pun (prioritas tertinggi)")
        for s in subs_add[:8]:
            print(f"    {s}")
    if live_add:
        print(f"- {len(live_add)} host BARU hidup → probe manual, fingerprint ulang")
    if params:
        print(f"- {len(params)} URL ber-parameter BARU → kandidat injection/IDOR")
        for u in params[:6]:
            print(f"    {u[:160]}")
    if total_new == 0:
        print("- tidak ada yang baru. Pertimbangkan perluas sumber recon atau ganti target.")

    if a.json:
        json.dump(report, open(a.json, "w", encoding="utf-8"), indent=2)
        print(f"\njson: {a.json}")

    return 0


def main():
    ap = argparse.ArgumentParser(description="Snapshot & diff hasil recon")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s1 = sub.add_parser("snapshot")
    s1.add_argument("--slug", required=True)
    s1.add_argument("--name", default="", help="nama snapshot (default: timestamp UTC)")
    s1.set_defaults(func=cmd_snapshot)

    s2 = sub.add_parser("diff")
    s2.add_argument("--slug", required=True)
    s2.add_argument("--from", dest="from_", default="")
    s2.add_argument("--to", default="")
    s2.add_argument("--max", type=int, default=15, help="maks baris ditampilkan per sisi")
    s2.add_argument("--json", default="")
    s2.set_defaults(func=cmd_diff)

    s3 = sub.add_parser("list")
    s3.add_argument("--slug", required=True)
    s3.set_defaults(func=lambda a: [print(s) for s in list_snapshots(a.slug)] or 0)

    a = ap.parse_args()
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
