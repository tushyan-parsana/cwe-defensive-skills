#!/usr/bin/env python3
"""
scope-expand.py — ubah "pentest semua aset kami" menjadi scope KONKRET yang bisa
diverifikasi, lalu minta client mengonfirmasi.

Masalah: "semua" tidak bisa ditegakkan guard (tidak ada daftar). Yang bisa:
  1. operator mengumpulkan kandidat aset (recon pasif, daftar DNS, daftar app)
  2. script ini memfilter yang JELAS bukan milik client (pihak ketiga / SaaS / CDN)
  3. output = draft scope + daftar yang perlu DIKONFIRMASI client
  4. client menandatangani → baru authorized: true

Aturan yang tidak bisa dilanggar: pihak ketiga SELALU out_of_scope kecuali client
menyebut eksplisit bahwa mereka punya izin menguji aset itu.

Pakai:
  python3 scripts/harness/scope-expand.py candidates.txt --root client.example \\
      --engagement "client-2026-Q4" --out scope/active.draft.yaml
"""
import argparse
import ipaddress
import os
import re
import sys

# Domain pihak ketiga yang TIDAK boleh masuk scope tanpa pernyataan eksplisit client.
THIRD_PARTY = {
    # cloud / CDN / infra
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "cloudapp.azure.com",
    "windows.net", "googleusercontent.com", "googleapis.com", "gstatic.com",
    "cloudflare.com", "cloudflare.net", "fastly.net", "akamaiedge.net", "akamai.net",
    "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
    "firebaseapp.com", "web.app", "appspot.com", "run.app",
    # SaaS / layanan pihak ketiga umum
    "zendesk.com", "freshdesk.com", "intercom.io", "salesforce.com", "hubspot.com",
    "shopify.com", "myshopify.com", "stripe.com", "paypal.com", "midtrans.com",
    "xendit.co", "mailchimp.com", "sendgrid.net", "twilio.com", "slack.com",
    "atlassian.net", "github.io", "gitlab.io", "readme.io", "statuspage.io",
    "typeform.com", "surveymonkey.com", "calendly.com", "zoom.us",
    # social / search (selalu di luar)
    "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com",
    "youtube.com", "google.com", "bing.com", "apple.com", "microsoft.com",
}

HOST_RE = re.compile(r"^(?:\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$", re.I)
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def norm(line):
    t = line.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/")[0].split("@")[-1].split(":")[0].rstrip(".")
    return t


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def third_party(host):
    h = host.lstrip("*.")
    for d in THIRD_PARTY:
        if h == d or h.endswith("." + d):
            return d
    return None


def main():
    ap = argparse.ArgumentParser(description="Draft scope dari daftar aset kandidat")
    ap.add_argument("candidates", nargs="*", help="file daftar aset (default: stdin)")
    ap.add_argument("--root", required=True, help="domain induk client, mis. client.example")
    ap.add_argument("--engagement", default="client-pentest")
    ap.add_argument("--out", default="scope/active.draft.yaml")
    ap.add_argument("--assume-owned", action="append", default=[],
                    help="domain pihak ketiga yang client KONFIRMASI milik/mereka kuasai (bisa diulang)")
    a = ap.parse_args()

    root = a.root.lower().strip()
    lines = []
    if a.candidates:
        for f in a.candidates:
            if os.path.isfile(f):
                lines += open(f, encoding="utf-8", errors="replace").read().splitlines()
    else:
        lines = sys.stdin.read().splitlines()

    owned, third, ignored = [], {}, []
    for raw in lines:
        h = norm(raw)
        if not h or h.startswith("#"):
            continue
        if not (HOST_RE.match(h) or is_ip(h)):
            ignored.append(raw.strip())
            continue
        if is_ip(h):
            owned.append(h)
            continue
        tp = third_party(h)
        if tp and not any(h == x or h.endswith("." + x) for x in a.assume_owned):
            third.setdefault(tp, []).append(h)
            continue
        owned.append(h)

    owned = sorted(set(owned))
    # pecah apex vs subdomain
    wildcards = []
    hosts = []
    for h in owned:
        if h == root:
            hosts.append(h)
        elif h.endswith("." + root):
            hosts.append(h)
        else:
            # host di luar domain induk: butuh konfirmasi client
            third.setdefault("(di luar domain induk)", []).append(h)

    lines_out = [
        "# DRAFT scope — BELUM AUTHORIZED. Dibuat oleh scope-expand.py.",
        "#",
        "# Client bilang 'semua aset kami'. Itu belum scope sampai ada daftar konkret.",
        "# Langkah: kirim daftar 'PERLU KONFIRMASI' ke client, mereka centang, baru authorized: true.",
        "",
        f'engagement: "{a.engagement}"',
        'program_type: "client_pentest"',
        "authorized: false          # JANGAN ubah sebelum client konfirmasi daftar ini",
        'started_at: ""',
        'ends_at: ""',
        "",
        "authorization_source:",
        '  sow_ref: "TODO"',
        '  signed_by: "TODO"',
        '  contact_security: "TODO"',
        "",
        "in_scope:",
        "  hosts:",
    ]
    lines_out += [f"    - {h}" for h in hosts] or ["    []"]
    lines_out += ["  wildcards:"] + ([f'    - "*.{root}"'] if any(h != root for h in hosts) else ["    []"])
    lines_out += ["  urls: []", "  ips: []", "  loopback: false", "", "out_of_scope:", "  hosts:"]
    oos = []
    for tp, hs in sorted(third.items()):
        oos += hs[:20]
    lines_out += [f"    - {h}" for h in sorted(set(oos))] or ["    []"]
    lines_out += [
        "  notes:",
        '    - "Semua aset pihak ketiga otomatis di luar scope kecuali dikonfirmasi tertulis"',
        "",
        "rules:",
        "  max_rps: 5",
        "  destructive: false",
        "  automate_scanners: true",
        "",
    ]

    open(a.out, "w", encoding="utf-8").write("\n".join(lines_out) + "\n")

    print(f"draft     : {a.out}")
    print(f"in-scope  : {len(hosts)} host (dari domain induk {root})")
    print(f"pihak ke-3: {len(oos)} host DIKELUARKAN otomatis")
    if third:
        print()
        print("=== PERLU KONFIRMASI CLIENT (jangan diuji sampai dikonfirmasi) ===")
        for tp, hs in sorted(third.items()):
            print(f"  [{tp}] {len(hs)} host")
            for h in hs[:5]:
                print(f"     - {h}")
            if len(hs) > 5:
                print(f"     ... {len(hs)-5} lagi")
    if ignored:
        print()
        print(f"diabaikan (bukan host valid): {len(ignored)} baris")
    print()
    print("LANGKAH BERIKUTNYA:")
    print("  1. kirim daftar 'PERLU KONFIRMASI' ke client — mereka harus menulis")
    print("     'aset X, Y, Z milik kami dan boleh diuji' (email/chat = bukti).")
    print("  2. host yang dikonfirmasi: tambahkan ke in_scope, hapus dari out_of_scope.")
    print("  3. isi sow_ref / signed_by / ends_at.")
    print("  4. baru set authorized: true, lalu rename jadi scope/active.yaml.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
