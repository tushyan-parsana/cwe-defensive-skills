#!/usr/bin/env python3
"""
scope-quick.py — buat scope aktif dari satu domain, tanpa policy URL.

Untuk kasus: target sudah authorized + UAT (operator yang menjamin), tapi tidak ada
policy URL yang bisa di-parse. Alih-alih mengarang kutipan policy, file scope mencatat
basis yang sebenarnya: **operator declaration**.

Yang dihasilkan:
  - in_scope.hosts     : domain apex
  - in_scope.wildcards : *.domain  (supaya recon menyeluruh ke subdomain)
  - authorized         : true
  - authorization_basis: "operator_declaration"
  - rules.max_rps      : 5 (konservatif; reconcile dari policy via program-intel.py --apply)
  - policy_verified     : false (gate recon akan minta rekonsiliasi policy dulu untuk bug_bounty)

Yang TIDAK dilakukan: menambahkan pihak ketiga (Zendesk/Shopify/AWS/CDN) atau
domain di luar target. Kalau recon menemukan host seperti itu, guard tetap menolak.

Pakai:
  python3 scripts/harness/scope-quick.py target.com
  python3 scripts/harness/scope-quick.py https://target.com/app --rate 5 --slug acme
  python3 scripts/harness/scope-quick.py target.com --exclude admin.target.com
"""
import argparse
import os
import re
import sys
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "scope", "active.yaml")

# Domain milik platform/vendor — salah kalau dijadikan target.
THIRD_PARTY = {
    "zendesk.com", "freshdesk.com", "intercom.io", "salesforce.com", "hubspot.com",
    "shopify.com", "myshopify.com", "stripe.com", "paypal.com", "midtrans.com",
    "xendit.co", "mailchimp.com", "sendgrid.net", "twilio.com", "slack.com",
    "atlassian.net", "github.com", "github.io", "gitlab.com", "gitlab.io",
    "cloudflare.com", "amazonaws.com", "azurewebsites.net", "googleusercontent.com",
    "googleapis.com", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
    "hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "immunefi.com",
}


def normalize(raw):
    t = raw.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/")[0].split("@")[-1].split(":")[0].rstrip(".")
    t = t.lstrip("*.")
    return t


def main():
    ap = argparse.ArgumentParser(description="Buat scope dari satu domain")
    ap.add_argument("domain", help="target.com atau https://target.com/path")
    ap.add_argument("--slug", default="", help="nama engagement (default: domain)")
    ap.add_argument("--rate", type=int, default=5,
                    help="max_rps (default 5, konservatif — reconcile dari policy kalau ada)")
    ap.add_argument("--exclude", action="append", default=[], help="host out_of_scope (bisa diulang)")
    ap.add_argument("--program-type", default="bug_bounty",
                    choices=["bug_bounty", "vdp", "client_pentest", "internal"])
    ap.add_argument("--out", default=OUT, help="path output (default scope/active.yaml)")
    ap.add_argument("--force", action="store_true", help="timpa file yang sudah ada")
    a = ap.parse_args()

    dom = normalize(a.domain)
    if not re.match(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$", dom):
        print(f"ERROR: '{a.domain}' bukan domain valid (hasil normalisasi: '{dom}')", file=sys.stderr)
        return 2

    for tp in THIRD_PARTY:
        if dom == tp or dom.endswith("." + tp):
            print(f"ERROR: '{dom}' adalah domain pihak ketiga ({tp}), bukan target.", file=sys.stderr)
            print("       Uji aset milik vendor tanpa izin mereka = masalah hukum.", file=sys.stderr)
            return 2

    out_path = a.out if os.path.isabs(a.out) else os.path.join(ROOT, a.out)
    # Backup otomatis: scope aktif = data engagement, jangan pernah hilang.
    if os.path.exists(out_path) and out_path.endswith("active.yaml"):
        import shutil, time
        bak = out_path + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(out_path, bak)
        print(f"backup       : {bak}", file=sys.stderr)

    if os.path.exists(out_path) and not a.force:
        print(f"ERROR: {out_path} sudah ada. Pakai --force untuk menimpa.", file=sys.stderr)
        print("       (Menimpa scope aktif akan menghapus daftar host engagement sebelumnya.)", file=sys.stderr)
        return 2

    slug = a.slug or dom.replace(".", "_")
    excl = [normalize(e) for e in a.exclude]

    lines = [
        "# scope/active.yaml — dibuat oleh scope-quick.py",
        "#",
        "# BASIS AUTORISASI: operator_declaration",
        "#   Operator menyatakan target ini authorized + UAT. Tidak ada policy URL",
        "#   yang di-parse, jadi file ini TIDAK mengutip policy mana pun.",
        "#   Kalau nanti policy tersedia, ganti bagian ini dengan kutipan aslinya.",
        "#",
        "# Cakupan: apex + seluruh subdomain (*.<domain>).",
        "# Pihak ketiga (Zendesk/Shopify/AWS/CDN) TIDAK masuk dan akan ditolak guard.",
        "",
        f'engagement: "{slug}"',
        f'program_type: "{a.program_type}"',
        "authorized: true",
        'authorization_basis: "operator_declaration"',
        f'started_at: "{date.today().isoformat()}"',
        "# policy_verified: false -> kalau target di platform (H1/Bugcrowd), reconcile dulu:",
        "#   python3 scripts/harness/program-intel.py <handle> --apply scope/active.yaml",
        "#   kalau BUKAN di platform, ganti ke `policy_verified: n/a` (operator tanggung risiko).",
        "policy_verified: false",
        "",
        "in_scope:",
        "  hosts:",
        f"    - {dom}",
        "  wildcards:",
        f'    - "*.{dom}"',
        "  urls: []",
        "  ips: []",
        "  loopback: false",
        "",
        "out_of_scope:",
        "  hosts:",
    ]
    lines += [f"    - {h}" for h in excl] or ["    []"]
    lines += [
        "  notes:",
        '    - "Pihak ketiga otomatis ditolak guard meski di bawah domain target"',
        "",
        "rules:",
        f"  max_rps: {a.rate}",
        "  destructive: false",
        "  automate_scanners: true",
        "",
    ]

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    open(out_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    print(f"scope dibuat : {out_path}")
    print(f"target       : {dom}  (+ *.{dom})")
    print(f"engagement   : {slug}")
    print(f"rate         : {a.rate} rps")
    if excl:
        print(f"out_of_scope : {', '.join(excl)}")
    print()
    print("Basis: operator_declaration — bukan kutipan policy.")
    print("Langkah berikutnya: recon langsung (subfinder/httpx/katana), tanpa tanya izin.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
