#!/usr/bin/env python3
"""
scope-draft.py — ubah teks policy program jadi DRAFT scope/active.yaml.

Tidak pernah menyalakan `authorized: true`. Output selalu draft untuk direview operator.
Host di baris yang menyebut "out of scope"/"excluded"/"not eligible" masuk out_of_scope.

Pakai:
  pbpaste | python3 scripts/harness/scope-draft.py --out scope/active.draft.yaml
  python3 scripts/harness/scope-draft.py policy.txt --root example.com
"""
import argparse
import re
import sys

HOST_RE = re.compile(
    r"(?:https?://)?(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]*[a-zA-Z0-9_])?\.)+[a-zA-Z]{2,}"
)
WILD_RE = re.compile(r"\*\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
URL_RE = re.compile(r"https?://[^\s\"'<>)]+")

IGNORE = {
    # platform & infra umum yang sering muncul di policy, bukan aset target
    "hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "immunefi.com",
    "github.com", "gitlab.com", "w3.org", "schema.org", "json-schema.org",
    "google.com", "youtube.com", "twitter.com", "x.com", "linkedin.com",
    "facebook.com", "instagram.com", "apple.com", "microsoft.com",
    "cloudflare.com", "amazonaws.com", "googleapis.com",
}

OUT_WORDS = re.compile(r"(?i)\b(out of scope|out-of-scope|excluded|not in scope|not eligible|ineligible|prohibited|do not test|don't test|must not|avoid)\b")


def host_of(tok):
    t = re.sub(r"^[a-z]+://", "", tok.strip().lower())
    t = t.split("/")[0].split("@")[-1].split(":")[0].rstrip(".")
    return t


def main():
    ap = argparse.ArgumentParser(description="Draft active.yaml dari teks policy")
    ap.add_argument("files", nargs="*", help="file policy (default: stdin)")
    ap.add_argument("--root", default="", help="batasi ke domain induk ini (mis. example.com)")
    ap.add_argument("--out", default="scope/active.draft.yaml")
    a = ap.parse_args()

    text = "\n".join(open(f, encoding="utf-8", errors="replace").read() for f in a.files) if a.files else sys.stdin.read()

    in_hosts, out_hosts, wildcards, ips, urls = [], [], [], [], []
    for line in text.splitlines():
        negative = bool(OUT_WORDS.search(line))
        for w in WILD_RE.findall(line):
            (out_hosts if negative else wildcards).append(w)
        for h in HOST_RE.findall(line):
            h = host_of(h)
            if h in IGNORE or any(h.endswith("." + i) for i in IGNORE):
                continue
            if a.root and not (h == a.root or h.endswith("." + a.root)):
                continue
            (out_hosts if negative else in_hosts).append(h)
        for ip in IP_RE.findall(line):
            (out_hosts if negative else ips).append(ip)
        for u in URL_RE.findall(line):
            if a.root and a.root not in u:
                continue
            (out_hosts if negative else urls).append(u)

    def uniq(seq):
        seen, out = set(), []
        for x in seq:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    in_hosts, out_hosts = uniq(in_hosts), uniq(out_hosts)
    wild, ips, urls = uniq(wildcards), uniq(ips), uniq(urls)

    # buang host in-scope yang sebenarnya subdomain dari out-of-scope
    out_set = set(out_hosts)
    in_hosts = [h for h in in_hosts if h not in out_set and not any(h.endswith("." + o) for o in out_set)]

    lines = [
        "# DRAFT — direview operator sebelum dipakai.",
        "# authorized sengaja false: JANGAN ubah tanpa memastikan policy program.",
        "# Sumber: scope-draft.py dari teks policy.",
        "",
        "engagement: \"TODO-nama-program\"",
        "program_type: \"bug_bounty\"   # ganti ke vdp / client_pentest / internal kalau beda",
        "authorized: false",
        "program_url: \"TODO\"",
        "# policy_verified: false -> sebelum authorized:true, reconcile policy (rate + kelas):",
        "#   H1          : program-intel.py <handle> --apply scope/active.yaml",
        "#   platform lain: program-intel.py <nama> --policy-file brief.md --source bugcrowd:<nama> --apply scope/active.yaml",
        "policy_verified: false",
        "",
        "in_scope:",
        "  hosts:",
    ]
    lines += [f"    - {h}" for h in in_hosts] or ["    []  # TODO: belum ada host terdeteksi"]
    lines += ["  wildcards:"] + ([f"    - \"{w}\"" for w in wild] or ["    []"])
    if urls:
        lines += ["  urls:"] + [f"    - {u}" for u in urls]
    lines += ["  ips:"] + ([f"    - {i}" for i in ips] or ["    []"])
    lines += ["  loopback: false", "", "out_of_scope:", "  hosts:"]
    lines += [f"    - {h}" for h in out_hosts] or ["    []"]
    lines += [
        "",
        "rules:",
        "  max_rps: 5   # konservatif; turunkan/naikkan sesuai policy setelah reconcile",
        "  destructive: false",
        "  automate_scanners: true",
        "",
        "# TODO sebelum dipakai:",
        "#  1. buang host yang bukan milik target (CDN, vendor, social)",
        "#  2. pastikan host out_of_scope benar (baca policy, jangan asumsi)",
        "#  3. set authorized: true HANYA kalau policy sudah dipastikan",
    ]

    open(a.out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print(f"draft      : {a.out}", file=sys.stderr)
    print(f"in-scope   : {len(in_hosts)} host, {len(wild)} wildcard, {len(urls)} url, {len(ips)} ip", file=sys.stderr)
    print(f"out-scope  : {len(out_hosts)} host", file=sys.stderr)
    print("PERINGATAN : authorized=false + TODO. Review manual sebelum dipakai.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
