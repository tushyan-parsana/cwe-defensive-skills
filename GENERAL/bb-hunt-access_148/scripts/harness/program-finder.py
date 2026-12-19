#!/usr/bin/env python3
"""
program-finder.py — temukan cara melapor untuk target yang program-nya
TIDAK di platform (bounty in-house / VDP di website resmi target).

Yang dicek (semua GET kecil, rate-limited, hanya host in-scope):
  1. /.well-known/security.txt  + /security.txt   (RFC 9116)
  2. halaman policy umum: /security, /bug-bounty, /vulnerability-disclosure,
     /responsible-disclosure, /security-policy, /hall-of-fame
  3. link platform (H1/Bugcrowd/Intigriti/YesWeHack/Immunefi) di halaman itu

Output: ringkasan + JSON. Tidak menyimpulkan "program ada" hanya dari status 200 —
halaman 200 generik sering cuma soft-404, jadi hasil ditandai `weak`.

Pakai:
  python3 scripts/harness/program-finder.py --url https://example.com
  python3 scripts/harness/program-finder.py --url https://example.com --json out.json
"""
import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

UA = "Mozilla/5.0 (compatible; security-research/1.0)"

STXT_PATHS = ["/.well-known/security.txt", "/security.txt"]
POLICY_PATHS = [
    "/security", "/security/", "/bug-bounty", "/bug-bounty/",
    "/vulnerability-disclosure", "/responsible-disclosure",
    "/security-policy", "/security/policy", "/hall-of-fame", "/security/thanks",
]
PLATFORM_RE = re.compile(
    r"https?://(?:www\.)?(hackerone\.com|bugcrowd\.com|intigriti\.com|"
    r"yeswehack\.com|immunefi\.com|openbugbounty\.org|huntr\.dev)/[^\s\"'<>)]*",
    re.I,
)
# field RFC 9116
STXT_FIELDS = ("contact", "expires", "encryption", "acknowledgments", "preferred-languages",
               "canonical", "policy", "hiring", "csaf", "pgp")


def fetch(url, timeout=10, limit=200000, insecure=False):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/plain,text/html,*/*"})
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            body = r.read(limit)
            return r.status, body.decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, "", dict(e.headers or {})
    except Exception as e:
        return 0, f"<ERROR {type(e).__name__}: {e}>", {}


def parse_security_txt(text):
    """Parser RFC 9116 sederhana: field: value, komentar #, boleh multi Contact."""
    out = {f: [] for f in STXT_FIELDS}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        if k in out:
            out[k].append(v)
    return {k: (v if len(v) > 1 else (v[0] if v else "")) for k, v in out.items()}


def main():
    ap = argparse.ArgumentParser(description="Temukan jalur pelaporan program (in-house/VDP)")
    ap.add_argument("--url", required=True, help="https://host target (harus in-scope)")
    ap.add_argument("--scope", default="")
    ap.add_argument("--json", default="", help="tulis hasil JSON ke path ini")
    ap.add_argument("--delay", type=float, default=0.6, help="jeda antar request")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--all-paths", action="store_true", help="cek semua path (default: berhenti saat ketemu)")
    a = ap.parse_args()

    try:
        host = assert_in_scope(a.url, a.scope or None)
    except ScopeError as e:
        print(f"DENY (scope): {e}", file=sys.stderr)
        return 2

    base = a.url.rstrip("/")
    result = {
        "host": host,
        "security_txt": None,
        "policy_pages": [],
        "platforms": [],
        "findings": [],
    }

    print(f"=== program discovery: {host} ===")

    # --- 1. security.txt ---
    for p in STXT_PATHS:
        st, body, hdrs = fetch(base + p, a.timeout, insecure=a.insecure)
        if st == 200 and "contact" in body.lower():
            parsed = parse_security_txt(body)
            result["security_txt"] = {"url": base + p, "fields": parsed}
            print(f"  [security.txt] {base + p}")
            for k in ("contact", "policy", "expires", "encryption", "preferred-languages", "canonical"):
                v = parsed.get(k)
                if v:
                    print(f"      {k:<20} {v if isinstance(v, str) else ', '.join(v)}")
            exp = parsed.get("expires")
            if exp:
                result["findings"].append({"kind": "note", "text": f"security.txt Expires={exp} — cek apakah sudah kedaluwarsa"})
            break
        time.sleep(a.delay)

    if not result["security_txt"]:
        print("  [security.txt] tidak ada")

    # --- 2. halaman policy ---
    for p in POLICY_PATHS:
        st, body, hdrs = fetch(base + p, a.timeout, insecure=a.insecure)
        time.sleep(a.delay)
        if st != 200:
            continue
        low = body.lower()
        # 200 generik (soft-404) bukan bukti program
        # pakai stem: "vulnerabilit" mencakup vulnerability/vulnerabilities
        hits = sum(x in low for x in ("vulnerabilit", "disclos", "bug bounty", "security research",
                                      "report a", "responsible", "safe harbor", "security@"))
        weak = hits < 2
        entry = {"path": p, "status": st, "bytes": len(body), "weak": weak}
        result["policy_pages"].append(entry)
        print(f"  [policy] {base + p}  {st}  {len(body)}B{'  (weak: soft-404?)' if weak else ''}")
        for m in PLATFORM_RE.findall(body):
            pass
        for u in PLATFORM_RE.finditer(body):
            if u.group(0) not in result["platforms"]:
                result["platforms"].append(u.group(0))
        if not weak:
            result["policy_strong"] = True
            if not a.all_paths:
                break

    # --- 3. platform links dari security.txt juga ---
    if result["security_txt"]:
        blob = json.dumps(result["security_txt"])
        for u in PLATFORM_RE.finditer(blob):
            if u.group(0) not in result["platforms"]:
                result["platforms"].append(u.group(0))

    print()
    if result["platforms"]:
        print("PLATFORM terdeteksi:")
        for u in result["platforms"][:10]:
            print(f"  - {u}")
    elif result["security_txt"]:
        print("PLATFORM : tidak ada link platform → kemungkinan program in-house / VDP langsung.")
    else:
        print("PLATFORM : tidak ditemukan info program. Cek manual homepage/footer/legal.")

    # --- verdict ---
    has_stxt = bool(result["security_txt"] and result["security_txt"]["fields"].get("contact"))
    has_platform = bool(result["platforms"])
    if has_stxt and has_platform:
        verdict = "CAMPURAN — security.txt menunjuk kanal langsung, tapi ada link platform (baca policy: mana yang resmi)"
    elif has_stxt:
        verdict = "IN-HOUSE (security.txt dengan Contact)"
    elif has_platform:
        verdict = "PLATFORM"
    elif result.get("policy_strong"):
        verdict = "KEMUNGKINAN IN-HOUSE (halaman policy kuat)"
    else:
        verdict = "TIDAK TERDETEKSI — verifikasi manual"

    print()
    print(f"verdict  : {verdict}")
    print("catatan  : 200 OK di path acak bukan bukti. Verifikasi isi halaman sebelum menganggap ada program.")
    result["verdict"] = verdict

    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps(result, indent=2))
        print(f"json     : {a.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
