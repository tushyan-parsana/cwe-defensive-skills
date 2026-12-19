#!/usr/bin/env python3
"""path_fuzz.py — low-rate path discovery with a baseline-diff filter.

Scope-enforced. Fetches a baseline for a known-missing path, then requests each
wordlist entry. A hit is reported only when the response differs from the
baseline (status, length bucket, or content-type), which filters SPA catch-all
routing. Sequential, default 0.25s delay (4 rps max).

Usage: python3 scripts/harness/path_fuzz.py <base_url> <wordlist> [--delay 0.25] [--out tsv]
"""
import argparse
import hashlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read(60_000)
            return resp.status, len(body), resp.headers.get("content-type", ""), hashlib.sha256(body).hexdigest()
    except urllib.error.HTTPError as exc:
        body = exc.read(60_000) if hasattr(exc, "read") else b""
        return exc.code, len(body), (exc.headers.get("content-type", "") if exc.headers else ""), hashlib.sha256(body).hexdigest()
    except Exception as exc:  # noqa: BLE001
        return "ERR", 0, type(exc).__name__, ""


def bucket(size: int) -> int:
    if size == 0:
        return 0
    return len(str(size)) * 10 + int(str(size)[0])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("wordlist")
    ap.add_argument("--delay", type=float, default=0.25)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    try:
        assert_in_scope(args.base_url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    base_status, base_len, base_type, base_hash = fetch(urllib.parse.urljoin(args.base_url, "/zzz-nonexistent-probe-9871"))
    print(f"baseline: {base_status} len={base_len} type={base_type[:30]}", file=sys.stderr)

    words = [w.strip() for w in open(args.wordlist, encoding="utf-8", errors="replace") if w.strip() and not w.startswith("#")]
    hits = []
    for word in words:
        if any(ch in word for ch in "?%&") or word.startswith("/"):
            continue
        url = urllib.parse.urljoin(args.base_url, "/" + word)
        status, length, ctype, digest = fetch(url)
        # A 404 is never a hit, regardless of body length: SPA/Next.js 404 pages
        # vary in size (nonce, request id) and would otherwise all match as noise.
        if status == 404 and base_status == 404:
            time.sleep(args.delay)
            continue
        same = (status == base_status and digest == base_hash)
        if not same:
            row = (word, status, length, ctype[:40])
            hits.append(row)
            print(f"HIT {word:40s} {status} len={length} {ctype[:40]}")
        time.sleep(args.delay)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            for row in hits:
                fh.write("\t".join(str(c) for c in row) + "\n")
    print(f"\n{len(hits)} hits / {len(words)} words", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
