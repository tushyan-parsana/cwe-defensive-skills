#!/usr/bin/env python3
"""origin_post_matrix.py — POST a benign body with varied Origin to one URL.

Used for CSRF/origin-check validation on session-exchange style endpoints.
Read-only in effect: the body carries a deliberately invalid token.

Usage: python3 scripts/harness/origin_post_matrix.py <url> <origins.txt> [--body JSON]
"""
import argparse
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("origins_file")
    ap.add_argument("--body", default='{"token":"junk"}')
    args = ap.parse_args()

    try:
        assert_in_scope(args.url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for origin in [o.strip() for o in open(args.origins_file, encoding="utf-8") if o.strip()]:
        headers = {"User-Agent": UA, "Content-Type": "application/json", "Origin": origin}
        req = urllib.request.Request(args.url, data=args.body.encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(300)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read(300)
        except Exception as exc:  # noqa: BLE001
            print(f"{origin:44s} ERR {exc}")
            continue
        print(f"{origin:44s} {status}  {body[:110].decode('utf-8', 'replace')}")
        time.sleep(0.4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
