#!/usr/bin/env python3
"""headers_of.py — print response headers for a list of URLs (scope-enforced).

Usage: python3 scripts/harness/headers_of.py <hosts.txt> [--path /] [--filter regex]
"""
import argparse
import re
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"
KEEP = re.compile(r"(?i)^(http/|server|location|content-type|x-powered|via|x-envoy|x-request-id|"
                  r"cf-ray|cf-cache-status|set-cookie|x-clerk|strict-transport|content-security|"
                  r"x-frame|x-content-type|referrer-policy|permissions-policy|cross-origin|"
                  r"access-control|x-robots|x-github|x-served-by|x-cache|vary|www-authenticate|"
                  r"x-ratelimit|x-amz|x-goog)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--path", default="/")
    ap.add_argument("--filter", default="")
    ap.add_argument("--delay", type=float, default=0.35)
    args = ap.parse_args()

    extra = re.compile(args.filter, re.I) if args.filter else None
    for host in [h.strip() for h in open(args.hosts_file, encoding="utf-8") if h.strip()]:
        url = f"https://{host}{args.path}"
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"SKIP {host}: {exc}")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        print(f"\n=== {host}{args.path} ===")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, hdrs = resp.status, resp.headers.items()
        except urllib.error.HTTPError as exc:
            status, hdrs = exc.code, (exc.headers or {}).items()
        except Exception as exc:  # noqa: BLE001
            print(f"  ERR {exc}")
            continue
        print(f"  HTTP {status}")
        for key, value in hdrs:
            if KEEP.match(key) or (extra and extra.search(f"{key}: {value}")):
                print(f"  {key}: {value[:220]}")
        time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
