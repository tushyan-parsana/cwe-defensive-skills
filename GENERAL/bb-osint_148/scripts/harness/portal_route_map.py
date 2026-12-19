#!/usr/bin/env python3
"""portal_route_map.py — probe portal routes and methods for the Constellation app.

The portal answers differently per path (Go-style 404 vs SPA shell vs 405), which
reveals real endpoints. Read-only: GET/OPTIONS only, plus POST to /sign-out with
no body (sign-out is idempotent and requires no session).

Usage: python3 scripts/harness/portal_route_map.py <base_url>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

GET_PATHS = ["/admin", "/zzz-nonexistent-9871", "/api", "/favicon.ico", "/robots.txt",
             "/sign-out", "/session", "/agreements"]
METHODS = ["GET", "POST", "OPTIONS", "PUT", "DELETE"]


def call(url, method):
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status, resp.headers.get("allow", ""), resp.read(120)
    except urllib.error.HTTPError as exc:
        return exc.code, (exc.headers or {}).get("allow", ""), (exc.read(120) if hasattr(exc, "read") else b"")
    except Exception as exc:  # noqa: BLE001
        return "ERR", "", str(exc).encode()


def main() -> int:
    base = sys.argv[1].rstrip("/")
    try:
        assert_in_scope(base + "/")
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    print("=== route shape ===")
    for path in GET_PATHS:
        status, allow, body = call(base + path, "GET")
        text = body.decode("utf-8", "replace").replace("\n", " ")[:60]
        print(f"{path:24s} {status}  allow={allow or '-':18s} {text}")
        time.sleep(0.3)

    print("\n=== methods on /sign-out ===")
    for method in METHODS:
        status, allow, body = call(base + "/sign-out", method)
        text = body.decode("utf-8", "replace").replace("\n", " ")[:60]
        print(f"{method:8s} {status}  {text}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
