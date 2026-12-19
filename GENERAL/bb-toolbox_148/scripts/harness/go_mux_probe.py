#!/usr/bin/env python3
"""go_mux_probe.py — probe Go net/http mux path handling on a prefix route.

Go's ServeMux (and http.StripPrefix) have well-known path-normalisation edges:
  /admin/..%2f  /admin%2f  //admin  /admin/.  /admin/../session
This checks whether the prefix route can be escaped or confused, which would let
a request reach a handler outside the intended subtree.

Read-only GETs. Only inert paths are requested.

Usage: python3 scripts/harness/go_mux_probe.py <base_url>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

PATHS = [
    "/admin/../session",
    "/admin/..%2fsession",
    "/admin/%2e%2e/session",
    "/admin/..;/session",
    "/admin%2f..%2fsession",
    "//admin",
    "/admin/.",
    "/admin/./",
    "/admin//",
    "/admin/../",
    "/admin?x=1",
    "/admin#frag",
    "/ADMIN",
    "/Admin",
    "/admin/../admin",
    "/admin/....//session",
]


def main() -> int:
    base = sys.argv[1].rstrip("/")
    try:
        assert_in_scope(base + "/")
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for path in PATHS:
        url = base + path
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(200)
                loc = resp.headers.get("location", "")
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = exc.read(200) if hasattr(exc, "read") else b""
            loc = (exc.headers or {}).get("location", "")
        except Exception as exc:  # noqa: BLE001
            print(f"{path:30s} ERR {exc}")
            continue
        text = body.decode("utf-8", "replace").replace("\n", " ")[:55]
        print(f"{path:30s} {status} len={len(body):5d} {('-> ' + loc[:40]) if loc else text}")
        time.sleep(0.35)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
