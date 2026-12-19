#!/usr/bin/env python3
"""admin_probe.py — characterize the /admin handler on the portal.

/admin returns Go's default 404 body while every other unknown path returns an
empty body, which means /admin is routed to a different handler chain. This
enumerates subpaths and methods to find what that chain actually serves.

Read-only GET/HEAD/OPTIONS. No POST (avoids touching state).

Usage: python3 scripts/harness/admin_probe.py <base_url>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

PATHS = [
    "/admin", "/admin/", "/admin/index", "/admin/login", "/admin/users",
    "/admin/health", "/admin/metrics", "/admin/api", "/admin/config",
    "/admin/debug", "/admin/status", "/admin/tenants", "/admin/orgs",
    "/admin/agreements", "/admin/sessions", "/admin/portal", "/admin/apps",
]


def call(url, method="GET"):
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status, resp.headers.get("allow", ""), resp.read(200), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, (exc.headers or {}).get("allow", ""), (exc.read(200) if hasattr(exc, "read") else b""), dict(exc.headers or {})
    except Exception as exc:  # noqa: BLE001
        return "ERR", "", str(exc).encode(), {}


def main() -> int:
    base = sys.argv[1].rstrip("/")
    try:
        assert_in_scope(base + "/")
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for path in PATHS:
        status, allow, body, hdrs = call(base + path)
        text = body.decode("utf-8", "replace").replace("\n", " ")[:70]
        extra = hdrs.get("www-authenticate", "")
        print(f"{path:24s} {status} len={len(body):5d} {text}{('  WWW-Auth:' + extra) if extra else ''}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
