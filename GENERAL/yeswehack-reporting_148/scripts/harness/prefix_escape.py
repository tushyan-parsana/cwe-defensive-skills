#!/usr/bin/env python3
"""prefix_escape.py — try to reach routes under a prefix that 404s.

If /admin/* always returns Go's 404, either the subtree is empty or the handler
requires a different path shape. This walks common internal route names under
the prefix, plus normalisation variants, and flags any response that differs
from the baseline Go 404.

Read-only GETs.

Usage: python3 scripts/harness/prefix_escape.py <base_url> <prefix>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

WORDS = [
    "health", "healthz", "ready", "live", "metrics", "debug", "pprof", "version",
    "config", "env", "info", "status", "api", "v1", "graphql", "docs", "openapi.json",
    "users", "user", "tenants", "tenant", "orgs", "agreements", "sessions", "apps",
    "login", "sign-in", "auth", "token", "keys", "audit", "logs", "backup", "export",
]


def call(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(200)
    except urllib.error.HTTPError as exc:
        return exc.code, (exc.read(200) if hasattr(exc, "read") else b"")
    except Exception as exc:  # noqa: BLE001
        return "ERR", str(exc).encode()


def main() -> int:
    base = sys.argv[1].rstrip("/")
    prefix = sys.argv[2].strip("/")
    try:
        assert_in_scope(base + "/")
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    base_status, base_body = call(f"{base}/{prefix}/zzz-baseline-9871")
    print(f"baseline {base}/{prefix}/zzz-baseline-9871 -> {base_status} len={len(base_body)}")

    for word in WORDS:
        url = f"{base}/{prefix}/{word}"
        status, body = call(url)
        same = status == base_status and body == base_body
        if not same:
            text = body.decode("utf-8", "replace").replace("\n", " ")[:60]
            print(f"DIFF {word:16s} {status} len={len(body):5d} {text}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
