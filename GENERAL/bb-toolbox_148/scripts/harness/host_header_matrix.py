#!/usr/bin/env python3
"""host_header_matrix.py — does the origin reflect/trust alternate host headers?

Sends the same GET with a set of host-override headers and records status, size,
Location, and whether the injected host appears in the body or headers. A reflected
attacker host is a candidate for cache poisoning / open redirect / password-reset
poisoning (chain required by policy).

Usage: python3 scripts/harness/host_header_matrix.py <url> <inject_host>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

HEADERS = {
    "baseline": {},
    "X-Forwarded-Host": {"X-Forwarded-Host": "INJECT"},
    "X-Host": {"X-Host": "INJECT"},
    "X-Forwarded-Server": {"X-Forwarded-Server": "INJECT"},
    "X-Original-Host": {"X-Original-Host": "INJECT"},
    "X-Forwarded-Proto": {"X-Forwarded-Proto": "http"},
    "Forwarded": {"Forwarded": "host=INJECT;proto=http"},
    "X-Rewrite-URL": {"X-Rewrite-URL": "/nonexistent-probe"},
    "X-Original-URL": {"X-Original-URL": "/nonexistent-probe"},
    "X-Forwarded-Prefix": {"X-Forwarded-Prefix": "/nonexistent-probe"},
    "X-HTTP-Method-Override": {"X-HTTP-Method-Override": "DELETE"},
    "X-Forwarded-For": {"X-Forwarded-For": "127.0.0.1"},
}


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    url, inject = sys.argv[1], sys.argv[2]
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for label, headers in HEADERS.items():
        real = {k: v.replace("INJECT", inject) for k, v in headers.items()}
        req = urllib.request.Request(url, headers={"User-Agent": UA, **real})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, hdrs, body = resp.status, dict(resp.headers), resp.read(120_000)
        except urllib.error.HTTPError as exc:
            status, hdrs, body = exc.code, dict(exc.headers or {}), exc.read(120_000)
        except Exception as exc:  # noqa: BLE001
            print(f"{label:26s} ERR {exc}")
            continue
        text = body.decode("utf-8", "replace")
        reflected = inject in text
        loc = hdrs.get("Location", "-")
        cache = hdrs.get("cf-cache-status", "-")
        print(
            f"{label:26s} {status!s:4s} len={len(body):6d} cache={cache:<10s} "
            f"reflect={str(reflected):5s} loc={loc[:60]}"
        )
        time.sleep(0.35)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
