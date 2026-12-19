#!/usr/bin/env python3
"""error_reflection.py — does an error body echo attacker-controlled input?

The console API returns a JSON error containing "url": "<request url>". If that
value is derived from the Host / X-Forwarded-* headers rather than the routing
table, an attacker can make the API echo arbitrary content (and, if the URL is
ever used in a redirect or rendered by a client, that becomes exploitable).

Read-only. Sends the same request with several host-override headers and reports
whether the injected value appears in the response body.

Usage: python3 scripts/harness/error_reflection.py <url> <inject_value>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

VARIANTS = {
    "baseline": {},
    "X-Forwarded-Host": {"X-Forwarded-Host": "INJECT"},
    "X-Forwarded-Proto": {"X-Forwarded-Proto": "INJECT"},
    "X-Original-Host": {"X-Original-Host": "INJECT"},
    "X-Forwarded-Server": {"X-Forwarded-Server": "INJECT"},
    "Forwarded": {"Forwarded": "host=INJECT"},
    "X-Forwarded-Port": {"X-Forwarded-Port": "INJECT"},
    "X-Request-URI": {"X-Request-URI": "/INJECT"},
    "X-Rewrite-URL": {"X-Rewrite-URL": "/INJECT"},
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

    for label, headers in VARIANTS.items():
        real = {k: v.replace("INJECT", inject) for k, v in headers.items()}
        req = urllib.request.Request(url, headers={"User-Agent": UA, **real}, method="OPTIONS")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(900)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(900) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:20s} ERR {exc}")
            continue
        text = body.decode("utf-8", "replace")
        reflected = inject in text
        shown = " ".join(text.split())[:130]
        print(f"{label:20s} {status} reflect={str(reflected):5s} {shown}")
        time.sleep(0.35)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
