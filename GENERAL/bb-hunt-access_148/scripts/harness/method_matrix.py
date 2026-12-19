#!/usr/bin/env python3
"""method_matrix.py — does the auth gate cover every HTTP method?

Some gateways protect GET/POST but let PUT/DELETE/PATCH/OPTIONS/HEAD through.
Sends each method with an empty body to an unauthenticated endpoint and records
status. A non-401 response is a candidate and must be investigated further.

Read-only: bodies are empty; no object is created or modified.

Usage: python3 scripts/harness/method_matrix.py <url> [--path-suffix]
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND"]


def main() -> int:
    url = sys.argv[1]
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for method in METHODS:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(200)
                allow = resp.headers.get("allow", "")
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = exc.read(200) if hasattr(exc, "read") else b""
            allow = (exc.headers or {}).get("allow", "")
        except Exception as exc:  # noqa: BLE001
            print(f"{method:9s} ERR {exc}")
            continue
        flag = "" if status in (401, 403, 405, 404, 400) else "  <-- CHECK"
        text = body[:90].decode("utf-8", "replace").replace("\n", " ")
        print(f"{method:9s} {status}  {text}{('  allow=' + allow) if allow else ''}{flag}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
