#!/usr/bin/env python3
"""clerk_fapi_probe.py — check public Clerk FAPI surfaces for misconfiguration.

Non-destructive: only GET endpoints and a POST to /v1/client/sign_ins with a
nonexistent identifier (to observe error taxonomy / user enumeration). No account
is created, no email is sent.

Usage: python3 scripts/harness/clerk_fapi_probe.py <fapi_base> [origin]
"""
import json
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"
ORIGIN = None  # set from argv[2], else omitted


def call(url, method="GET", body=None, extra=None):
    headers = {"User-Agent": UA}
    if ORIGIN:
        headers["Origin"] = ORIGIN
    data = None
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = body.encode()
    if extra:
        headers.update(extra)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status, resp.read(1500).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, (exc.read(1500) if hasattr(exc, "read") else b"").decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return "ERR", str(exc)


def main() -> int:
    global ORIGIN
    if len(sys.argv) < 2:
        print("usage: clerk_fapi_probe.py <fapi_base> [origin]")
        return 2
    base = sys.argv[1].rstrip("/")
    ORIGIN = sys.argv[2] if len(sys.argv) > 2 else None
    checks = [
        ("GET", f"{base}/v1/environment"),
        ("GET", f"{base}/v1/client?_clerk_js_version=5.0.0"),
        ("GET", f"{base}/v1/jwks"),
        ("GET", f"{base}/.well-known/jwks.json"),
        ("GET", f"{base}/v1/client/sessions"),
    ]
    for method, url in checks:
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"SKIP {url}: {exc}")
            continue
        status, body = call(url, method)
        print(f"{method:4s} {url.replace(base, ''):42s} {status}  {body[:150].replace(chr(10), ' ')}")
        time.sleep(0.3)

    # sign-in attempt with a nonexistent identifier: observe error taxonomy only
    url = f"{base}/v1/client/sign_ins"
    body = "identifier=nonexistent-probe%40example.invalid&strategy=password&password=NotARealPassword123%21"
    try:
        assert_in_scope(url)
        status, resp = call(url, "POST", body)
        print(f"\nPOST /v1/client/sign_ins (nonexistent user) {status}")
        try:
            parsed = json.loads(resp)
            errs = parsed.get("errors", [])
            for err in errs:
                print(f"   code={err.get('code')} message={err.get('message')} meta={err.get('meta')}")
        except json.JSONDecodeError:
            print("   ", resp[:200])
    except ScopeError as exc:
        print(f"SKIP sign_ins: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
