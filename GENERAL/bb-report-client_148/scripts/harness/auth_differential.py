#!/usr/bin/env python3
"""auth_differential.py — compare responses to varied auth headers / origins.

Scope-enforced. Sends GET (and OPTIONS where noted) with different auth
presentations to see whether the gate behaves consistently. Read-only.

Usage: python3 scripts/harness/auth_differential.py <base_url> <paths.txt>
"""
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

VARIANTS = {
    "none": {},
    "empty_bearer": {"Authorization": "Bearer "},
    "junk_bearer": {"Authorization": "Bearer not-a-token"},
    "alg_none_jwt": {"Authorization": "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0In0."},
    "cookie_junk": {"Cookie": "__session=junk; __client_uat=0"},
    "x_forwarded_user": {"X-Forwarded-User": "admin", "X-User-Id": "admin"},
    "origin_evil": {"Origin": "https://evil.example"},
    "origin_evil_creds": {"Origin": "https://evil.example", "Cookie": "__session=junk"},
}


def request(url, headers, method="GET"):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **headers}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status, dict(resp.headers), resp.read(2000)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read(2000) if hasattr(exc, "read") else b""
    except Exception as exc:  # noqa: BLE001
        return "ERR", {}, str(exc).encode()


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    base, paths_file = sys.argv[1], sys.argv[2]
    paths = [p.strip() for p in open(paths_file, encoding="utf-8") if p.strip()]

    for path in paths:
        url = urllib.parse.urljoin(base, path)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"SKIP {url}: {exc}")
            continue
        print(f"\n### {path}")
        for label, headers in VARIANTS.items():
            status, hdrs, body = request(url, headers)
            acao = hdrs.get("Access-Control-Allow-Origin", "-")
            acac = hdrs.get("Access-Control-Allow-Credentials", "-")
            snippet = body[:70].decode("utf-8", "replace").replace("\n", " ")
            print(f"  {label:18s} {status!s:5s} acao={acao:<22s} acac={acac:<6s} {snippet}")
            time.sleep(0.25)
        # preflight
        status, hdrs, body = request(
            url,
            {"Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
             "Access-Control-Request-Headers": "authorization,content-type"},
            method="OPTIONS",
        )
        print(f"  {'preflight':18s} {status!s:5s} acao={hdrs.get('Access-Control-Allow-Origin','-')} acac={hdrs.get('Access-Control-Allow-Credentials','-')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
