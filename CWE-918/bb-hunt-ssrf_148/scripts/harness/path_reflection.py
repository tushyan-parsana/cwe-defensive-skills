#!/usr/bin/env python3
"""path_reflection.py — is the request path echoed unescaped in an error body?

Requests a path containing inert marker characters and checks whether they come
back verbatim. Only inert characters are used (no <script>, no quotes) so this
is a reflection test, not an exploit.

Usage: python3 scripts/harness/path_reflection.py <base_url> <marker>
"""
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"
PATHS = [
    "/api/v1/{m}",
    "/api/v1/{m}/x",
    "/api/v1/config{m}",
    "/api/v1/%7B{m}%7D",
]


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    base, marker = sys.argv[1], sys.argv[2]

    for template in PATHS:
        path = template.format(m=marker)
        url = urllib.parse.urljoin(base, path)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"SKIP {exc}")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="OPTIONS")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(900)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(900) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{path:44s} ERR {exc}")
            continue
        text = body.decode("utf-8", "replace")
        reflected = marker in text
        shown = " ".join(text.split())[:120]
        print(f"{path:44s} {status} reflect={str(reflected):5s} {shown}")
        time.sleep(0.35)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
