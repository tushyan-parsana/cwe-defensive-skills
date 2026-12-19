#!/usr/bin/env python3
"""reflection_encoding.py — is reflected input JSON-encoded and HTML-escaped?

Sends inert-but-structural characters (quotes, angle brackets, backslash) in the
path and checks the raw response bytes to see whether they are escaped in the
JSON body. A raw `"` or `<` inside a JSON string would indicate broken encoding.

Usage: python3 scripts/harness/reflection_encoding.py <base_url>
"""
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

# Percent-encoded so the request line stays valid; these decode to structural chars.
PAYLOADS = {
    "quote": "%22",
    "angle": "%3Cx%3E",
    "backslash": "%5C",
    "newline": "%0A",
    "brace": "%7B%7D",
    "amp": "%26",
}


def main() -> int:
    base = sys.argv[1]
    for label, enc in PAYLOADS.items():
        url = f"{base.rstrip('/')}/api/v1/REFL{enc}END"
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"SKIP {exc}")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="OPTIONS")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, raw = resp.status, resp.read(1200)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, (exc.read(1200) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:10s} ERR {exc}")
            continue
        text = raw.decode("utf-8", "replace")
        # show only the url field
        start = text.find('"url"')
        fragment = " ".join(text[start:start + 150].split()) if start >= 0 else " ".join(text.split())[:150]
        print(f"{label:10s} {status}  {fragment}")
        time.sleep(0.35)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
