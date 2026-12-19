#!/usr/bin/env python3
"""origin_matrix.py — which Origin values are accepted by the cookie gate?

Read-only: sends a junk session cookie (invalid) with each Origin and records
the response code/message. A 401 (token error) means the origin passed the gate;
403 cookie_origin_refused means it was rejected.

Usage: python3 scripts/harness/origin_matrix.py <url> <origins.txt>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    url, origins_file = sys.argv[1], sys.argv[2]
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    origins = [o.strip() for o in open(origins_file, encoding="utf-8") if o.strip()]
    for origin in origins:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": UA, "Origin": origin, "Cookie": "__session=junk"},
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(200)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read(200)
        except Exception as exc:  # noqa: BLE001
            print(f"{origin:45s} ERR {exc}")
            continue
        verdict = "PASSED_GATE" if status == 401 else ("REFUSED" if status == 403 else f"OTHER({status})")
        print(f"{origin:45s} {status}  {verdict:12s} {body[:80].decode('utf-8','replace')}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
