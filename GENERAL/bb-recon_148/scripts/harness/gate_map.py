#!/usr/bin/env python3
"""gate_map.py — which auth gate answers for each path on a host?

Different error codes indicate different middleware:
  missing_token              -> generic Clerk gate
  forge_user_context_required-> console/edge-minted context gate
  portal_app_unknown         -> portal routing gate

Mapping where each gate applies can reveal a path that falls through both.

Usage: python3 scripts/harness/gate_map.py <base_url> <paths.txt>
"""
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def classify(body: str) -> str:
    if "forge_user_context_required" in body:
        return "GATE:edge-context"
    if "portal_app_unknown" in body:
        return "GATE:portal-unknown"
    if "portal_session_required" in body:
        return "GATE:portal-session"
    if "missing_token" in body:
        return "GATE:clerk"
    if "cookie_origin_refused" in body:
        return "GATE:origin"
    if "invalid_token" in body:
        return "GATE:token-invalid"
    return "OTHER"


def main() -> int:
    base, paths_file = sys.argv[1], sys.argv[2]
    for path in [p.strip() for p in open(paths_file, encoding="utf-8") if p.strip()]:
        url = urllib.parse.urljoin(base, path)
        try:
            assert_in_scope(url)
        except ScopeError:
            print(f"SKIP {path}")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(400)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(400) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{path:50s} ERR {exc}")
            continue
        text = body.decode("utf-8", "replace")
        print(f"{path:50s} {status}  {classify(text)}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
