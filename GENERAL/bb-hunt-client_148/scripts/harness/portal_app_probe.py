#!/usr/bin/env python3
"""portal_app_probe.py — how is a "portal app" resolved for a host?

A handoff host on the edge answers 404 `portal_app_unknown`
("no portal app is served on this host") on API paths, while its sibling does
not. That means the portal app is looked up from the request host. This checks
whether the lookup can be influenced by headers, subdomain label, or path.

Read-only GETs. No object is created.

Usage: python3 scripts/harness/portal_app_probe.py <host> [portal-host]
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

def cases(portal: str) -> list:
    """Header/spoof cases that try to make the edge resolve a sibling portal app."""
    return [
        ("baseline", "https://{h}/api/v1/config", {}),
        ("xff-host", "https://{h}/api/v1/config", {"X-Forwarded-Host": portal}),
        ("x-orig-host", "https://{h}/api/v1/config", {"X-Original-Host": portal}),
        ("forwarded", "https://{h}/api/v1/config", {"Forwarded": f"host={portal}"}),
        ("x-portal-host", "https://{h}/api/v1/config", {"X-Portal-Host": portal}),
        ("x-portal-app", "https://{h}/api/v1/config", {"X-Portal-App": "portal"}),
        ("x-portal-app-id", "https://{h}/api/v1/config", {"X-Portal-App-Id": "portal"}),
        ("host-override", "https://{h}/api/v1/config", {"Host": portal}),
        ("baseline-root", "https://{h}/", {}),
        ("baseline-agreements", "https://{h}/agreements", {}),
    ]


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: portal_app_probe.py <host> [portal-host]")
        return 2
    host = sys.argv[1]
    portal = sys.argv[2] if len(sys.argv) > 2 else host
    for label, template, headers in cases(portal):
        url = template.format(h=host)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"{label:20s} SKIP {exc}")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA, **headers})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(200)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(200) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:20s} ERR {exc}")
            continue
        text = body[:120].decode("utf-8", "replace").replace("\n", " ")
        print(f"{label:20s} {status}  {text}")
        time.sleep(0.4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
