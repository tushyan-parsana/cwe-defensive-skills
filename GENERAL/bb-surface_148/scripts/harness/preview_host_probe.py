#!/usr/bin/env python3
"""preview_host_probe.py — test how the preview edge routes an unknown host.

Compares a random label, a plausible slug, and variants that try to influence
routing (path prefix, query param, X-Forwarded-Host). Read-only GETs.

Usage: python3 scripts/harness/preview_host_probe.py <base_domain>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"

def cases(host: str, sibling: str) -> list:
    """Build probe set for a preview host that shares an edge with a sibling."""
    return [
        ("random-label", f"https://zzqx8v2mprobe.{host}/", {}),
        ("random-path", f"https://zzqx8v2mprobe.{host}/api/health", {}),
        ("traversal-path", f"https://zzqx8v2mprobe.{host}/../api/health", {}),
        ("encoded-traversal", f"https://zzqx8v2mprobe.{host}/%2e%2e/api/health", {}),
        ("admin-path", f"https://zzqx8v2mprobe.{host}/admin", {}),
        ("xff-host", f"https://zzqx8v2mprobe.{host}/", {"X-Forwarded-Host": sibling}),
        ("x-orig-host", f"https://zzqx8v2mprobe.{host}/", {"X-Original-Host": sibling}),
        ("x-forwarded-uri", f"https://zzqx8v2mprobe.{host}/", {"X-Forwarded-Uri": "/api/health"}),
        ("x-envoy-original", f"https://zzqx8v2mprobe.{host}/", {"X-Envoy-Original-Path": "/api/health"}),
    ]


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: preview_host_probe.py <preview-host> [sibling-host]")
        return 2
    host = sys.argv[1]
    sibling = sys.argv[2] if len(sys.argv) > 2 else host
    for label, url, headers in cases(host, sibling):
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"{label:20s} SKIP {exc}")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA, **headers})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body, hdrs = resp.status, resp.read(300), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(300) if hasattr(exc, "read") else b"")
            hdrs = dict(exc.headers or {})
        except Exception as exc:  # noqa: BLE001
            print(f"{label:20s} ERR {exc}")
            continue
        rid = hdrs.get("x-request-id", "-")
        print(f"{label:20s} {status} rid={rid} {body[:100].decode('utf-8', 'replace').replace(chr(10), ' ')}")
        time.sleep(0.4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
