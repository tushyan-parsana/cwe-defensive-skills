#!/usr/bin/env python3
"""multi_env_compare.py — same path on several hosts, compare status/body prefix.

Scope-enforced. Useful to spot environments where auth is weaker.

Usage: python3 scripts/harness/multi_env_compare.py <paths.txt> <hosts.txt>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def main() -> int:
    paths = [p.strip() for p in open(sys.argv[1], encoding="utf-8") if p.strip()]
    hosts = [h.strip() for h in open(sys.argv[2], encoding="utf-8") if h.strip()]

    for path in paths:
        print(f"\n### {path}")
        for host in hosts:
            url = f"https://{host}{path}"
            try:
                assert_in_scope(url)
            except ScopeError as exc:
                print(f"  {host:40s} SKIP")
                continue
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    status, body = resp.status, resp.read(300)
            except urllib.error.HTTPError as exc:
                status, body = exc.code, (exc.read(300) if hasattr(exc, "read") else b"")
            except Exception as exc:  # noqa: BLE001
                print(f"  {host:40s} ERR {exc}")
                continue
            print(f"  {host:40s} {status}  {body[:110].decode('utf-8', 'replace').replace(chr(10), ' ')}")
            time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
