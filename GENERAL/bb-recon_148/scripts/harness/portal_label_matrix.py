#!/usr/bin/env python3
"""portal_label_matrix.py — does the portal app key come from the hostname label?

Tests the same API path on hosts that differ only in the leftmost label, to see
which labels produce `portal_session_required` (app known) vs `portal_app_unknown`.

Usage: python3 scripts/harness/portal_label_matrix.py <hosts.txt> [--path /api/v1/config]
"""
import argparse
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--path", default="/api/v1/config")
    args = ap.parse_args()

    for host in [h.strip() for h in open(args.hosts_file, encoding="utf-8") if h.strip()]:
        url = f"https://{host}{args.path}"
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"{host:48s} SKIP")
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(200)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(200) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{host:48s} ERR {exc}")
            continue
        text = body[:110].decode("utf-8", "replace").replace("\n", " ")
        print(f"{host:48s} {status}  {text}")
        time.sleep(0.4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
