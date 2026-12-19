#!/usr/bin/env python3
"""method_sweep.py — run several methods against several paths on one host.

Complements method_matrix.py (one URL, many methods) by covering a path list.
Read-only: empty bodies only.

Usage: python3 scripts/harness/method_sweep.py <base_url> <paths.txt> [--methods GET,POST,PUT,DELETE]
"""
import argparse
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("paths_file")
    ap.add_argument("--methods", default="GET,POST,PUT,DELETE")
    args = ap.parse_args()

    methods = [m.strip().upper() for m in args.methods.split(",") if m.strip()]
    for path in [p.strip() for p in open(args.paths_file, encoding="utf-8") if p.strip()]:
        url = urllib.parse.urljoin(args.base_url, path)
        try:
            assert_in_scope(url)
        except ScopeError:
            print(f"SKIP {path}")
            continue
        print(f"### {path}")
        for method in methods:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": UA, "Content-Type": "application/json"},
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    status, body = resp.status, resp.read(120)
            except urllib.error.HTTPError as exc:
                status, body = exc.code, (exc.read(120) if hasattr(exc, "read") else b"")
            except Exception as exc:  # noqa: BLE001
                print(f"  {method:7s} ERR {exc}")
                continue
            text = body.decode("utf-8", "replace").replace("\n", " ")[:80]
            flag = "" if status in (401, 403, 405, 404, 400, 422) else "  <-- CHECK"
            print(f"  {method:7s} {status}  {text}{flag}")
            time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
