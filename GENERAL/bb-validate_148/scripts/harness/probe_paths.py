#!/usr/bin/env python3
"""probe_paths.py — GET a list of paths on one base URL, scope-enforced.

Each request is validated against scope/active.yaml. Records status, size,
content-type, and a short body prefix. Sequential with a delay to stay polite.

Usage: python3 scripts/harness/probe_paths.py <base_url> <paths.txt> [--out tsv]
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
    ap.add_argument("--out", default="")
    ap.add_argument("--delay", type=float, default=0.4)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--data", default="")
    ap.add_argument("--header", action="append", default=[])
    args = ap.parse_args()

    headers = {"User-Agent": UA, "Accept": "application/json,*/*"}
    for item in args.header:
        key, _, value = item.partition(":")
        headers[key.strip()] = value.strip()
    payload = args.data.encode() if args.data else None

    paths = [p.strip() for p in open(args.paths_file, encoding="utf-8") if p.strip()]
    rows = []
    for path in paths:
        url = urllib.parse.urljoin(args.base_url, path)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            rows.append((path, "SKIP", 0, "", str(exc)[:60]))
            continue
        req = urllib.request.Request(url, headers=headers, method=args.method, data=payload)
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                body = resp.read(20_000)
                rows.append((path, resp.status, len(body), resp.headers.get("content-type", ""), body[:160].decode("utf-8", "replace").replace("\n", " ")))
        except urllib.error.HTTPError as exc:
            body = exc.read(20_000) if hasattr(exc, "read") else b""
            rows.append((path, exc.code, len(body), exc.headers.get("content-type", "") if exc.headers else "", body[:160].decode("utf-8", "replace").replace("\n", " ")))
        except Exception as exc:  # noqa: BLE001
            rows.append((path, "ERR", 0, type(exc).__name__, ""))
        time.sleep(args.delay)

    text = "\n".join("\t".join(str(c) for c in r) for r in rows) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
