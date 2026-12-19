#!/usr/bin/env python3
"""probe_hosts.py — concurrent HTTP status probe for a host list, scope-enforced.

Reads hosts one per line, validates each against scope/active.yaml via _scope.py,
then issues a single GET per host. Hosts outside scope are skipped (never
contacted). Output TSV: host, status, final_url, size, server, title.

Usage: python3 scripts/harness/probe_hosts.py <hosts.txt> [--out out.tsv] [--workers 8]
"""
import argparse
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"
TIMEOUT = 8.0


def fetch(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            body = resp.read(200_000)
            return resp.status, resp.geturl(), len(body), resp.headers.get("server", ""), body
    except urllib.error.HTTPError as exc:
        body = exc.read(200_000) if hasattr(exc, "read") else b""
        return exc.code, url, len(body), exc.headers.get("server", "") if exc.headers else "", body
    except Exception as exc:  # noqa: BLE001 - report and continue
        return "ERR", url, 0, type(exc).__name__, b""


def title_of(body: bytes) -> str:
    text = body.decode("utf-8", "replace")
    match = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:100] if match else ""


def probe(host: str):
    url = f"https://{host}/"
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        return (host, "SKIP", "", 0, "", str(exc)[:70])
    status, final, size, server, body = fetch(url)
    return (host, status, final, size, server, title_of(body))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--out", default="")
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()

    hosts = [h.strip() for h in open(args.hosts_file, encoding="utf-8") if h.strip()]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(probe, hosts))

    text = "\n".join("\t".join(str(c) for c in r) for r in rows) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
