#!/usr/bin/env python3
"""dns_brute.py — concurrent DNS brute force using the system resolver.

Reads a wordlist of labels, appends the base domain, and resolves A records with
a bounded thread pool. Only names that resolve are printed. This is passive DNS
querying against public resolvers, not traffic to the target.

Usage: python3 scripts/harness/dns_brute.py <wordlist> <base_domain> [--out FILE] [--workers 40]
"""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

from _scope import ScopeError, assert_in_scope


def resolve(name: str):
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET)
        ips = sorted({info[4][0] for info in infos})
        return name, ips
    except Exception:  # noqa: BLE001 - NXDOMAIN and timeouts both mean "no"
        return name, []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("wordlist")
    ap.add_argument("base_domain")
    ap.add_argument("--out", default="")
    ap.add_argument("--workers", type=int, default=40)
    args = ap.parse_args()

    try:
        assert_in_scope(f"https://{args.base_domain}/")
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    labels = [w.strip() for w in open(args.wordlist, encoding="utf-8", errors="replace")
              if w.strip() and not w.startswith("#")]
    names = [f"{label}.{args.base_domain}" for label in labels]

    hits = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for name, ips in pool.map(resolve, names):
            if ips:
                hits.append((name, ips))
                print(f"{name:52s} {' '.join(ips[:3])}", flush=True)

    print(f"\n{len(hits)} resolving / {len(names)} tried", file=sys.stderr)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            for name, ips in hits:
                fh.write(f"{name}\t{' '.join(ips)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
