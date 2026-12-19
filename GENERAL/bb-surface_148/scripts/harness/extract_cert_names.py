#!/usr/bin/env python3
"""Extract unique DNS names from a certspotter issuances JSON dump.

Usage: python3 extract_cert_names.py <certspotter.json> <out.txt>
"""
import json
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as fh:
        data = json.load(fh)
    names = set()
    for issuance in data:
        for name in issuance.get("dns_names", []) or []:
            names.add(name.lower().rstrip("."))
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(names)) + "\n")
    print(f"{len(names)} names -> {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
