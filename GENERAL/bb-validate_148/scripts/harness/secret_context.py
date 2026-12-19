#!/usr/bin/env python3
"""secret_context.py — print secret-shaped matches with surrounding context.

Values are redacted to a short prefix; context is kept so a human can judge
whether the value is a live credential or a placeholder/public key.

Usage: python3 scripts/harness/secret_context.py <dir> [--context 100]
"""
import argparse
import os
import re

PATTERNS = {
    "gcp_key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "phc": re.compile(r"phc_[A-Za-z0-9_]{10,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
    "pk_live": re.compile(r"pk_live_[A-Za-z0-9]{10,}"),
    "sk_live": re.compile(r"sk_live_[A-Za-z0-9]{10,}"),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("directory")
    ap.add_argument("--context", type=int, default=100)
    args = ap.parse_args()

    for root, _dirs, files in os.walk(args.directory):
        for name in sorted(files):
            if not name.endswith((".js", ".html", ".json", ".txt")):
                continue
            path = os.path.join(root, name)
            raw = open(path, encoding="utf-8", errors="replace").read()
            for label, regex in PATTERNS.items():
                for match in regex.finditer(raw):
                    start = max(0, match.start() - args.context)
                    end = min(len(raw), match.end() + args.context)
                    redacted = match.group(0)[:8] + "…REDACTED"
                    ctx = raw[start:match.start()] + redacted + raw[match.end():end]
                    print(f"--- {path} [{label}] len={len(match.group(0))}")
                    print("   " + ctx.replace("\n", " ")[: args.context * 2 + 40])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
