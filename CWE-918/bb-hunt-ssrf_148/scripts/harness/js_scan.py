#!/usr/bin/env python3
"""js_scan.py — mine JS bundles for API routes, hosts, and secret-shaped strings.

Usage: python3 scripts/harness/js_scan.py <dir> [--top N]

Outputs (stdout, grouped):
  API_PATHS   — /api/..., /v1/..., /internal/... string literals
  HOSTS       — absolute URLs and bare hostnames
  SECRETS     — candidate keys/tokens (value redacted to first 6 chars)
  INTERESTING — authz words, storage keys, feature flags, debug hooks
"""
import argparse
import collections
import os
import re

API_RE = re.compile(r"""["'`](/(?:api|v1|v2|internal|admin|graphql|rpc|trpc|oauth|auth|billing|org|orgs|workspace|projects?)/[A-Za-z0-9_\-/.:{}$%]*)["'`]""")
HOST_RE = re.compile(r"""https?://([A-Za-z0-9._-]+\.[A-Za-z]{2,})""")
BARE_HOST_RE = re.compile(r"""["'`]([a-z0-9][a-z0-9.-]*\.[a-z]{2,})["'`]""")
SECRET_RES = [
    ("aws_akid", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("gcp_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("sk_live", re.compile(r"\bsk_live_[0-9A-Za-z]{10,}\b")),
    ("sk_test", re.compile(r"\bsk_test_[0-9A-Za-z]{10,}\b")),
    ("pk_live", re.compile(r"\bpk_live_[0-9A-Za-z]{10,}\b")),
    ("stripe_whsec", re.compile(r"\bwhsec_[0-9A-Za-z]{10,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b")),
    ("slack", re.compile(r"\bxox[abpsr]-[0-9A-Za-z-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("generic_secret", re.compile(r"""(?i)\b(?:api[_-]?key|secret|password|token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-]{24,})["']""")),
]
INTERESTING_RE = re.compile(
    r"""(?i)(isAdmin|is_admin|adminOnly|role\s*[:=]\s*["']admin|hasPermission|permission[s]?\s*[:=]|
    impersonat|tenantId|orgId|userId|localStorage\.setItem|sessionStorage\.setItem|
    debug\s*[:=]\s*true|__DEV__|feature[_-]?flag)""",
    re.X,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("directory")
    ap.add_argument("--top", type=int, default=60)
    args = ap.parse_args()

    api = collections.Counter()
    hosts = collections.Counter()
    secrets = collections.defaultdict(set)
    interesting = collections.Counter()

    for name in sorted(os.listdir(args.directory)):
        path = os.path.join(args.directory, name)
        if not os.path.isfile(path):
            continue
        raw = open(path, encoding="utf-8", errors="replace").read()
        for match in API_RE.finditer(raw):
            api[match.group(1)] += 1
        for match in HOST_RE.finditer(raw):
            hosts[match.group(1).lower()] += 1
        for match in BARE_HOST_RE.finditer(raw):
            hosts[match.group(1).lower()] += 1
        for label, regex in SECRET_RES:
            for match in regex.finditer(raw):
                value = match.group(1) if match.groups() else match.group(0)
                secrets[label].add(value[:6] + "…")
        for match in INTERESTING_RE.finditer(raw):
            interesting[match.group(0)[:40]] += 1

    print("=== API_PATHS ===")
    for path, count in api.most_common(args.top):
        print(f"{count:4d}  {path}")
    print("\n=== HOSTS ===")
    for host, count in hosts.most_common(args.top):
        print(f"{count:4d}  {host}")
    print("\n=== SECRETS (redacted) ===")
    if not secrets:
        print("(none)")
    for label, values in sorted(secrets.items()):
        print(f"{label}: {len(values)} unique")
        for value in sorted(values)[:5]:
            print(f"   {value}")
    print("\n=== INTERESTING ===")
    for token, count in interesting.most_common(args.top):
        print(f"{count:4d}  {token}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
