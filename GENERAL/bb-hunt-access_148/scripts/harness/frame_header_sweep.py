#!/usr/bin/env python3
"""frame_header_sweep.py — classify framing protection for a host list.

For each host, reads X-Frame-Options and CSP frame-ancestors from the response
headers only (no browser). Reports:
  PROTECTED  — XFO deny/sameorigin, or CSP frame-ancestors that excludes '*'
  FRAMABLE   — neither header present, or CSP allows any ancestor
  UNKNOWN    — non-200 response

Scope-enforced.

Usage: python3 scripts/harness/frame_header_sweep.py <hosts.txt> [--out tsv]
"""
import argparse
import re
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def classify(hdrs) -> tuple[str, str]:
    xfo = (hdrs.get("x-frame-options") or "").strip().lower()
    csp = (hdrs.get("content-security-policy") or "")
    match = re.search(r"frame-ancestors([^;]*)", csp, re.I)
    ancestors = match.group(1).strip() if match else ""

    if xfo in ("deny", "sameorigin"):
        return "PROTECTED", f"XFO:{xfo}"
    if ancestors:
        if "'none'" in ancestors:
            return "PROTECTED", f"CSP:{ancestors[:40]}"
        if "*" in ancestors:
            return "FRAMABLE", f"CSP:{ancestors[:40]}"
        return "PROTECTED", f"CSP:{ancestors[:40]}"
    return "FRAMABLE", "no XFO, no frame-ancestors"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    rows = []
    for host in [h.strip() for h in open(args.hosts_file, encoding="utf-8") if h.strip()]:
        url = f"https://{host}/"
        try:
            assert_in_scope(url)
        except ScopeError:
            rows.append((host, "SKIP", ""))
            continue
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, hdrs = resp.status, resp.headers
        except urllib.error.HTTPError as exc:
            status, hdrs = exc.code, (exc.headers or {})
        except Exception:  # noqa: BLE001
            rows.append((host, "ERR", ""))
            continue
        if status != 200:
            rows.append((host, f"UNKNOWN({status})", ""))
            continue
        verdict, detail = classify(hdrs)
        rows.append((host, verdict, detail))
        time.sleep(0.25)

    for host, verdict, detail in rows:
        if verdict != "SKIP":
            print(f"{verdict:10s} {host:48s} {detail}")

    framable = [r for r in rows if r[1] == "FRAMABLE"]
    print(f"\nFRAMABLE: {len(framable)} / {len([r for r in rows if r[1] not in ('SKIP',)])}")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write("\t".join(row) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
