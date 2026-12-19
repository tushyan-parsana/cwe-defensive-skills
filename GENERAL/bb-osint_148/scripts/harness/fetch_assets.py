#!/usr/bin/env python3
"""fetch_assets.py — download a list of asset URLs from one in-scope origin.

Every URL is scope-checked first (scope/active.yaml via _scope.py). Files are
written under the output directory using their basename. Conservative rate.

Usage: python3 scripts/harness/fetch_assets.py <base_url> <urls.txt> <outdir>
"""
import os
import sys
import time
import urllib.parse
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    base, urls_file, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(outdir, exist_ok=True)

    urls = [u.strip() for u in open(urls_file, encoding="utf-8") if u.strip()]
    saved = failed = 0
    for path in urls:
        url = urllib.parse.urljoin(base, path)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"SKIP {url}: {exc}", file=sys.stderr)
            failed += 1
            continue
        name = os.path.basename(urllib.parse.urlparse(url).path) or "index"
        dest = os.path.join(outdir, name)
        if os.path.exists(dest):
            saved += 1
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = resp.read(5_000_000)
            with open(dest, "wb") as fh:
                fh.write(data)
            saved += 1
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL {url}: {exc}", file=sys.stderr)
            failed += 1
        time.sleep(0.15)
    print(f"saved={saved} failed={failed} -> {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
