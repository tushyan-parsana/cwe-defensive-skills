#!/usr/bin/env python3
"""frame_check.py — can an in-scope page be framed by a foreign origin?

Loads an attacker-origin page that iframes the target, then reports whether the
target rendered inside the frame (framable) or was blocked. Uses Playwright.

The attacker page is data: URL served from a local file; no external host is
contacted. Target navigation is scope-checked.

Usage: python3 scripts/harness/frame_check.py <target_url> [--out DIR]
Exit 3 = target appears framable.
"""
import argparse
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

ATTACKER = """<!doctype html><html><body style="margin:0">
<h1 id="h">attacker page</h1>
<iframe id="victim" src="{target}" width="900" height="600"></iframe>
</body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out", default="recon/frames/framecheck")
    args = ap.parse_args()

    try:
        assert_in_scope(args.target)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("ERROR: playwright tidak terpasang", file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)
    html = ATTACKER.format(target=args.target)
    page_path = os.path.abspath(os.path.join(args.out, "attacker.html"))
    with open(page_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    with sync_playwright() as pw:
        # Pakai Chrome sistem bila ada; fallback ke chromium bawaan Playwright.
        launch_args = {"headless": True}
        chrome_path = "/usr/bin/google-chrome"
        if os.path.exists(chrome_path):
            launch_args["executable_path"] = chrome_path
        browser = pw.chromium.launch(**launch_args)
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()
        console_errors = []
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)

        page.goto(f"file://{page_path}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(6000)

        result = page.evaluate(
            """() => {
                const f = document.getElementById('victim');
                let framed = false, title = '', bodyLen = 0, err = '';
                try {
                    const d = f.contentDocument;
                    if (d && d.body) { framed = true; title = d.title || ''; bodyLen = d.body.innerHTML.length; }
                } catch (e) { err = String(e); }
                return {framed, title, bodyLen, err, hasContentWindow: !!f.contentWindow};
            }"""
        )

        shot = os.path.join(args.out, "frame_result.png")
        page.screenshot(path=shot, full_page=True)
        browser.close()

    print(f"target        : {args.target}")
    print(f"framed        : {result['framed']}")
    print(f"frame title   : {result['title']!r}")
    print(f"frame bodyLen : {result['bodyLen']}")
    print(f"dom access err: {result['err'] or '(none)'}")
    print(f"screenshot    : {shot}")
    if console_errors:
        print("console errors:")
        for item in console_errors[:5]:
            print(f"  {item[:160]}")

    return 3 if result["framed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
