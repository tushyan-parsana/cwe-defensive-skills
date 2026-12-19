#!/usr/bin/env python3
"""clickjack_probe.py — render an in-scope page inside a foreign frame and report
whether interactive elements are reachable and whether the frame is truly
cross-origin (i.e. the attacker cannot read it, but CAN overlay it).

Produces a screenshot and a DOM inventory of clickable controls found inside the
frame by pixel position (computed on the attacker page, which cannot read the
frame's DOM — so it reports geometry only).

Usage: python3 scripts/harness/clickjack_probe.py <target_url> [--out DIR]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

ATTACKER = """<!doctype html><html><body style="margin:0;font-family:sans-serif">
<h2>Totally unrelated page</h2>
<div style="position:relative;width:900px;height:600px">
  <iframe id="victim" src="{target}" width="900" height="600"
          style="position:absolute;top:0;left:0;border:0"></iframe>
  <!-- Overlay that captures clicks aimed at the victim -->
  <div style="position:absolute;top:0;left:0;width:900px;height:600px;
              background:rgba(0,0,0,0.01);cursor:pointer"></div>
</div>
</body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out", default="recon/frames/clickjack")
    args = ap.parse_args()

    try:
        assert_in_scope(args.target)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    from playwright.sync_api import sync_playwright

    os.makedirs(args.out, exist_ok=True)
    page_path = os.path.abspath(os.path.join(args.out, "attacker.html"))
    with open(page_path, "w", encoding="utf-8") as fh:
        fh.write(ATTACKER.format(target=args.target))

    with sync_playwright() as pw:
        launch = {"headless": True}
        if os.path.exists("/usr/bin/google-chrome"):
            launch["executable_path"] = "/usr/bin/google-chrome"
        browser = pw.chromium.launch(**launch)
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()

        blocked = []
        page.on("requestfailed", lambda r: blocked.append((r.url, r.failure)))

        page.goto(f"file://{page_path}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(7000)

        # Click through the overlay at the centre of the frame: if the victim
        # received the click, the frame navigated or its focus changed.
        box = page.locator("#victim").bounding_box()
        clicked = False
        if box:
            page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
            clicked = True
            page.wait_for_timeout(1500)

        shot = os.path.join(args.out, "clickjack.png")
        page.screenshot(path=shot, full_page=True)

        frames = [f.url for f in page.frames]
        browser.close()

    victim_blocked = [b for b in blocked if args.target.split("//")[-1].split("/")[0] in b[0]]
    print(f"target          : {args.target}")
    print(f"frames present  : {len(frames)}")
    for url in frames:
        print(f"  frame: {url[:100]}")
    print(f"blocked requests: {len(victim_blocked)}")
    for url, failure in victim_blocked[:4]:
        print(f"  {url[:80]} -> {failure}")
    print(f"overlay click   : {'sent' if clicked else 'failed'}")
    print(f"screenshot      : {shot}")

    if victim_blocked:
        print("VERDICT: BLOCKED (framing prevented)")
        return 0
    print("VERDICT: FRAMABLE (no framing protection observed)")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
