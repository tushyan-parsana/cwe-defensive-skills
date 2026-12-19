#!/usr/bin/env python3
"""frame_session_test.py — does a framed page behave as authenticated?

Sets a plausible session cookie in the browser context (value is junk, not a real
session) and checks whether the framed page renders the signed-in UI or the
sign-in UI. This distinguishes "framable but harmless" from "framable and
session-bearing".

Because Clerk session cookies are SameSite=Lax, they are NOT sent in a
cross-site iframe. This test documents that behaviour rather than assuming it.

Usage: python3 scripts/harness/frame_session_test.py <target_url> [--out DIR]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

ATTACKER = """<!doctype html><html><body style="margin:0">
<iframe id="victim" src="{target}" width="900" height="600" style="border:0"></iframe>
</body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out", default="recon/frames/frame_session")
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

    host = args.target.split("//")[-1].split("/")[0]
    domain = ".".join(host.split(".")[-2:])

    with sync_playwright() as pw:
        launch = {"headless": True}
        if os.path.exists("/usr/bin/google-chrome"):
            launch["executable_path"] = "/usr/bin/google-chrome"
        browser = pw.chromium.launch(**launch)
        ctx = browser.new_context(ignore_https_errors=True)

        # Junk cookie, SameSite=Lax — exactly how Clerk marks its session cookie.
        ctx.add_cookies([{
            "name": "__client_uat",
            "value": "1792558000",
            "domain": f".{domain}",
            "path": "/",
            "secure": True,
            "sameSite": "Lax",
        }])

        page = ctx.new_page()
        page.goto(f"file://{page_path}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(7000)

        # Ask the framed origin directly what it thinks our session is.
        api = page.evaluate(
            """async (host) => {
                try {
                    const r = await fetch('https://' + host + '/api/v1/config', {credentials: 'include'});
                    return {status: r.status, body: (await r.text()).slice(0, 120)};
                } catch (e) { return {error: String(e)}; }
            }""",
            host,
        )

        shot = os.path.join(args.out, "framed_session.png")
        page.screenshot(path=shot, full_page=True)
        browser.close()

    print(f"target           : {args.target}")
    print(f"junk __client_uat: set (SameSite=Lax, domain .{domain})")
    print(f"cross-origin fetch from attacker page: {api}")
    print(f"screenshot       : {shot}")
    if api.get("status") == 403 and "cookie_origin_refused" in api.get("body", ""):
        print("VERDICT: cookie NOT usable from foreign origin (origin gate + SameSite)")
    elif api.get("status") == 401:
        print("VERDICT: cookie sent but invalid (expected with junk value)")
    else:
        print("VERDICT: inspect manually")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
