#!/usr/bin/env python3
"""frame_check2.py — framed-or-not, with a positive control.

Loads a data: attacker page that iframes the target. Reports:
  - blocked_by_header : the frame request failed / response was blocked
  - framable          : the frame rendered and contentDocument is readable
  - loaded_opaque     : frame loaded but cross-origin (expected for a real app)

A positive control (a host known to allow framing) must report `framable`
for the test to be meaningful.

Usage: python3 scripts/harness/frame_check2.py <target_url> [--out DIR]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

ATTACKER = """<!doctype html><html><body style="margin:0">
<iframe id="victim" src="{target}" width="900" height="600"></iframe>
</body></html>"""


def run(target: str, out: str) -> str:
    from playwright.sync_api import sync_playwright

    os.makedirs(out, exist_ok=True)
    page_path = os.path.abspath(os.path.join(out, "attacker.html"))
    with open(page_path, "w", encoding="utf-8") as fh:
        fh.write(ATTACKER.format(target=target))

    with sync_playwright() as pw:
        launch = {"headless": True}
        if os.path.exists("/usr/bin/google-chrome"):
            launch["executable_path"] = "/usr/bin/google-chrome"
        browser = pw.chromium.launch(**launch)
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()

        frame_events = []
        page.on("requestfailed", lambda r: frame_events.append(("failed", r.url, r.failure)))
        page.on("response", lambda r: frame_events.append(("response", r.url, r.status)))

        page.goto(f"file://{page_path}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(7000)

        info = page.evaluate(
            """() => {
                const f = document.getElementById('victim');
                let framed = false, title = '', bodyLen = 0, err = '';
                try {
                    const d = f.contentDocument;
                    if (d && d.body && d.body.innerHTML.length > 0) {
                        framed = true; title = d.title || ''; bodyLen = d.body.innerHTML.length;
                    }
                } catch (e) { err = String(e); }
                return {framed, title, bodyLen, err};
            }"""
        )
        page.screenshot(path=os.path.join(out, "frame_result.png"), full_page=True)
        browser.close()

    victim_events = [e for e in frame_events if target.split("//")[-1].split("/")[0] in e[1]]
    print(f"target   : {target}")
    print(f"framed   : {info['framed']}  title={info['title']!r} len={info['bodyLen']} err={info['err'] or '-'}")
    for kind, url, detail in victim_events[:6]:
        print(f"  {kind:8s} {url[:90]} {detail}")

    if info["framed"]:
        return "framable"
    if any(kind == "response" for kind, _u, _d in victim_events):
        return "loaded_opaque"
    return "blocked"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out", default="recon/frames/framecheck")
    ap.add_argument("--control", default="", help="URL known to be framable (positive control)")
    args = ap.parse_args()

    try:
        assert_in_scope(args.target)
        if args.control:
            assert_in_scope(args.control)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    verdict = run(args.target, args.out)
    print(f"VERDICT  : {verdict}")
    if args.control:
        control = run(args.control, os.path.join(args.out, "control"))
        print(f"CONTROL  : {control}")
    return 3 if verdict == "framable" else 0


if __name__ == "__main__":
    raise SystemExit(main())
