#!/usr/bin/env python3
"""
browser-proof.py — bukti browser untuk DOM XSS / CORS / postMessage / CSRF.

Menangkap console log, dialog (alert/confirm/prompt), error JS, dan screenshot.
Menegakkan scope sebelum navigasi.

Contoh:
  python3 scripts/harness/browser-proof.py \
    --url 'https://app.example.com/search?q=<img src=x onerror=alert(1)>' \
    --out reports/example_com/evidence --name domxss

Butuh: pip install playwright && playwright install chromium
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Capture browser evidence (console/dialog/screenshot)")
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="evidence")
    ap.add_argument("--name", default="browser")
    ap.add_argument("--wait", type=float, default=3.0, help="detik tunggu setelah load")
    ap.add_argument("--js", default="", help="JS yang dievaluasi setelah load, hasilnya dicatat")
    ap.add_argument("--scope", default="")
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--ignore-https-errors", action="store_true")
    a = ap.parse_args()

    try:
        assert_in_scope(a.url, a.scope or None)
    except ScopeError as e:
        print(f"DENY (scope): {e}", file=sys.stderr)
        return 2

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("ERROR: playwright belum terpasang (pip install playwright && playwright install chromium)", file=sys.stderr)
        return 2

    os.makedirs(a.out, exist_ok=True)
    console, errors, dialogs, requests = [], [], [], []

    def launch(p):
        """Pakai browser bawaan Playwright; fallback ke Chrome sistem (tanpa download)."""
        try:
            return p.chromium.launch(headless=not a.headed)
        except Exception:
            candidates = [
                os.environ.get("BB_CHROME", ""),
                "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                "/usr/bin/chromium", "/usr/bin/chromium-browser",
            ]
            for exe in candidates:
                if exe and os.path.isfile(exe):
                    print(f"[browser] pakai Chrome sistem: {exe}", file=sys.stderr)
                    return p.chromium.launch(headless=not a.headed, executable_path=exe, args=["--no-sandbox"])
            raise

    with sync_playwright() as p:
        try:
            browser = launch(p)
        except Exception as e:
            print("ERROR: browser tidak bisa dijalankan. Jalankan salah satu:\n"
                  "  python3 -m playwright install chromium\n"
                  "  atau set BB_CHROME=/path/ke/chrome", file=sys.stderr)
            print(f"detail: {e}", file=sys.stderr)
            return 2
        ctx = browser.new_context(ignore_https_errors=a.ignore_https_errors)
        page = ctx.new_page()

        page.on("console", lambda m: console.append({"type": m.type, "text": m.text}))
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("request", lambda r: requests.append(r.url))

        def on_dialog(d):
            dialogs.append({"type": d.type, "message": d.message})
            d.dismiss()

        page.on("dialog", on_dialog)

        try:
            resp = page.goto(a.url, wait_until="domcontentloaded", timeout=30000)
            status = resp.status if resp else None
        except Exception as e:
            print(f"ERROR navigasi: {e}", file=sys.stderr)
            browser.close()
            return 2

        time.sleep(a.wait)

        js_result = None
        if a.js:
            try:
                js_result = page.evaluate(a.js)
            except Exception as e:
                js_result = f"<eval error: {e}>"

        shot = os.path.join(a.out, f"{a.name}.png")
        page.screenshot(path=shot, full_page=True)
        browser.close()

    out = {
        "url": a.url,
        "status": status,
        "screenshot": shot,
        "dialogs": dialogs,
        "console": console,
        "page_errors": errors,
        "js_result": js_result,
        "request_count": len(requests),
    }
    jpath = os.path.join(a.out, f"{a.name}.json")
    open(jpath, "w", encoding="utf-8").write(json.dumps(out, indent=2))

    print(f"status      : {status}")
    print(f"dialog      : {len(dialogs)} {dialogs[:3]}")
    print(f"console     : {len(console)} pesan")
    print(f"page errors : {len(errors)}")
    if js_result is not None:
        print(f"js result   : {str(js_result)[:300]}")
    print(f"screenshot  : {shot}")
    print(f"json        : {jpath}")

    # sinyal eksekusi: dialog atau js_result yang menandakan payload jalan
    if dialogs:
        print("SIGNAL      : dialog terpicu — kandidat XSS CONFIRMED (verifikasi konteks)")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
