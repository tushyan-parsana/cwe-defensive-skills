#!/usr/bin/env python3
"""
recon-browser.py — recon lewat browser sungguhan, scope-aware.

Yang didapat dan TIDAK bisa didapat dari curl:
  - request XHR/fetch yang dipicu JS (endpoint tersembunyi)
  - request setelah interaksi (klik/isi form)
  - localStorage/sessionStorage (token, config, endpoint)
  - route SPA yang tidak ada di HTML
  - form + field tersembunyi
  - console error yang membocorkan path internal

Semua host yang dikunjungi DICEK terhadap scope/active.yaml SEBELUM navigasi,
dan setiap request keluar dicatat + diverifikasi host-nya.

Pakai:
  python3 scripts/harness/recon-browser.py --url https://app.example.com --out recon/example_com
  python3 scripts/harness/recon-browser.py --url https://app.example.com --click "button.login" --wait 5

Butuh: pip install playwright (sudah terpasang di mesin ini).
"""
import argparse
import json
import os
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402


def host(u):
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def main():
    ap = argparse.ArgumentParser(description="Recon via browser (scope-aware)")
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="recon/browser")
    ap.add_argument("--scope", default="")
    ap.add_argument("--wait", type=float, default=3.0, help="tunggu setelah load (detik)")
    ap.add_argument("--click", action="append", default=[], help="selector untuk diklik (bisa diulang)")
    ap.add_argument("--fill", action="append", default=[], help="selector=value untuk diisi")
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--max-requests", type=int, default=500)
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
        print("ERROR: playwright belum terpasang (pip install playwright)", file=sys.stderr)
        return 2

    os.makedirs(a.out, exist_ok=True)
    reqs, console, errors, dialogs = [], [], [], []

    def launch(p):
        try:
            return p.chromium.launch(headless=not a.headed)
        except Exception:
            for exe in (os.environ.get("BB_CHROME", ""), "/usr/bin/google-chrome",
                        "/usr/bin/google-chrome-stable", "/usr/bin/chromium"):
                if exe and os.path.isfile(exe):
                    return p.chromium.launch(headless=not a.headed, executable_path=exe,
                                             args=["--no-sandbox"])
            raise

    with sync_playwright() as p:
        try:
            browser = launch(p)
        except Exception as e:
            print(f"ERROR: browser tidak bisa dijalankan: {e}", file=sys.stderr)
            return 2
        ctx = browser.new_context(ignore_https_errors=a.ignore_https_errors)
        page = ctx.new_page()

        def on_request(r):
            if len(reqs) >= a.max_requests:
                return
            try:
                body = None
                if r.method in ("POST", "PUT", "PATCH") and r.post_data:
                    body = r.post_data[:2000]
                reqs.append({
                    "method": r.method, "url": r.url, "host": host(r.url),
                    "resource": r.resource_type, "body": body,
                })
            except Exception:
                pass

        page.on("request", on_request)
        page.on("console", lambda m: console.append({"type": m.type, "text": m.text[:1000]}))
        page.on("pageerror", lambda e: errors.append(str(e)[:1000]))
        page.on("dialog", lambda d: (dialogs.append({"type": d.type, "message": d.message}), d.dismiss()))

        try:
            resp = page.goto(a.url, wait_until="domcontentloaded", timeout=45000)
            status = resp.status if resp else None
        except Exception as e:
            print(f"ERROR navigasi: {e}", file=sys.stderr)
            browser.close()
            return 2

        time.sleep(a.wait)

        # interaksi
        for sel in a.click:
            try:
                page.click(sel, timeout=5000)
                time.sleep(1.5)
            except Exception as e:
                console.append({"type": "harness", "text": f"click {sel} gagal: {e}"})

        for spec in a.fill:
            if "=" not in spec:
                continue
            sel, val = spec.split("=", 1)
            try:
                page.fill(sel, val, timeout=5000)
                time.sleep(0.5)
            except Exception as e:
                console.append({"type": "harness", "text": f"fill {sel} gagal: {e}"})

        # storage & DOM
        try:
            storage = page.evaluate("""() => ({
                local: Object.entries(localStorage),
                session: Object.entries(sessionStorage),
                cookies: document.cookie,
                forms: Array.from(document.querySelectorAll('form')).map(f => ({
                    action: f.action, method: f.method,
                    fields: Array.from(f.elements).map(e => ({name:e.name, type:e.type, hidden:e.type==='hidden'}))
                })),
                links: Array.from(document.querySelectorAll('a[href]')).map(a=>a.href).slice(0,500)
            })""")
        except Exception as e:
            storage = {"error": str(e)}

        shot = os.path.join(a.out, "browser.png")
        try:
            page.screenshot(path=shot, full_page=True)
        except Exception:
            shot = None
        html_path = os.path.join(a.out, "page.html")
        try:
            open(html_path, "w", encoding="utf-8").write(page.content())
        except Exception:
            html_path = None

        browser.close()

    # --- scope check untuk SETIAP request keluar ---
    out_hosts = {}
    for r in reqs:
        h = r["host"]
        if not h:
            continue
        if h not in out_hosts:
            out_hosts[h] = {"in_scope": True, "count": 0, "examples": []}
            try:
                assert_in_scope(f"https://{h}", a.scope or None)
            except ScopeError:
                out_hosts[h]["in_scope"] = False
        out_hosts[h]["count"] += 1
        if len(out_hosts[h]["examples"]) < 3:
            out_hosts[h]["examples"].append(f"{r['method']} {r['url'][:200]}")

    result = {
        "url": a.url, "status": status,
        "requests": reqs, "console": console, "page_errors": errors, "dialogs": dialogs,
        "storage": storage, "screenshot": shot, "html": html_path,
        "hosts": out_hosts,
    }
    jpath = os.path.join(a.out, "browser-recon.json")
    open(jpath, "w", encoding="utf-8").write(json.dumps(result, indent=2, ensure_ascii=False))

    # --- ringkasan (token economy: detail ada di file) ---
    api = [r for r in reqs if r["resource"] in ("xhr", "fetch")]
    uniq_api = sorted({f"{r['method']} {r['url'].split('?')[0]}" for r in api})
    outside = {h: v for h, v in out_hosts.items() if not v["in_scope"]}

    print(f"status      : {status}")
    print(f"requests    : {len(reqs)} total, {len(api)} xhr/fetch, {len(uniq_api)} endpoint unik")
    print(f"host keluar : {len(out_hosts)}")
    if outside:
        print(f"  ⚠ {len(outside)} host DI LUAR SCOPE (jangan diuji, catat saja):")
        for h, v in list(outside.items())[:10]:
            print(f"     - {h} ({v['count']} req)")
    print(f"storage     : local={len(storage.get('local') or [])} session={len(storage.get('session') or [])}")
    print(f"forms       : {len(storage.get('forms') or [])}")
    print(f"console     : {len(console)} pesan, {len(errors)} page error, {len(dialogs)} dialog")
    print(f"json        : {jpath}")

    if uniq_api:
        print()
        print("=== endpoint (xhr/fetch) — 20 teratas ===")
        for e in uniq_api[:20]:
            print(f"  {e[:180]}")
        if len(uniq_api) > 20:
            print(f"  ... {len(uniq_api)-20} lagi di {jpath}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
