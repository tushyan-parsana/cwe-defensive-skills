#!/usr/bin/env python3
"""
diff.py — dual-account differential harness (IDOR / BOLA / authorization).

Membandingkan respons untuk objek milik akun sendiri vs objek milik akun lain
memakai token/cookie yang sama. Menegakkan scope/active.yaml sebelum request.

Contoh:
  A_TOKEN=... python3 scripts/harness/diff.py \
    --base https://app.example.com \
    --path '/api/orders/{id}' \
    --object-a 1001 --object-b 1002 \
    --token-env A_TOKEN \
    --marker-a alice@example.com --marker-b bob@example.com

Exit: 0 = protected/inconclusive, 3 = LIKELY IDOR, 2 = error/scope.

Token TIDAK pernah dicetak.
"""
import argparse
import hashlib
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


def build_url(base, path, obj):
    if "{id}" in path:
        return base.rstrip("/") + path.replace("{id}", urllib.parse.quote(str(obj)))
    return base.rstrip("/") + path.rstrip("/") + "/" + urllib.parse.quote(str(obj))


def fetch(url, token=None, cookie=None, extra=None, timeout=10, insecure=False, method="GET", data=None):
    req = urllib.request.Request(url, method=method)
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "*/*")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if cookie:
        req.add_header("Cookie", cookie)
    for k, v in (extra or {}).items():
        req.add_header(k, v)
    if data is not None:
        body = data.encode() if isinstance(data, str) else data
        req.data = body
        req.add_header("Content-Type", "application/json")

    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read() or b"", dict(e.headers or {})
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, socket.timeout):
            return 0, b"<TIMEOUT>", {}
        return 0, f"<ERROR: {reason}>".encode(), {}
    except (socket.timeout, TimeoutError):
        return 0, b"<TIMEOUT>", {}


def shape(body):
    """Normalisasi ringan untuk mendeteksi template yang sama."""
    try:
        obj = json.loads(body.decode("utf-8", "replace"))
        return json.dumps(obj, sort_keys=True)
    except Exception:
        return body.decode("utf-8", "replace")


def summarize(label, status, body, markers):
    h = hashlib.sha256(body).hexdigest()[:12]
    found = {m: (m.encode() in body) for m in markers if m}
    mk = " ".join(f"{k}={'yes' if v else 'no'}" for k, v in found.items())
    print(f"{label:<12} {status:>3}  {len(body):>7}B  {h}  {mk}".rstrip())
    return h, found


def main():
    ap = argparse.ArgumentParser(description="Dual-account differential (IDOR/BOLA)")
    ap.add_argument("--base", required=True, help="https://host  (harus in-scope)")
    ap.add_argument("--path", required=True, help="path dengan {id}, mis. /api/orders/{id}")
    ap.add_argument("--object-a", required=True, help="ID objek milik akun A")
    ap.add_argument("--object-b", required=True, help="ID objek milik akun lain (B)")
    ap.add_argument("--token-env", default="A_TOKEN", help="env var berisi token A")
    ap.add_argument("--cookie-env", default="", help="env var berisi cookie A (alternatif token)")
    ap.add_argument("--token-b-env", default="", help="env token B (opsional, bandingkan dua akun)")
    ap.add_argument("--marker-a", default="", help="string khas milik objek A (mis. email)")
    ap.add_argument("--marker-b", default="", help="string khas milik objek B")
    ap.add_argument("--header", action="append", default=[], help="Header: Value tambahan")
    ap.add_argument("--control", default="", help="path objek publik sebagai kontrol (opsional)")
    ap.add_argument("--scope", default="", help="path scope yaml (default $BB_SCOPE_FILE)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--delay", type=float, default=0.5, help="jeda antar request (detik)")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--json", action="store_true", help="output JSON")
    a = ap.parse_args()

    try:
        assert_in_scope(a.base, a.scope or None)
    except ScopeError as e:
        print(f"DENY (scope): {e}", file=sys.stderr)
        return 2

    token = os.environ.get(a.token_env, "")
    cookie = os.environ.get(a.cookie_env, "") if a.cookie_env else ""
    if not token and not cookie:
        print(f"ERROR: env {a.token_env} (atau {a.cookie_env or 'cookie-env'}) kosong", file=sys.stderr)
        return 2
    token_b = os.environ.get(a.token_b_env, "") if a.token_b_env else ""

    extra = {}
    for h in a.header:
        if ":" in h:
            k, v = h.split(":", 1)
            extra[k.strip()] = v.strip()

    markers = [m for m in (a.marker_a, a.marker_b) if m]
    if not a.json:
        print("=== dual-account differential ===")
        print(f"base        : {a.base}")
        print(f"objek A/B   : {a.object_a} / {a.object_b}")
        print(f"auth        : {'token ' + a.token_env if token else 'cookie ' + a.cookie_env}")
        print()

    url_a = build_url(a.base, a.path, a.object_a)
    url_b = build_url(a.base, a.path, a.object_b)

    st_aa, b_aa, _ = fetch(url_a, token, cookie, extra, a.timeout, a.insecure)
    time.sleep(a.delay)
    st_ab, b_ab, _ = fetch(url_b, token, cookie, extra, a.timeout, a.insecure)

    result = {"url_a": url_a, "url_b": url_b}
    if a.json:
        pass
    else:
        h_aa, mk_aa = summarize("A -> A", st_aa, b_aa, markers)
        h_ab, mk_ab = summarize("A -> B", st_ab, b_ab, markers)
        print()

    if st_ab in (401, 403, 404):
        verdict, code = "PROTECTED", 0
        why = f"objek B ditolak ({st_ab})"
    elif st_ab == 0:
        verdict, code = "ERROR", 2
        why = "request gagal/timeout"
    elif st_ab >= 500:
        verdict, code = "REVIEW", 0
        why = f"server error {st_ab} — cek apakah informasi bocor di error"
    elif b_ab == b_aa:
        verdict, code = "INCONCLUSIVE", 0
        why = "body identik dengan objek A (template sama / objek publik?)"
    else:
        marker_hit = a.marker_b and a.marker_b.encode() in b_ab
        if marker_hit:
            verdict, code = "LIKELY IDOR", 3
            why = "status 2xx + body berbeda + marker milik objek B muncul"
        elif markers:
            verdict, code = "REVIEW", 0
            why = "status 2xx + body berbeda, tapi marker B tidak muncul"
        else:
            verdict, code = "REVIEW", 0
            why = "status 2xx + body berbeda — tambahkan --marker-b untuk konfirmasi"

    # kontrol: objek publik yang sama untuk A dan B
    control_note = ""
    if a.control:
        try:
            assert_in_scope(a.control, a.scope or None)
            st_c, b_c, _ = fetch(a.control, token, cookie, extra, a.timeout, a.insecure)
            control_note = f"control {a.control}: {st_c} {len(b_c)}B"
        except ScopeError as e:
            control_note = f"control ditolak scope: {e}"

    if a.json:
        print(json.dumps({
            "verdict": verdict, "why": why,
            "a_to_a": {"status": st_aa, "len": len(b_aa), "sha": hashlib.sha256(b_aa).hexdigest()},
            "a_to_b": {"status": st_ab, "len": len(b_ab), "sha": hashlib.sha256(b_ab).hexdigest()},
            "control": control_note,
        }, indent=2))
    else:
        print(f"verdict     : {verdict}")
        print(f"alasan      : {why}")
        if control_note:
            print(f"{control_note}")
        print()
        print("CATATAN: LIKELY IDOR bukan finding. Verifikasi dampak + kontrol, lalu bb-validate.")

    return code


if __name__ == "__main__":
    raise SystemExit(main())
