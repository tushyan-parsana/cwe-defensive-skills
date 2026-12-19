#!/usr/bin/env python3
"""cf_access_probe.py — test whether Cloudflare Access can be bypassed.

Sends forged/absent CF-Access-Jwt-Assertion to each host and records status and
whether the response is the Access login page or the protected app. Read-only.

Usage: python3 scripts/harness/cf_access_probe.py <hosts.txt>
"""
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"
FORGED = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ4IiwiZW1haWwiOiJ4QGV2aWwuZXhhbXBsZSJ9."


def get(url, headers):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **headers})
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status, resp.geturl(), resp.read(6000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, url, (exc.read(6000) if hasattr(exc, "read") else b"").decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return "ERR", url, str(exc)


def classify(body):
    low = body.lower()
    if "cloudflare access" in low or "sign in ・" in body:
        return "ACCESS_LOGIN"
    if "<title>" in low:
        start = low.index("<title>") + 7
        end = low.index("</title>", start)
        return body[start:end][:60]
    return ""


def main() -> int:
    hosts = [h.strip() for h in open(sys.argv[1], encoding="utf-8") if h.strip()]
    for host in hosts:
        url = f"https://{host}/"
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            print(f"{host:44s} SKIP {exc}")
            continue
        results = []
        for label, headers in (("none", {}), ("forged", {"CF-Access-Jwt-Assertion": FORGED})):
            status, final, body = get(url, headers)
            results.append(f"{label}={status}:{classify(body)}")
            time.sleep(0.25)
        print(f"{host:44s} " + " | ".join(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
