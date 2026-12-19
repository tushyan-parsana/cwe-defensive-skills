#!/usr/bin/env python3
"""jwt_matrix.py — send structurally varied JWTs to an API and record the error.

Read-only. Each token is unsigned/forged; the goal is to see whether the backend
distinguishes signature failure from claim failure (and whether any variant is
accepted). No valid session is used.

Usage: python3 scripts/harness/jwt_matrix.py <url>
"""
import base64
import json
import sys
import time
import urllib.error
import urllib.request

from _scope import ScopeError, assert_in_scope

UA = "Mozilla/5.0 (compatible; bb-harness/1.0)"


def b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make(header, payload, sig=""):
    return f"{b64(header)}.{b64(payload)}.{sig}"


NOW = 1792558000
TOKENS = {
    "alg_none_empty_sig": make({"alg": "none", "typ": "JWT"}, {"sub": "user_1", "exp": NOW + 3600}),
    "alg_none_null_sig": make({"alg": "none", "typ": "JWT"}, {"sub": "user_1", "exp": NOW + 3600}, ""),
    "hs256_with_pubkey": make({"alg": "HS256", "typ": "JWT", "kid": "ins_38Am7VUSqkTqsrfqgJfU5LudTrh"},
                              {"sub": "user_1", "exp": NOW + 3600}, "AAAA"),
    "rs256_bad_sig": make({"alg": "RS256", "typ": "JWT", "kid": "ins_38Am7VUSqkTqsrfqgJfU5LudTrh"},
                          {"sub": "user_1", "exp": NOW + 3600}, "AAAA"),
    "rs256_unknown_kid": make({"alg": "RS256", "typ": "JWT", "kid": "nonexistent"},
                              {"sub": "user_1", "exp": NOW + 3600}, "AAAA"),
    "expired_alg_none": make({"alg": "none", "typ": "JWT"}, {"sub": "user_1", "exp": NOW - 99999}),
    "no_exp": make({"alg": "none", "typ": "JWT"}, {"sub": "user_1"}),
    "empty_token": "",
    "two_parts": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyXzEifQ",
    "garbage": "not.a.jwt",
}


def main() -> int:
    url = sys.argv[1]
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for label, token in TOKENS.items():
        req = urllib.request.Request(
            url,
            headers={"User-Agent": UA, "Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(400)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(400) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:22s} ERR {exc}")
            continue
        text = body.decode("utf-8", "replace").replace("\n", " ")[:130]
        marker = "  <-- ACCEPTED?" if status < 400 else ""
        print(f"{label:22s} {status}  {text}{marker}")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
