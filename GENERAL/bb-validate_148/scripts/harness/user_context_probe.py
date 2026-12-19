#!/usr/bin/env python3
"""user_context_probe.py — can the edge-minted X-Forge-UserContext be forged?

The GKE variants answer 401 `forge_user_context_required`, which means they trust
a header set by the edge. This tests whether the backend validates it or merely
presence-checks it. Read-only GETs; no state changes.

Usage: python3 scripts/harness/user_context_probe.py <url>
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
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


NOW = 1792558000
JWT_NONE = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'sub': 'user_1', 'org_id': 'org_1', 'exp': NOW + 3600})}."

CASES = {
    "empty": "",
    "garbage": "x",
    "json_min": json.dumps({"userId": "user_1"}),
    "json_admin": json.dumps({"userId": "user_1", "isAdmin": True, "roles": ["admin"]}),
    "json_org": json.dumps({"userId": "user_1", "orgId": "org_1", "tenantId": "org_1"}),
    "base64_json": base64.b64encode(json.dumps({"userId": "user_1"}).encode()).decode(),
    "jwt_none": JWT_NONE,
    "jwt_none_admin": f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'sub': 'user_1', 'org_id': 'org_1', 'roles': ['admin']})}.",
}


def main() -> int:
    url = sys.argv[1]
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2

    for label, value in CASES.items():
        req = urllib.request.Request(
            url,
            headers={"User-Agent": UA, "Accept": "application/json", "X-Forge-UserContext": value},
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status, body = resp.status, resp.read(300)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, (exc.read(300) if hasattr(exc, "read") else b"")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:16s} ERR {exc}")
            continue
        flag = "  <-- ACCEPTED?" if status < 400 else ""
        print(f"{label:16s} {status}  {body[:120].decode('utf-8', 'replace').replace(chr(10), ' ')}{flag}")
        time.sleep(0.4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
