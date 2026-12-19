#!/usr/bin/env python3
"""clerk_env.py — summarize a Clerk Frontend API /v1/environment response.

Only public, unauthenticated fields are printed (Clerk exposes this to any
browser loading the FAPI). Used to check auth policy, not to extract secrets.

Usage: python3 scripts/harness/clerk_env.py <environment.json>
"""
import json
import sys


def main() -> int:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    auth = data.get("auth_config", {}) or {}
    display = data.get("display_config", {}) or {}
    user = data.get("user_settings", {}) or {}

    print("sign_up_mode        :", auth.get("sign_up_mode"))
    print("sign_in_mode        :", auth.get("sign_in_mode"))
    print("identifier_require  :", auth.get("identifier_requirement"))
    print("password_required   :", auth.get("password_required"))
    print("password_min_length :", auth.get("password_min_length"))
    print("allowed_origins     :", auth.get("allowed_origins"))
    print("satellite_domains   :", auth.get("satellite_domains"))
    print("home_url            :", display.get("home_url"))
    print("instance_env        :", data.get("environment_type"))
    print("social strategies   :", [o.get("strategy") for o in (data.get("social") or [])])
    print("attack_protection   :", json.dumps(auth.get("attack_protection"))[:400])
    print("user attributes     :", sorted((user.get("attributes") or {}).keys()))
    print("sign_up_restricted  :", auth.get("restrictions", {}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
