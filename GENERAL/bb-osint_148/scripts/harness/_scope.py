#!/usr/bin/env python3
"""
_scope.py — parser scope/active.yaml + validasi host untuk harness Python.

Dipisah supaya SEMUA harness (diff, browser) menegakkan scope yang sama dengan
scope-guard.sh. Kalau base URL di luar scope -> script menolak jalan (exit 2).

Tanpa dependensi wajib: pakai PyYAML kalau ada, kalau tidak pakai parser minimal.
"""
import ipaddress
import os
import re
import sys

# Default: scope/active.yaml di root config (dua level di atas scripts/harness/).
_CFG_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_SCOPE = os.environ.get("BB_SCOPE_FILE") or os.path.join(_CFG_ROOT, "scope", "active.yaml")


class ScopeError(RuntimeError):
    pass


def _tokens(text):
    return re.findall(
        r"(?:https?://)?[a-zA-Z0-9_](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9_])?\.[a-zA-Z]{2,}"
        r"|(?:\d{1,3}\.){3}\d{1,3}"
        r"|\*[a-zA-Z0-9.-]+",
        text,
    )


def _host_of(token):
    t = re.sub(r"^[a-z]+://", "", token.strip().lower())
    t = t.split("/")[0].split("@")[-1].split(":")[0].rstrip(".")
    return t


def _fallback_parse(text):
    """Parser minimal untuk struktur active.yaml (kalau PyYAML tidak ada)."""
    data = {"authorized": False, "in_scope": {}, "out_of_scope": {}, "loopback": False}
    section = None
    list_key = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        key = line.strip().split(":", 1)[0].strip()
        val = line.split(":", 1)[1].strip().strip('"').strip("'") if ":" in line else ""

        if indent == 0:
            section = key if key in ("in_scope", "out_of_scope") else None
            list_key = None
            if key == "authorized":
                data["authorized"] = val.lower() in ("true", "yes")
            elif key == "loopback":
                data["loopback"] = val.lower() in ("true", "yes")
            continue
        if section is None:
            continue
        if indent <= 2 and val == "":
            list_key = key
            data[section].setdefault(list_key, [])
            continue
        if list_key and line.strip().startswith("-"):
            item = line.strip()[1:].strip().strip('"').strip("'")
            data[section][list_key].append(item)
        if key == "loopback":
            data["loopback"] = val.lower() in ("true", "yes")
    return data


def load_scope(path=None):
    path = path or DEFAULT_SCOPE
    if not path or not os.path.isfile(path):
        raise ScopeError(
            f"scope tidak ditemukan ({path or '$BB_SCOPE_FILE'}). "
            "Isi scope/active.yaml dulu (authorized: true + daftar host)."
        )
    text = open(path, encoding="utf-8").read()
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text) or {}
    except Exception:
        data = _fallback_parse(text)
    if not isinstance(data, dict):
        raise ScopeError(f"format scope tidak valid: {path}")
    if not data.get("authorized"):
        raise ScopeError(f"scope belum authorized: true ({path})")
    return data


def _flat(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out = []
        for v in value:
            out.extend(_flat(v))
        return out
    if isinstance(value, dict):
        out = []
        for v in value.values():
            out.extend(_flat(v))
        return out
    return []


def _match(host, pattern):
    p = _host_of(str(pattern).lstrip("*.")) if str(pattern).startswith("*.") else _host_of(str(pattern))
    if not p:
        return False
    if str(pattern).startswith("*."):
        return host.endswith("." + p)  # wildcard: subdomain saja, apex tidak
    return host == p or host.endswith("." + p)


def assert_in_scope(url, path=None):
    """Lempar ScopeError kalau host URL tidak diizinkan. Return host."""
    host = _host_of(url)
    if not host:
        raise ScopeError(f"tidak bisa membaca host dari: {url}")
    data = load_scope(path)

    if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "[::1]"):
        loop = data.get("loopback")
        if loop is None and isinstance(data.get("in_scope"), dict):
            loop = data["in_scope"].get("loopback")
        if loop is True:
            return host
        raise ScopeError(f"loopback ({host}) tapi 'loopback: true' tidak diset di scope")

    oos = _flat(data.get("out_of_scope"))
    if any(_match(host, p) for p in oos):
        raise ScopeError(f"host '{host}' eksplisit OUT-OF-SCOPE")

    ins = _flat(data.get("in_scope"))
    if not any(_match(host, p) for p in ins):
        raise ScopeError(
            f"host '{host}' TIDAK ada di scope aktif. "
            "Tambahkan ke in_scope atau jangan test host itu."
        )
    return host


def main():
    if len(sys.argv) < 2:
        print("pakai: _scope.py <url> [scope.yaml]", file=sys.stderr)
        return 2
    try:
        host = assert_in_scope(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    except ScopeError as e:
        print(f"DENY: {e}", file=sys.stderr)
        return 2
    print(f"ALLOW: {host}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
