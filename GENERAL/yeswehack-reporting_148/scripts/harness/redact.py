#!/usr/bin/env python3
"""
redact.py — buang secret & PII dari raw HTTP / evidence sebelum masuk report.

Enforce aturan CLAUDE.md §9 secara mekanis, bukan disiplin manual.

Pakai:
  redact.py evidence/idor_req.txt -o evidence/idor_req.redacted.txt
  cat raw.txt | redact.py
  redact.py --check evidence/*.txt        # exit 1 kalau masih ada secret
  redact.py --pii raw.txt                 # sekalian redaksi email/telepon

Yang diredaksi:
  header Authorization / Cookie / Set-Cookie / X-Api-Key / ...
  query param token/key/secret/password/sig/...
  JSON field bernama sama
  JWT, AWS access key, private key block
  (--pii) email, nomor telepon
"""
import argparse
import re
import sys

HEADER_SECRETS = (
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "proxy-authorization", "x-amz-security-token",
)

# header: "Name: value"
RE_HEADER = re.compile(r"(?im)^([A-Za-z0-9-]+):[ \t]*(.+)$")
# query / form param
RE_QUERY = re.compile(
    r"(?i)\b(token|access_token|refresh_token|id_token|api[_-]?key|apikey|secret|password|passwd|pwd|sig|signature|session|sessionid|auth)=([^&\s\"'<>]+)"
)
# JSON-ish field
RE_JSON = re.compile(
    r'(?i)("(?:token|access_token|refresh_token|id_token|api[_-]?key|apikey|secret|password|passwd|pwd|session|sessionid|auth|client_secret)"\s*:\s*")([^"]*)(")'
)
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
RE_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
RE_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_PHONE = re.compile(r"(?<!\d)(?:\+62|62|0)8[1-9][0-9]{6,11}(?!\d)")

MASK = "[REDACTED]"


def redact(text, pii=False):
    counts = {}

    def bump(k):
        counts[k] = counts.get(k, 0) + 1

    def header_sub(m):
        name, val = m.group(1), m.group(2)
        if name.lower() in HEADER_SECRETS and MASK not in val:
            bump(f"header:{name.lower()}")
            # pertahankan skema auth biar strukturnya kebaca
            if val.lower().startswith("bearer "):
                return f"{name}: Bearer {MASK}"
            if val.lower().startswith("basic "):
                return f"{name}: Basic {MASK}"
            return f"{name}: {MASK}"
        return m.group(0)

    text = RE_HEADER.sub(header_sub, text)

    def q_sub(m):
        # Nilai yang sudah di-mask (mis. "session=[REDACTED]") bukan secret lagi.
        if MASK in m.group(2):
            return m.group(0)
        bump(f"param:{m.group(1).lower()}")
        return f"{m.group(1)}={MASK}"

    text = RE_QUERY.sub(q_sub, text)

    def j_sub(m):
        if not m.group(2) or m.group(2) == MASK:
            return m.group(0)
        key = m.group(1).split('"')[1].lower()
        bump("json:" + key)
        return f"{m.group(1)}{MASK}{m.group(3)}"

    text = RE_JSON.sub(j_sub, text)

    text, n = RE_PEM.subn(MASK, text)
    if n:
        bump("private-key")
    text, n = RE_JWT.subn(MASK, text)
    if n:
        bump("jwt")
    text, n = RE_AWS.subn(MASK, text)
    if n:
        bump("aws-key")

    if pii:
        text, n = RE_EMAIL.subn("[EMAIL]", text)
        if n:
            bump("email")
        text, n = RE_PHONE.subn("[PHONE]", text)
        if n:
            bump("phone")

    return text, counts


def main():
    ap = argparse.ArgumentParser(description="Redaksi secret/PII dari evidence")
    ap.add_argument("files", nargs="*", help="file input (default: stdin)")
    ap.add_argument("-o", "--output", help="file output (default: stdout)")
    ap.add_argument("--pii", action="store_true", help="redaksi email & telepon juga")
    ap.add_argument("--check", action="store_true", help="tidak menulis output; exit 1 kalau ada secret")
    a = ap.parse_args()

    if a.files:
        text = "\n".join(open(f, encoding="utf-8", errors="replace").read() for f in a.files)
    else:
        text = sys.stdin.read()

    out, counts = redact(text, pii=a.pii)
    total = sum(counts.values())

    if a.check:
        if total:
            print(f"FAIL: {total} item sensitif belum diredaksi", file=sys.stderr)
            for k, v in sorted(counts.items()):
                print(f"  {k}: {v}", file=sys.stderr)
            return 1
        print("OK: tidak ada secret terdeteksi", file=sys.stderr)
        return 0

    if a.output:
        open(a.output, "w", encoding="utf-8").write(out)
        print(f"OK: {a.output} ({total} redaksi: {dict(sorted(counts.items()))})", file=sys.stderr)
    else:
        sys.stdout.write(out)
        if total:
            print(f"[redact] {total} item", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
