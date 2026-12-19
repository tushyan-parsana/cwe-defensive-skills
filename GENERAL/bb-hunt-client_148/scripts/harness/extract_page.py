#!/usr/bin/env python3
"""extract_page.py — summarize an HTML file: links, scripts, visible text.

Usage: python3 scripts/harness/extract_page.py <file.html> [--text-chars N]
"""
import argparse
import html
import re


def visible_text(raw: str) -> str:
    text = re.sub(r"(?is)<(script|style|svg|noscript)[^>]*>.*?</\1>", " ", raw)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--text-chars", type=int, default=1200)
    args = ap.parse_args()

    raw = open(args.path, encoding="utf-8", errors="replace").read()

    links = sorted({m for m in re.findall(r'href="([^"]+)"', raw)})
    scripts = sorted({m for m in re.findall(r'src="([^"]+)"', raw)})
    modules = sorted({m for m in re.findall(r'<link[^>]+rel="modulepreload"[^>]+href="([^"]+)"', raw)})

    print("--- links ---")
    print("\n".join(links[:60]))
    print("--- scripts ---")
    print("\n".join(scripts[:40]))
    if modules:
        print("--- modulepreload ---")
        print("\n".join(modules[:40]))
    print("--- text ---")
    print(visible_text(raw)[: args.text_chars])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
