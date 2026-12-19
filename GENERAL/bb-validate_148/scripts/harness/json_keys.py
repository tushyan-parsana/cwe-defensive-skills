#!/usr/bin/env python3
"""json_keys.py — list JSON paths matching a regex, with short values.

Usage: python3 scripts/harness/json_keys.py <file.json> [pattern]
"""
import json
import re
import sys


def walk(obj, path=""):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from walk(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from walk(value, f"{path}[{index}]")
    else:
        yield path, obj


def main() -> int:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    pattern = re.compile(sys.argv[2] if len(sys.argv) > 2 else ".", re.I)
    for path, value in walk(data):
        if pattern.search(path):
            text = str(value)
            print(f"{path} = {text[:160]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
