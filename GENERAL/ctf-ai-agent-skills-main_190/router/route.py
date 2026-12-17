#!/usr/bin/env python3
"""
route.py — token-optimized trigger router for the CTF Methodology skill pack.

Loads the minified index (triggers.min.json, ~5k tokens for the WHOLE library)
and returns the best-matching playbook path(s) for a set of signals. Your AI
agent then loads ONLY that one playbook body (~1.5-2k tokens) instead of the
full ~110k-150k-token library.

Author: Salman Khan  —  https://www.linkedin.com/in/salman0x01/
Powering the XHack AI Agent  —  https://xhack.io

Usage:
    python route.py "port 445 open, kerberoast, GetUserSPNs"
    python route.py --top 3 "graphql introspection __schema"
    echo "nmap: 22/tcp ssh, id_rsa found" | python route.py -
"""
import json, sys, os, re, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "..", "triggers.min.json")

PRIORITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}


def load_index(path=INDEX):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def score(playbook, signals_lc):
    """Score one playbook against the lowercased signal text."""
    hits, matched = 0, []
    for trig in playbook["t"]:
        t = trig.lower()
        # word-ish match: exact token or substring for multi-word/quoted triggers
        if " " in t or "/" in t or any(c.isdigit() for c in t):
            found = t in signals_lc
        else:
            found = re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", signals_lc) is not None
        if found:
            hits += 1
            matched.append(trig)
    if not hits:
        return None
    # weight: trigger hits dominate, priority breaks ties
    return {
        "name": playbook["n"],
        "path": playbook["p"],
        "priority": playbook.get("pr", "medium"),
        "hits": hits,
        "matched": matched,
        "_rank": hits * 10 + PRIORITY_WEIGHT.get(playbook.get("pr", "medium"), 2),
    }


def route(signals, top=1, index_path=INDEX):
    idx = load_index(index_path)
    s = signals.lower()
    results = [r for r in (score(p, s) for p in idx["playbooks"]) if r]
    results.sort(key=lambda r: r["_rank"], reverse=True)
    if not results:
        return [{
            "name": "global-ctf-methodology",
            "path": idx.get("global_entry", "instructions/_meta/00-global-methodology.md"),
            "priority": "high", "hits": 0, "matched": [],
            "note": "no trigger match — fell back to global loop",
        }]
    return results[:top]


def main():
    ap = argparse.ArgumentParser(description="Route CTF signals to the right methodology playbook.")
    ap.add_argument("signals", help="signal text (scan output, prompt, file type, errors), or '-' for stdin")
    ap.add_argument("--top", type=int, default=1, help="return top N matches")
    ap.add_argument("--index", default=INDEX, help="path to triggers.min.json")
    args = ap.parse_args()
    signals = sys.stdin.read() if args.signals == "-" else args.signals
    for r in route(signals, top=args.top, index_path=args.index):
        for k in ("_rank",):
            r.pop(k, None)
        print(json.dumps(r, ensure_ascii=False))


if __name__ == "__main__":
    main()
