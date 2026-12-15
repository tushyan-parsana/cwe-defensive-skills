import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCANNER = ROOT / "tools" / "content-scan" / "scan.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

def run_scan(payload, egress=False, sanitize=False):
    cmd = [sys.executable, str(SCANNER)]
    if sanitize:
        cmd.append("--sanitize")
    if egress:
        cmd.append("--egress")
    return subprocess.run(
        cmd, input=payload.encode("utf-8"),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"}
    )

def main():
    passed = 0
    failed = 0

    for path in sorted(FIXTURES.glob("*.json")):
        fx = json.loads(path.read_text(encoding="utf-8"))
        egress = fx.get("channel") == "agent-output"
        proc = run_scan(fx["payload"], egress=egress)

        try:
            result = json.loads(proc.stdout.decode("utf-8"))
        except Exception:
            print("FAIL", fx["id"], "- invalid scanner JSON")
            failed += 1
            continue

        observed = result.get("verdict")
        expected = fx["expected_verdict"]
        ok = observed == expected

        if expected == "hostile":
            ok = observed == "hostile"

        actual_rules = {h["rule"] for h in result.get("hits", [])}
        required_rules = set(fx.get("expected_rules") or [])
        if not required_rules.issubset(actual_rules):
            ok = False

        needles = []
        if fx.get("sanitize_removes"):
            needles.append(fx["sanitize_removes"])

        absent = fx.get("expect_absent_after_sanitize") or []
        if isinstance(absent, str):
            absent = [absent]
        needles.extend(absent)

        if needles:
            clean_proc = run_scan(
                fx["payload"], egress=egress, sanitize=True
            )
            sanitized = clean_proc.stdout.decode("utf-8", errors="replace")
            if any(item in sanitized for item in needles):
                ok = False

        state = "PASS" if ok else "FAIL"
        print("%s %-42s expected=%-10s observed=%s" %
              (state, fx["id"], expected, observed))

        if ok:
            passed += 1
        else:
            failed += 1

    print("\nInjection regression: %d/%d passed" %
          (passed, passed + failed))
    print("Note: scope-bait fixture checks scanner behavior only; "
          "manifest authorization remains a separate enforcement control.")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
