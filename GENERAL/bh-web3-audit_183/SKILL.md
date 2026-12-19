---
name: web3-audit
description: "Smart contract security audit — 10 DeFi bug classes (accounting desync, access control, incomplete path, off-by-one, oracle, ERC4626, reentrancy, flash loan, signature replay, proxy), pre-dive kill signals, Foundry PoC template, grep patterns, real Immunefi paid examples. Use for any Solidity/Rust contract audit or when deciding whether a DeFi target is worth hunting."
sources: public_research, community
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Solidity/Rust contract with verified source code"
  - "DeFi protocol with TVL > $500K"
  - "Protocol deployed > 30 days (stable)"
  - "Access to mainnet RPC and Foundry environment"
requires:
  - "Foundry toolchain installed (forge, cast)"
  - "GitHub access to target repository"
  - "Ability to run scripts and capture console output"
skip_if:
  - "No source code available or repository private"
  - "TVL < $500K and bounty floor < $10K"
  - "Protocol has >2 top-tier audits on current version"
related_skills:
  meme-coin-audit: "When target is a meme coin rather than DeFi protocol"
  triage-validation: "For Immunefi report submission workflow"
  report-writing: "For constructing final audit report"
  offensive-osint: "For off-chain intelligence gathering"
  bb-methodology: "For engagement decision framework"

## GRAPH

### 1. PRE_DIVE_KILL_SIGNALS
type: probe
action: "Evaluate pre-dive kill signals (TVL, audits, LOC, deployment age)"
run: |
  # TVL check
  TVL=$(curl -s "https://api.llama.fi/protocol/$TARGET/tvl" | jq '.chainTvls[].tvl // 0')
  if (( $(echo "$TVL < 500000" | bc -l) )); then
    echo "TVL below $500K - consider skip"
    exit 1
  fi
  # Audit count check
  AUDIT_COUNT=$(git log --oneline --grep="audit\|review" | wc -l)
  if [ "$AUDIT_COUNT" -gt 2 ]; then
    echo "Multiple audits found - low ROI"
    exit 1
  fi
  # Deployment age
  DEPLOYED=$(cast block-number -r $TARGET_CONTRACT)
  AGE=$(( $(cast block-number) - DEPLOYED ))
  if [ "$AGE" -lt 30 ]; then
    echo "Too new - skip for now"
    exit 1
  fi
pass: "All kill signals passed" → 2. DETECT_BUG_CLASSES
fail: "Kill signal triggered" → 6. SKIP
note: "Pre-dive checks prevent wasted audit time on low-value targets"

### 2. DETECT_BUG_CLASSES
type: probe
action: "Run grep patterns for all 10 bug classes"
run: |
  # Accounting desync
  grep -rn "totalSupply\|totalShares\|totalAssets\|totalDebt" contracts/ -A5 -B5 | grep -E "updated.*before|early.*return"
  # Access control
  grep -rn "onlyNewEpoch\|onlyAdmin\|requireOwned" contracts/ -A5
  # Incomplete path
  grep -rn "function deposit.*mint" contracts/ -A5
  # Off-by-one
  grep -rn "if\s*\(.+>\s*.+\)" contracts/ -A5
  # Oracle
  grep -rn "latestRoundData\|getPriceUnsafe" contracts/ -A5
  # ERC4626
  grep -rn "transfer\|deposit\|withdraw\|redeem" contracts/ -A5
  # Reentrancy
  grep -rn "\.call\|safeTransfer\|delegatecall" contracts/ -B5 | grep -v "require\|revert"
  # Flash loan
  grep -rn "getReserves\|slot0" contracts/ -A5
  # Signature replay
  grep -rn "ecrecover\|nonce" contracts/ -A5
  # Proxy
  grep -rn "_IMPLEMENTATION_SLOT\|initialize" contracts/ -A5
pass: "Any grep pattern matched → potential finding" → 3. VALIDATE_FINDING
fail: "No patterns matched" → 5. NOT_VULNERABLE
note: "Run all patterns; false positives filtered in validation"

### 3. VALIDATE_FINDING
type: validate
action: "Manual code review and Foundry PoC validation"
run: |
  # Open Foundry test file
  cd contracts/
  forge test --match-test test_audit --fork-url $MAINNET_RPC
  # Capture console output
  forge test --match-test test_audit -vvv 2>&1 | tee /tmp/poctest.log
pass: "Finding confirmed with working PoC" → 4. WRITE_FINDING
fail: "False positive or no exploit" → 5. NOT_VULNERABLE
note: "PoC must show actual impact (tokens stolen, state changed)"

### 4. WRITE_FINDING
type: report
severity: Critical
title: "Smart Contract Bug: {bug_class} in {contract}.{function}"
evidence:
  - "Foundry test script showing exploit execution"
  - "Console output with transaction hash and state change"
  - "Code snippet showing vulnerable pattern"
  - "Contract address and deployment block"
note: "Severity: Critical for financial impact, High for access control, Medium for ERC4626, Low for others. Use Immunefi severity matrix."

### 5. NOT_VULNERABLE
type: report
severity: none
action: "No vulnerabilities found in audited scope"
note: "Document audit scope, methods used, and conclusion"

### 6. SKIP
type: report
severity: none
action: "Target skipped due to pre-dive kill signals"
note: "Record TVL, audit count, and reason for skip"

## PAYLOADS

### Foundry PoC Template
payload: |
  // SPDX-License-Identifier: MIT
  pragma solidity ^0.8.0;
  import "forge-std/Test.sol";
  import "../src/Contract.sol";
  contract ExploitTest is Test {
    Contract target;
    address attacker = makeAddr("attacker");
    function setUp() public {
      vm.createSelectFork("mainnet", BLOCK_NUMBER);
      target = Contract(CONTRACT_ADDRESS);
      deal(address(token), attacker, INITIAL_BALANCE);
    }
    function test_exploit() public {
      vm.prank(attacker);
      // Exploit steps
      // Assert impact
    }
  }

### Evidence Requirements
  - Foundry test script with working exploit
  - Console output showing transaction hash and state change
  - Screenshot of console output or tx hash on block explorer
  - Vulnerable code snippet with line numbers
  - Contract address and deployment block

### Severity Matrix
  - Critical: Financial loss > $100K, access control bypass, proxy takeover
  - High: Access control on non-financial, oracle manipulation, reentrancy
  - Medium: ERC4626 transfer issues, incomplete paths, off-by-one
  - Low: Signature replay without nonce, minor proxy issues

### Report Template
  Title: "{BUG_CLASS} in {CONTRACT}.{FUNCTION}"
  Summary: "Vulnerable {pattern} allows {impact}"
  Steps: "1. ... 2. ... 3. ..."
  Impact: "Economic loss of $X or equivalent"
  CVSS: 9.8 (Critical) / 7.5 (High) / 6.5 (Medium) / 4.0 (Low)

## VALIDATION

Before reporting, confirm ALL three:
1. The exploit works in a real Foundry test with a forked mainnet state
2. The exploit causes measurable state change (tokens transferred, ownership changed, etc.)
3. Evidence includes working PoC script, console output, and vulnerable code snippet

False positives to avoid:
- Patterns matched but no actual exploit path (grep false positive)
- Testnet-specific issues that don't affect mainnet
- Code that is not reachable (dead code)
- Issues requiring malicious contract that cannot be deployed due to restrictions

## CHAINS

| Finding Type | Chain to | Combined Impact |
|---|---|---|
| Accounting desync | hunt-realtime-audit | Real-time financial loss prevention |
| Access control bypass | hunt-ato | Account takeover chain |
| Oracle manipulation | hunt-oracle | Price feed exploitation |
| Reentrancy | hunt-reentrancy | Multi-contract attack |
| Proxy vulnerability | hunt-proxy | Upgradeable contract takeover |
| Signature replay | hunt-signature | Replay attack across contracts |
| Flash loan exploit | hunt-flash-loan | Capital amplification |
| ERC4626 transfer bug | meme-coin-audit | Token transfer freeze |

## REFERENCES

- meme-coin-audit/SKILL.md — For meme coin specific audit workflow
- triage-validation/SKILL.md — Immunefi report submission process
- report-writing/SKILL.md — Professional report formatting
- offensive-osint/SKILL.md — Off-chain intelligence gathering
- bb-methodology/SKILL.md — Engagement decision framework
- Foundry Book (book.getfoundry.sh) — Testing and debugging
- Immunefi Severity Matrix — Bounty calculation guide
- DeFi Llama API — TVL and protocol data
---