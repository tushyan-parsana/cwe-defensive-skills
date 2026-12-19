---
name: meme-coin-audit
description: "Meme coin and token security audit — rug pull detection (honeypot, hidden mint, fee manipulation, LP lock bypass), Solana SPL token analysis (freeze authority, mint authority, metadata mutability), Token-2022 extension risks (transfer hooks, permanent delegate), DEX liquidity pool attacks (sandwich amplification, LP drain, bonding curve exploits), pump.fun/Raydium/Jupiter integration risks, and real exploit examples from 2024-2025. Use for any token audit, rug pull assessment, meme coin security review, or pre-investment due diligence."
sources: public_research
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "Hard kill signals: unverified contract, deployer rug history, token age < 1h with anonymous team, retained mint/freeze/transfer authorities, transfer hook with mutable program, permanent delegate extension"
  - "Soft kill signals: top holder > 20% supply, LP not burned/locked, upgradeable contract with retained admin, <$5K liquidity, anonymous deployer"
requires:
  - "Target is a verified token contract (EVM Solidity or Solana Rust) with on-chain deployment"
  - "Access to Etherscan/Solscan API for authority verification"
skip_if:
  - "Contract not verified on Etherscan/Solscan"
  - "Deployer wallet has documented rug pull history"
  - "Token age < 1 hour AND no known team/doxxed members"
  - "Mint authority retained (Solana) AND no supply cap"
  - "Freeze authority retained (Solana) on meme coin"
  - "Transfer hook present (Token-2022) with mutable hook program"
  - "Permanent delegate extension (Token-2022) detected"
related_skills:
  web3-audit: "When token is part of broader DeFi protocol (lending, vault, oracle) beyond the token contract"
  triage-validation: "When determining if rug-pull observation qualifies as bounty submission"
  report-writing: "When documenting confirmed exploit for Immunefi/private bounty"
  offensive-osint: "When correlating on-chain findings with off-chain infrastructure/socials"
  bb-methodology: "When mapping engagement type (pre-investment due diligence vs bug bounty)"

## GRAPH

### 1. CHECK_KILL_SIGNALS
type: probe
action: "Evaluate hard kill signals from PRECONDITIONS"
run: |
  # Placeholder: actual checks performed via PRECONDITIONS logic
  echo "Hard kill checks completed"
pass: "No hard kill signals" → 2. FAST_RED_FLAG_SCAN
fail: "Hard kill signal detected" → 8. SKIP
note: "If any skip_if condition true, abort audit and record SKIP"

### 2. FAST_RED_FLAG_SCAN
type: probe
action: "Run 8 bug-class greps to detect red flags in source code"
run: |
  # EVM hidden mint
  grep -rn "function mint|_mint(_balances\[.*\] +=" src/ --include="*.sol" | grep -v "test|lib|node_modules"
  # EVM honeypot
  grep -rn "blacklist|isBlacklisted|_bots|maxTxAmount|approve.*override|tradingEnabled" src/ --include="*.sol"
  # EVM fee manipulation
  grep -rn "setFee|setSellFee|_taxFee|_sellFee" src/ --include="*.sol"
  # EVM LP drain
  grep -rn "migrateLP|emergencyWithdraw|\.sync()|setPair|setRouter" src/ --include="*.sol"
  # Solana authority retention
  grep -rn "mint_authority|freeze_authority|update_authority|close_authority" src/ --include="*.rs"
  # Token-2022 dangerous extensions
  grep -rn "transfer_hook|TransferHook|permanent_delegate" src/ --include="*.rs"
pass: "No red flags detected" → 3. VERIFY_AUTHORITIES
fail: "Any red flag detected" → 4. DETAILED_INVESTIGATION
note: "Source greps catch code patterns; on-chain verification required for final determination"

### 3. VERIFY_AUTHORITIES
type: detect
action: "Check on-chain authorities via Etherscan/Solscan API"
run: |
  # EVM: check contract owner and mint permission
  curl -s "https://api.etherscan.io/api?module=account&action=getcontractcode&address=$TARGET"
  # Solana: query mint authorities
  solana account <MINT_ADDRESS> --output json | jq -r '.mint_authority // empty'
pass: "All mint/freeze/transfer authorities are null" → 7. NOT_VULNERABLE
fail: "Any authority retained" → 4. DETAILED_INVESTIGATION
note: "Retained authority is the primary rug vector; verify both code and on-chain state"

### 4. DETAILED_INVESTIGATION
type: probe
action: "Deep dive on flagged patterns: LP lock status, holder distribution, upgradeability"
run: |
  # LP lock verification
  curl -s "https://api.solscan.io/account/$LP_TOKEN_ADDRESS" | jq -r '.data'
  # Top holder analysis
  birdeye holders $MINT_ADDRESS
  # Upgradeability check
  solana program get-upgrade-authority $PROGRAM_ID
pass: "No rug vector confirmed after deep analysis" → 7. NOT_VULNERABLE
fail: "Rug vector confirmed (retained authority, unlocked LP, high concentration)" → 5. BUILD_POC
note: "Combine source patterns with on-chain state for final determination"

### 5. BUILD_POC
type: probe
action: "Generate Foundry PoC or Solana test to demonstrate exploit"
run: |
  cat > /tmp/TokenExploit.sol << 'EOF'
  // SPDX-License-Identifier: MIT
  pragma solidity ^0.8.0;
  import "forge-std/Test.sol";
  import "../src/Token.sol";
  contract ExploitTest is Test {
      Token token;
      address owner = makeAddr("owner");
      function setUp() public {
          vm.createSelectFork("mainnet");
          vm.prank(owner);
          token = new Token();
      }
      function test_exploit() public {
          vm.prank(owner);
          token.mint(owner, 1_000_000_000e18);
      }
  }
  EOF
pass: "PoC successfully demonstrates exploit" → 6. WRITE_FINDING
fail: "PoC fails to reproduce" → 7. NOT_VULNERABLE
note: "PoC validates that the identified pattern is actually exploitable"

### 6. WRITE_FINDING
type: report
severity: High
title: "Rug pull vector detected: {bug_class} in $TARGET"
evidence:
  - "Source grep output showing the vulnerable pattern"
  - "On-chain authority verification confirming retained privilege"
  - "PoC execution demonstrating exploitability"
note: "Severity varies: High for unlimited mint/honeypot, Medium for fee manipulation, Low for LP concentration"

### 7. NOT_VULNERABLE
type: report
severity: none
action: "Token appears secure; no rug vectors identified after full analysis"

### 8. SKIP
type: report
severity: none
action: "Audit skipped due to hard kill signals"

## VALIDATION

Before reporting, confirm ALL three:
1. Source code pattern matches on-chain authority retention (e.g., mint function present and authority not revoked)
2. On-chain state verification confirms retained privilege (Etherscan/Solscan shows owner/mint authority)
3. PoC execution successfully demonstrates the exploit (unlimited mint, blocked transfer, fee manipulation)

False positives:
- Public read-only contracts without exploitable authorities = NOT_VULNERABLE
- Source patterns without on-chain confirmation = verify first
- Testnet/deployments not affecting mainnet = scope clarification required

## CHAINS

| From this finding | Chain to | Combined impact |
|---|---|---|
| Hidden mint / unlimited supply detected | web3-audit | Full rug pull vector across token and associated contracts |
| Honeypot / transfer restriction | triage-validation | Confirm malicious intent before public disclosure |
| Fee manipulation | report-writing | Document financial exploitation for bounty submission |
| LP drain / lock bypass | offensive-osint | Correlate with off-chain exit scam indicators |
| Authority retention (Solana) | bb-methodology | Map to broader bug bounty engagement classification |

## REFERENCES

- 8 Bug Class patterns documented in original skill
- Solana SPL Token Authority documentation
- Token-2022 Transfer Hook specification
- Etherscan/Solscan API usage guide
- Foundry PoC template from original skill