---
name: sast
description: "Source code vulnerability hunting (SAST). Decomposes analysis into specialized passes: map entry points, map dangerous ops, trace flows, find gaps, adversarial validation, exploit."
sources: internal, documentation
report_count: 0
format: roadmap-v1
---

## PRECONDITIONS

signals:
  - "repository with buildable source code detected"
  - "valid repo_path argument provided"
  - "language auto-detection successful"
requires:
  - "repo_path argument specifying target repository"
  - "read access to repository files"
  - "execution environment with required build tools"
skip_if:
  - "--skip-static flag set and static analysis disabled"
  - "no source files found during language detection"
  - "repository empty or unreadable"
related_skills:
  hunt-code-injection: "SAST findings may feed into injection hunting"
  hunt-ssrf: "SAST can identify unsafe URL handling"

## GRAPH

### 1. PARSE_ARGS_AND_SETUP
type: probe
action: "Parse arguments and initialize workspace"
run: |
  # Parse $TARGET (repo_path) and flags
  REPO_PATH="$TARGET"
  mkdir -p findings/sast poc/sast/exploits sast-work/
  ls "$REPO_PATH/"
pass: "arguments valid and repo exists" → 2. DETECT_LANGUAGE
fail: "invalid arguments or repo missing" → 13. SKIP

### 2. DETECT_LANGUAGE
type: probe
action: "Auto-detect language and gather build info"
run: |
  find "$TARGET" \( -name '*.c' -o -name '*.cpp' -o -name '*.h' -o -name '*.rs' -o -name '*.java' -o -name '*.py' -o -name '*.go' -o -name '*.php' -o -name '*.phtml' -o -name '*.inc' \) | head -20
  ls "$TARGET"/{Makefile,CMakeLists.txt,Cargo.toml,pom.xml,go.mod,composer.json} 2>/dev/null
pass: "language detected and build info gathered" → 3. BUILD_AND_STATIC
fail: "no source files detected" → 12. NOT_VULNERABLE

### 3. BUILD_AND_STATIC
type: probe
action: "Build with sanitizers (if possible) and run static analysis"
run: |
  cd "$TARGET"
  export CC="gcc" CFLAGS="-fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer"
  export CXX="g++" CXXFLAGS="$CFLAGS"
  # Build attempt (ignore failures)
  make -j$(nproc) 2>/dev/null || true
  # Static analysis
  cppcheck --enable=all --xml "$TARGET" 2> sast-work/cppcheck.xml
  semgrep --config auto "$TARGET" -o sast-work/semgrep.json --json
pass: "build succeeded or static analysis completed" → 4. FILE_RANKING
fail: "build fails and static analysis incomplete" → 12. NOT_VULNERABLE

### 4. FILE_RANKING
type: detect
action: "Rank files by vulnerability potential"
run: |
  find "$TARGET" -type f \( -name '*.py' -o -name '*.js' -o -name '*.php' -o -name '*.java' -o -name '*.rb' -o -name '*.go' \) | xargs grep -lcE '(exec|eval|system|popen|deserialize|unserialize|query|execute|raw|innerHTML|dangerouslySetInnerHTML)' 2>/dev/null | head -50 > sast-rankings.txt
pass: "files ranked and candidates identified" → 5. ENTRY_POINT_MAPPING
fail: "no files meet min-score" → 13. SKIP

### 5. ENTRY_POINT_MAPPING
type: detect
action: "Map entry points for each ranked file"
run: |
  for file in $(jq -r '.ranked[] | select(.score >= 4) | .path' sast-rankings.json); do
    grep -nE '(def |function |public |@app\.|@router\.|app\.(get|post|put|delete))' "$file" > "sast-work/$(basename "$file")-entries.txt" 2>/dev/null
  done
pass: "entry points identified" → 6. DANGEROUS_OP_MAPPING
fail: "no entry points found" → 12. NOT_VULNERABLE

### 6. DANGEROUS_OP_MAPPING
type: detect
action: "Map dangerous operations in the code"
run: |
  for file in $(jq -r '.ranked[] | select(.score >= 4) | .path' sast-rankings.json); do
    grep -nE '(exec|eval|system|popen|deserialize|unserialize|query|execute|raw|innerHTML|subprocess|os\.system|shell_exec|passthru)' "$file" > "sast-work/$(basename "$file")-dangers.txt" 2>/dev/null
  done
pass: "dangerous operations identified" → 7. DATA_FLOW_TRACING
fail: "no dangerous operations found" → 12. NOT_VULNERABLE

### 7. DATA_FLOW_TRACING
type: detect
action: "Trace data flows from entry points to dangerous ops"
run: |
  # Combine entries and dangers into flow tracing request
  semgrep --config auto "$TARGET" --json -o sast-work/semgrep-flows.json 2>/dev/null || grep -rnE 'request\.(get|post|body|params|query|cookies).*\b(exec|eval|query|system)\b' "$TARGET" > sast-work/manual-flows.txt
pass: "flows traced and candidates generated" → 8. GAP_ANALYSIS
fail: "no flows found" → 12. NOT_VULNERABLE

### 8. GAP_ANALYSIS
type: detect
action: "Analyze validation gaps in identified flows"
run: |
  semgrep --config p/owasp-top-ten "$TARGET" --json -o sast-work/owasp-gaps.json 2>/dev/null || bandit -r "$TARGET" -f json -o sast-work/bandit-gaps.json 2>/dev/null
pass: "candidates identified for validation" → 9. ADVERSARIAL_VALIDATION
fail: "no candidates found" → 12. NOT_VULNERABLE

### 9. ADVERSARIAL_VALIDATION
type: detect
action: "Validate each candidate with devil's advocate"
run: |
  for cand in $(ls sast-work/*-candidates.json); do
    python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({'file':sys.argv[1],'exploitable':len(d.get('results',[]))>0,'count':len(d.get('results',[]))}))" "$cand" > "sast-work/$(basename "$cand" .json)-verdict.json" 2>/dev/null
    done
pass: "surviving candidates identified" → 10. POC_CONFIRMATION
fail: "all candidates killed" → 12. NOT_VULNERABLE

### 10. POC_CONFIRMATION
type: detect
action: "Build and test proof-of-concept for survivors"
run: |
  for surv in $(jq -r '.surviving[] | .file' sast-work/*-verdict.json); do
    nuclei -t cves/ -target "$surv" -o "poc/sast/exploits/$(basename "$surv")-nuclei.txt" 2>/dev/null || echo "Manual PoC needed for $surv" >> poc/sast/exploits/manual.txt
  done
pass: "confirmed vulnerabilities found" → 11. WRITE_FINDING
fail: "no confirmed vulnerabilities" → 12. NOT_VULNERABLE

### 11. WRITE_FINDING
type: report
severity: Medium
title: "SAST: {title} in {file}"
evidence:
  - "data flow diagram showing source → sink"
  - "proof-of-concept exploit code"
  - "static analysis warnings supporting the finding"
note: "Adjust severity based on exploitability: High for remote code execution, Medium for injection, Low for informational."
edge: WRITE_FINDING

### 12. NOT_VULNERABLE
type: report
severity: none
action: "No vulnerabilities found or pipeline terminated early"
edge: NOT_VULNERABLE

### 13. SKIP
type: report
severity: none
action: "Hunt skipped due to invalid input or missing target"
edge: SKIP

## PAYLOADS

- entries.json: list of entry point nodes with file, line, context
- dangers.json: list of dangerous operations with type, signature
- flows.json: mapped data flow connections between entries and dangers
- candidates.json: potential vulnerability candidates with validation gaps
- verdict.json: SURVIVES/KILLED status per candidate

## VALIDATION

Before reporting any finding, confirm ALL three:
1. A concrete data flow exists from an attacker-controllable input to a dangerous operation without proper validation
2. The vulnerable code can be triggered by an unauthenticated or low-privilege attacker
3. A reproducible proof-of-concept demonstrates the impact in the target environment

## CHAINS

| Finding type | Chain to | Combined impact |
|---|---|---|
| Code injection detected | hunt-code-injection | Full remote code execution chain |
| SSRF via unsafe URL parsing | hunt-ssrf | Network exploitation |
| Deserialization with untrusted data | hunt-deserialization | Privilege escalation |

## REFERENCES

- rules/hunting.md (Rules 0, 2, 9, 14)
- skills/sast-methodology/SKILL.md
