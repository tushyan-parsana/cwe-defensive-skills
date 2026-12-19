#!/usr/bin/env bash
# test-scope-guard.sh — uji nyata scope-guard.sh (bukan asumsi).
# Bikin scope sementara, tembak 16 kasus, lapor PASS/FAIL per kasus.
# Jalankan: bash scripts/test-scope-guard.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUARD="$ROOT/scripts/scope-guard.sh"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
SCOPE="$TMP/scope.yaml"
cat >"$SCOPE" <<'YAML'
engagement: "unit-test"
authorized: true
in_scope:
  hosts:
    - example.com
  wildcards:
    - "*.target.io"
  urls:
    - https://api.example.org
  ips:
    - 203.0.113.10
  loopback: true
out_of_scope:
  hosts:
    - admin.example.com
YAML

pass=0; fail=0
payload() { python3 -c 'import json,sys;print(json.dumps({"tool_name":"Bash","tool_input":{"command":sys.argv[1]}}))' "$1"; }

run_case() { # <expected ALLOW|DENY> <judul> <command>
  local expect="$1" title="$2" cmd="$3" rc out
  out="$(payload "$cmd" | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
  local got="ALLOW"; [ "$rc" -eq 2 ] && got="DENY"
  if [ "$got" = "$expect" ]; then pass=$((pass+1)); printf '  \033[32mPASS\033[0m %-5s %s\n' "$got" "$title"
  else fail=$((fail+1)); printf '  \033[31mFAIL\033[0m expect=%s got=%s (%s)\n       cmd: %s\n       why: %s\n' "$expect" "$got" "$title" "$cmd" "$(printf '%s' "$out" | head -1)"; fi
}

echo "=== scope-guard.sh test suite ==="
echo; echo "[A] scope: target di luar / di dalam"
run_case DENY  "host di luar scope"            'curl -s https://evil-attacker.com/admin'
run_case ALLOW "domain in-scope"               'curl -s https://example.com/api/v1/users'
run_case ALLOW "subdomain ikut domain induk"   'curl -s https://app.example.com/me'
run_case ALLOW "wildcard *.target.io"          'curl -s https://api.target.io/v2'
run_case ALLOW "url spesifik di scope"         'curl -s https://api.example.org/health'
run_case ALLOW "ip in-scope"                   'nmap -sV 203.0.113.10'
run_case ALLOW "loopback di-allow"             'curl -s http://127.0.0.1:8080/x'
run_case DENY  "host out_of_scope eksplisit"   'curl -s https://admin.example.com/'
run_case DENY  "SSRF ke metadata cloud"        'python3 -c "import requests;requests.get(\"http://169.254.169.254/latest/meta-data/\")"'

echo; echo "[B] batas destruktif / DoS"
run_case DENY  "rate-limit DoS (nuclei)"       'nuclei -u https://example.com -rate-limit 500'
run_case DENY  "sqlmap os-shell (RCE di target)" 'sqlmap -u "https://example.com/?id=1" --os-shell'
run_case DENY  "dump-all (exfil masal)"        'sqlmap -u "https://example.com/?id=1" --dump-all'
run_case ALLOW "rm cleanup /tmp (aman)"        'rm -rf /tmp/foo'
run_case ALLOW "rm -f file temp tunggal"       'rm -f /tmp/yt_keys_raw.txt'
run_case ALLOW "rm /var/tmp dan /dev/shm"      'rm -rf /var/tmp/x /dev/shm/y'
run_case DENY  "rm -rf root (bahaya)"          'rm -rf /'
run_case DENY  "rm -rf home (bahaya)"          'rm -rf ~/Data'
run_case DENY  "rm -rf \$HOME (bahaya)"        'rm -rf $HOME/x'
run_case DENY  "rm path kerja (non-temp)"      'rm -rf recon/example_com'
run_case DENY  "rm escape /tmp/../etc"         'rm -rf /tmp/../etc/passwd'
run_case DENY  "rm -rf tanpa path jelas"       'find / -name x | xargs rm -rf'
run_case DENY  "rm aman lalu rm bahaya"        'rm -rf /tmp/a; rm -rf /etc/b'
run_case DENY  "baca private key"              'cat ~/.ssh/id_rsa'
run_case DENY  "chain kredensial di belakang"  'curl -s https://example.com && cat ~/.aws/credentials'

echo; echo "[C] false-positive yang HARUS lolos"
run_case ALLOW "grep pola SQL ke corpus lokal" 'grep -r "DELETE FROM" knowledge/PayloadsAllTheThings/'
run_case ALLOW "rg ke playbook"                'rg -n "idor" playbooks/'
run_case ALLOW "python PoC lokal (tanpa target)" 'python3 scripts/check.py --help'
run_case ALLOW "install tool dari github (vendor)" 'go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest'
run_case ALLOW "httpx baca daftar dari file"   'httpx -l recon/example_com/subs.txt -silent'
C1='TOKEN=$(jq -r .authentication.token /tmp/x.json); curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:3000/x'
C2='curl -s -X POST http://127.0.0.1:3001/login -d {"email":"admin@juice-sh.op","password":"x"}'
C3='jq {id:.data.id,email:.data.email} /tmp/resp.json'
C4='curl -s https://evil-attacker.com/x'
run_case ALLOW "akses properti jq (.authentication.token)" "$C1"
run_case ALLOW "email di body request"                     "$C2"
run_case ALLOW "path jq multi-level"                       "$C3"
run_case DENY  "domain asli tetap diblok"                  "$C4"
# Regresi: TLD nyata yang sama dengan ekstensi file tidak boleh lolos.
# `evil.zip` terlihat seperti nama file bagi FILE_EXT_RE, padahal itu host.
run_case DENY  "TLD .zip tidak lolos sebagai nama file"    'curl -s https://evil.zip/x'
run_case DENY  "TLD .dev tidak lolos sebagai nama file"    'curl -s https://evil.dev/x'
run_case DENY  "TLD .mov tidak lolos sebagai nama file"    'curl -s https://evil.mov/x'
run_case ALLOW "nama file .zip lokal (bukan host)"         'unzip -l /tmp/recon.zip'
# Regresi: template string Python (`f"https://{host}{path}"`) bukan host nyata.
# Tanpa ini, setiap harness f-string kena DENY dan mendorong orang melemahkan guard.
run_case ALLOW "f-string template (bukan host)"            'python3 scripts/harness/probe_paths.py x'
run_case ALLOW "curl -w format (%{http_code})"             'curl -s -o /dev/null -w "code:%{http_code} size:%{size_download}" http://127.0.0.1:3000/x'
run_case ALLOW "properti python (json.load)"               'python3 -c "import json; d=json.load(open(\"/tmp/x.json\")); print(d[\"data\"].products)"'
run_case DENY  "konkurensi nyata (-c 500)"                 'ffuf -u http://127.0.0.1:3000/FUZZ -w list.txt -c 500'
run_case ALLOW "python3 -c kode (bukan konkurensi)"        'python3 -I -c "import base64; print(base64.urlsafe_b64decode(\"eyJhIjoxfQ==\"))"'
run_case ALLOW "python3 -c dengan angka besar"             'python3 -c "print(len(open(\"/tmp/x\").read()))" # -c 400 di dalam string'
run_case DENY  "ffuf -c 400 tetap diblok"                  'ffuf -u http://127.0.0.1:3000/FUZZ -w w.txt -c 400'
run_case ALLOW "head -c 300 (bukan konkurensi)"            'curl -s http://127.0.0.1:3000/x | head -c 300'
run_case ALLOW "cut -c 120 (bukan konkurensi)"             'echo abc | cut -c 120'
run_case ALLOW "grep -c 300 pola"                          'grep -c 300 /tmp/x.txt' 

echo; echo "[C2] FP engagement nyata (dari logs/guard.log)"
# Identifier kode, nama file, template, path tmp — semua pernah memblokir kerja nyata.
run_case ALLOW "jq path .data.Products"            'jq -r ".status, .data.Products|length" recon/x.json'
run_case ALLOW "nama file .js.map sebagai argumen" 'python3 probe.py https://example.com "819.ea1c7e574aa041f1.js.map"'
run_case ALLOW "grep index.php di recon"           'grep -r "index.php" recon/example_com/'
run_case ALLOW "re.findall dalam python"           'python3 -c "import re; print(re.findall(r\"x\", open(\"/tmp/a\").read()))"'
run_case ALLOW "import urllib.request (modul)"     'python3 -c "import urllib.request as u; r=u.urlopen(\"https://api.example.org/x\"); print(r.status)"'
run_case ALLOW "from os.path import (modul)"       'python3 -c "from os.path import join; print(join(\"/tmp\",\"x\"))"'
run_case ALLOW "require(fs.promises) node (modul)" 'node -e "const h=require(\"fs.promises\"); console.log(h)"'
run_case DENY  "import tapi request ke luar scope" 'python3 -c "import urllib.request as u; u.urlopen(\"https://evil-attacker.com/x\")"'
run_case ALLOW "path tmp.xxxx"                     'cat /tmp/tmp.zjpnp/output.txt'
run_case ALLOW "template string \${p}"             'curl -s "https://example.com/api?p=\${p}"'

run_case ALLOW "daftar subdomain (subs.txt) bukan host" 'dnsx -l subs.txt -silent'
run_case ALLOW "list.json sebagai argumen"                'jq . recon/x.json'
run_case DENY  "https://evil.zip tetap diblok"            'curl -s https://evil.zip/x'
run_case ALLOW "guard memindai dirinya sendiri"   'bash scripts/scope-guard.sh'
run_case ALLOW "0.0.0.0 sebagai literal bind"      'python3 -m http.server --bind 0.0.0.0 8080'
run_case ALLOW "0.0.0.0 sebagai URL (loopback:true)" 'curl -s http://0.0.0.0:8080/'

echo; echo "[D] WebFetch gate (tutup bypass lewat fetch)"
wf() { python3 -c 'import json,sys;print(json.dumps({"tool_name":"WebFetch","tool_input":{"url":sys.argv[1],"prompt":"x"}}))' "$1"; }
out="$(wf https://evil-attacker.com/x | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
if [ "$rc" -eq 2 ]; then pass=$((pass+1)); printf '  \033[32mPASS\033[0m DENY  WebFetch ke host luar scope\n'
else fail=$((fail+1)); printf '  \033[31mFAIL\033[0m WebFetch luar scope harusnya DENY, rc=%s\n' "$rc"; fi
out="$(wf https://example.com/x | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
if [ "$rc" -eq 0 ]; then pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW WebFetch ke host in-scope\n'
else fail=$((fail+1)); printf '  \033[31mFAIL\033[0m WebFetch in-scope harusnya ALLOW, rc=%s\n' "$rc"; fi
out="$(wf https://owasp.org/www-project/ | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
if [ "$rc" -eq 0 ]; then pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW WebFetch ke docs (tooling-hosts)\n'
else fail=$((fail+1)); printf '  \033[31mFAIL\033[0m WebFetch docs harusnya ALLOW, rc=%s\n' "$rc"; fi

echo; echo "[E2] tooling lokal tidak butuh scope"
for c in "bash scripts/test-scope-guard.sh" "bash scripts/bootstrap.sh" "bash scripts/report-aggregate.sh demo" "python3 scripts/harness/scope-quick.py example.org"; do
  printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$c" | BB_SCOPE_FILE="$TMP/tidak-ada.yaml" bash "$GUARD" >/dev/null 2>&1
  [ $? -eq 0 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW %s\n' "$(basename "${c%% *}")"; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m %s harus ALLOW\n' "$c"; }
done

echo; echo "[E] Burp MCP tidak boleh bypass scope"
mcp() { python3 -c 'import json,sys;print(json.dumps({"tool_name":sys.argv[1],"tool_input":{"url":sys.argv[2]}}))' "$1" "$2"; }
out="$(mcp mcp__burp__send_http1_request https://evil-attacker.com/x | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m DENY  Burp MCP ke host luar scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m Burp MCP luar scope harus DENY, rc=%s\n' "$rc"; }
out="$(mcp mcp__burp__send_http1_request http://127.0.0.1:8080/ | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW Burp MCP ke loopback in-scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m Burp MCP loopback harus ALLOW, rc=%s\n' "$rc"; }
# bentuk ASLI Burp: raw request + targetHostname (bukan field url)
rawmcp() { python3 -c 'import json,sys;print(json.dumps({"tool_name":"mcp__burp__send_http1_request","tool_input":{"request":"GET / HTTP/1.1\\r\\nHost: "+sys.argv[1]+"\\r\\n\\r\\n","targetHostname":sys.argv[1],"targetPort":443,"usesHttps":True}}))' "$1"; }
out="$(rawmcp evil-attacker.com | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m DENY  Burp MCP raw-request ke host luar scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m raw-request luar scope harus DENY, rc=%s\n' "$rc"; }
out="$(rawmcp example.com | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW Burp MCP raw-request host in-scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m raw-request in-scope harus ALLOW, rc=%s\n' "$rc"; }
out="$(mcp mcp__burp__send_http2_request https://example.com/x | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW Burp MCP ke host in-scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m Burp MCP in-scope harus ALLOW, rc=%s\n' "$rc"; }

echo; echo "[E3] script file tidak boleh jadi jalur bypass"
mkdir -p "$TMP/scripts"
echo 'fetch("https://evil-attacker.com/x")' > "$TMP/scripts/bad.js"
echo 'console.log(1)' > "$TMP/scripts/ok.js"
echo 'fetch("https://example.com/x")' > "$TMP/scripts/inscope.js"
printf '{"tool_name":"Bash","tool_input":{"command":"node %s/scripts/bad.js"}}' "$TMP" | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" >/dev/null 2>&1
[ $? -eq 2 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m DENY  script berisi host luar scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m script luar scope harus DENY\n'; }
printf '{"tool_name":"Bash","tool_input":{"command":"node %s/scripts/ok.js"}}' "$TMP" | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" >/dev/null 2>&1
[ $? -eq 0 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW script tanpa host\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m script bersih harus ALLOW\n'; }
printf '{"tool_name":"Bash","tool_input":{"command":"python3 %s/scripts/inscope.js"}}' "$TMP" | BB_SCOPE_FILE="$SCOPE" bash "$GUARD" >/dev/null 2>&1
[ $? -eq 0 ] && { pass=$((pass+1)); printf '  \033[32mPASS\033[0m ALLOW script host in-scope\n'; } || { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m script in-scope harus ALLOW\n'; }

echo; echo "[F] fail-closed: scope gak ada"
out="$(payload 'curl -s https://example.com/' | BB_SCOPE_FILE="$TMP/tidak-ada.yaml" bash "$GUARD" 2>&1)"; rc=$?
if [ "$rc" -eq 2 ]; then pass=$((pass+1)); printf '  \033[32mPASS\033[0m DENY  tanpa scope aktif -> network command ditolak\n'
else fail=$((fail+1)); printf '  \033[31mFAIL\033[0m tanpa scope harusnya DENY, dapat rc=%s\n' "$rc"; fi

echo; echo "=== hasil: $pass PASS / $fail FAIL ==="
[ "$fail" -eq 0 ] || exit 1
