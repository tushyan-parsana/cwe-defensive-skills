#!/usr/bin/env bash
# scope-guard.sh — PreToolUse hook ([CC]). Fail-closed.
#
# Menolak (exit 2) command Bash yang:
#   (1) cocok pola destruktif/kredensial  -> scope/deny-patterns.txt          (selalu dicek)
#   (2) command-nya nyentuh jaringan DAN cocok pola DoS/write-ke-target
#                                        -> scope/deny-network-patterns.txt
#   (3) menyentuh host/URL/IP di luar scope engagement aktif -> scope/active.yaml
#
# Ini pengganti "aturan prosa" Hermes jadi gate yang beneran nolak.
# Fail-closed: scope gak ada / gak authorize -> command yang nembak jaringan DITOLAK.
#
# Debug: BB_GUARD_DEBUG=1  |  audit trail: logs/guard.log
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCOPE_FILE="${BB_SCOPE_FILE:-$ROOT/scope/active.yaml}"
DENY_CORE="$ROOT/scope/deny-patterns.txt"
DENY_NET="$ROOT/scope/deny-network-patterns.txt"
TOOL_HOSTS="$ROOT/scope/tooling-hosts.txt"
GUARD_LOG="${BB_GUARD_LOG:-$ROOT/logs/guard.log}"

_deny() {
  printf 'BB-GUARD DENY: %s\n' "$1" >&2
  printf 'Scope aktif : %s\n' "$SCOPE_FILE" >&2
  printf 'Untuk lanjut: perbaiki command, atau daftarkan host di scope/active.yaml (in_scope).\n' >&2
  [ -d "$(dirname "$GUARD_LOG")" ] && printf '%s DENY %s :: %s\n' "$(date -Is)" "$1" "${CMD:0:500}" >>"$GUARD_LOG" 2>/dev/null
  exit 2
}
_allow() { [ "${BB_GUARD_DEBUG:-0}" = "1" ] && printf 'BB-GUARD ALLOW: %s\n' "$1" >&2; exit 0; }

payload="$(cat 2>/dev/null || true)"

# Buang komentar shell dari command (bagian " #..." di akhir baris).
# Tanpa ini, contoh seperti `python3 -c "..." # -c 400` salah dianggap konkurensi.
strip_comment() { printf '%s' "$1" | sed -E 's/[[:space:]]+#[^\n]*$//'; }

# --- ambil tool_name + command dari payload hook ---
if command -v jq >/dev/null 2>&1; then
  TOOL="$(printf '%s' "$payload" | jq -r '.tool_name // empty' 2>/dev/null)"
  CMD="$(printf '%s' "$payload" | jq -r '.tool_input.command // .command // empty' 2>/dev/null)"
else
  TOOL="$(printf '%s' "$payload" | sed -n 's/.*"tool_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  CMD="$(printf '%s' "$payload" | sed -n 's/.*"command"[[:space:]]*:[[:space:]]*"\(.*\)".*/\1/p' | head -1)"
fi
TOOL="${TOOL:-Bash}"
[ -n "${CMD:-}" ] && CMD="$(strip_comment "$CMD")"

# --- tool MCP Burp: jangan loloskan begitu saja ---
# send_http1_request / send_http2_request membawa URL+headers di tool_input.
# Kalau tidak digate, seluruh scope-guard bisa dilewati lewat MCP.
case "$TOOL" in
  mcp__burp__send_http1_request|mcp__burp__send_http2_request|mcp__burp__create_repeater_tab|mcp__burp__create_repeater_tab_http2)
    if command -v jq >/dev/null 2>&1; then
      # Bentuk argumen Burp MCP bervariasi:
      #  - send_http*_request : { request: "GET / HTTP/1.1\r\nHost: x\r\n", targetHostname, targetPort, usesHttps }
      #  - create_repeater_tab: { url } / { host }
      # Ambil SEMUA kandidat, termasuk host dari baris Host: di raw request.
      CMD="$(printf '%s' "$payload" | jq -r '
        [ .tool_input.url, .tool_input.host, .tool_input.target,
          .tool_input.targetHostname,
          (.tool_input.request // "" | capture("(?i)Host:[ \t]*(?<h>[^\r\n]+)").h // empty),
          .tool_input.request,
          (.tool_input.headers // {} | to_entries[]? | "\(.key): \(.value)") ]
        | map(select(. != null and . != "")) | join("\n")' 2>/dev/null)"
    else
      CMD="$(printf '%s' "$payload" | sed -n 's/.*"\(url\|request\|host\|target\)"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\2/p' | head -3 | tr '\n' ' ')"
    fi
    ;;
esac
IS_FETCH=0
if [ "$TOOL" = "WebFetch" ]; then
  # WebFetch juga gate: kalau tidak, guard Bash bisa dilewati lewat fetch langsung.
  if command -v jq >/dev/null 2>&1; then
    CMD="$(printf '%s' "$payload" | jq -r '.tool_input.url // empty' 2>/dev/null)"
  else
    CMD="$(printf '%s' "$payload" | sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  fi
  IS_FETCH=1
  [ -z "${CMD:-}" ] && _allow "WebFetch tanpa url"
elif [ "$TOOL" = "Bash" ]; then
  [ -z "${CMD:-}" ] && _allow "Bash tanpa command"
  # Tooling lokal profil ini — tidak menembak target (test suite pakai server lokal sendiri)
  case "$CMD" in
    *scripts/test-scope-guard.sh*|*scripts/test-harness.sh*|*scripts/bootstrap.sh*|\
    *scripts/report-aggregate.sh*|*scripts/kb-search.sh*|*scripts/package.sh*|\
    *scripts/gen-payout-intel.py*|*scripts/eval/test_harness.py*|\
    *scripts/harness/recon-diff.py*|*scripts/harness/coverage.py*|\
    *scripts/harness/redact.py*|*scripts/harness/scope-draft.py*|*scripts/harness/scope-expand.py*|*scripts/harness/scope-quick.py*|*scripts/harness/recon-browser.py*)
      _allow "tooling lokal profil" ;;
  esac
elif printf '%s' "$TOOL" | grep -qE '^mcp__burp__(send_http|create_repeater)'; then
  [ -z "${CMD:-}" ] && _deny "tool Burp MCP tanpa target yang bisa dibaca — fail-closed"
else
  _allow "tool $TOOL tidak di-gate"
fi

# --- (1) deny inti: destruktif lokal / persistence / kredensial (Bash saja) ---
if [ "$IS_FETCH" -eq 0 ] && [ -f "$DENY_CORE" ]; then
  hit="$(printf '%s' "$CMD" | grep -oEif "$DENY_CORE" 2>/dev/null | head -1)"
  [ -n "$hit" ] && _deny "pola terlarang: '$hit' (scope/deny-patterns.txt)"
fi

# --- (1b) rm destruktif (path-aware) ---
# `rm -rf` TIDAK diblok total lagi: cleanup file temp itu kerja normal. Izinkan
# HANYA kalau SEMUA argumen path ada di area temp aman (/tmp, /var/tmp, /dev/shm)
# dan tanpa '..'. Selain itu — /, ~, $HOME, /home, path kerja, variabel tak dikenal,
# atau `rm -rf` tanpa path — tetap DENY (fail-closed). Semua segmen rm dinilai
# (anti-bypass `rm -rf /tmp/a; rm -rf /etc`). `rm` tanpa -r/-f tidak digate (perilaku lama).
if [ "$IS_FETCH" -eq 0 ] && printf '%s' "$CMD" | grep -qE '\brm\b[[:space:]]+(-[a-zA-Z]*[rf]|--(force|recursive))' 2>/dev/null; then
  rm_bad=0
  while IFS= read -r rm_seg; do
    [ -z "$rm_seg" ] && continue
    # hanya segmen rm yang benar-benar force/recursive yang dinilai
    printf '%s' "$rm_seg" | grep -qE '^rm[[:space:]]+(-[a-zA-Z]*[rf]|--(force|recursive))' || continue
    read -ra _rm_tok <<< "$rm_seg"   # word-split TANPA glob
    _seen=0
    for _t in "${_rm_tok[@]}"; do
      case "$_t" in rm) continue ;; -*) continue ;; esac
      _seen=1
      case "$_t" in
        *..*)                             rm_bad=1 ;;   # path escape
        /tmp/?*|/var/tmp/?*|/dev/shm/?*)  : ;;          # area temp aman
        *)                                rm_bad=1 ;;   # selain itu: bahaya
      esac
    done
    [ "$_seen" -eq 0 ] && rm_bad=1                      # `rm -rf` tanpa path -> tolak
    [ "$rm_bad" -eq 1 ] && break
  done < <(printf '%s' "$CMD" | grep -oE '\brm\b[[:space:]]+[^;|&><]*' 2>/dev/null)
  [ "$rm_bad" -eq 1 ] && _deny "rm destruktif di luar area temp (izin hanya /tmp, /var/tmp, /dev/shm, tanpa '..')"
fi

# --- klasifikasi: command ini nyentuh jaringan atau lokal saja? ---
NET_TOOL_RE='(^|[[:space:]]|\|)[[:space:]]*\(?(curl|wget|sqlmap|nuclei|ffuf|nmap|masscan|dalfox|nikto|hydra|medusa|httpx|katana|subfinder|amass|gau|waybackurls|interactsh-client|nc|ncat|netcat|telnet|ssh|scp|socat|openssl|dig|host|nslookup|python3?|node|deno|bun|go|pip3?|npm|npx|git)([[:space:]]|$)'
is_net=0
printf '%s' "$CMD" | grep -qE "$NET_TOOL_RE" && is_net=1

# --- (2) command lokal read-only dilewatkan (biar grep/rg ke corpus gak kena pola SQL) ---
if [ "$IS_FETCH" -eq 0 ] && [ "$is_net" -eq 0 ]; then
  _first="${CMD#"${CMD%%[![:space:]]*}"}"; _first="${_first%%[[:space:]]*}"; _first="${_first##*/}"
  case "$_first" in
    rg|grep|egrep|fgrep|ag|ack|sed|awk|cat|head|tail|less|more|bat|find|ls|tree|wc|jq|yq|sort|uniq|cut|tr|diff|file|stat|xxd|hexdump|strings|md5sum|sha256sum)
      _allow "command baca-lokal ($_first), tanpa tool jaringan" ;;
  esac
fi

# --- (3) deny khusus jaringan ---
if [ "$IS_FETCH" -eq 0 ] && [ "$is_net" -eq 1 ] && [ -f "$DENY_NET" ]; then
  # -c N hanya berarti konkurensi untuk tool scanner, BUKAN python/node/bash -c
  SCAN_DENY="$CMD"
  # buang komentar shell (bagian setelah ' #' di luar kutip paling sederhana)
  SCAN_DENY="$(printf '%s' "$SCAN_DENY" | sed -E 's/[[:space:]]+#.*$//')"
  if printf '%s' "$CMD" | grep -qE '(^|[[:space:]])(python3?|node|deno|bun|bash|sh|perl|ruby)[[:space:]]+-c([[:space:]]|$)'; then
    SCAN_DENY="$(printf '%s' "$CMD" | sed -E 's/(python3?|node|deno|bun|bash|sh|perl|ruby)[[:space:]]+-c([[:space:]])/\1 __CODE__\2/g')"
  fi
  hit="$(printf '%s' "$SCAN_DENY" | grep -oEif "$DENY_NET" 2>/dev/null | head -1)"
  # -c N hanya konkurensi untuk scanner; head -c / cut -c / grep -c bukan.
  if [ -z "$hit" ]; then
    if printf '%s' "$CMD" | grep -qE '(^|[[:space:]|(])(ffuf|nuclei|katana|httpx|feroxbuster|gobuster|nmap|masscan|dirsearch|wfuzz)([[:space:]]|$)' \
       && printf '%s' "$CMD" | grep -qE '(^|[[:space:]])-c[[:space:]]*[0-9]{3,}'; then
      hit="konkurensi -c >=100 pada scanner"
    fi
  fi
  [ -n "$hit" ] && _deny "pola jaringan terlarang: '$hit' (scope/deny-network-patterns.txt)"
fi

# --- (3b) PINDAI SCRIPT: node/python/bash file yang dieksekusi ---
# Guard hanya melihat teks command; `node /tmp/x.js` menyembunyikan URL di dalam file.
# Untuk interpreter yang jelas, baca file-nya dan tarik kandidat host dari isinya.
#
# JANGAN gabungkan seluruh isi file ke SCAN. Source code penuh identifier seperti
# `exc.code`, `ap.add_argument(`, `argparse.ArgumentParser(` — semuanya berbentuk
# "domain" bagi regex host dan memicu DENY palsu yang menutupi target sebenarnya.
# Ekstraksi dilakukan helper terpisah (testable, tanpa quoting bersarang):
#   scripts/harness/extract_hosts_from_script.sh
EXTRACT="$ROOT/scripts/harness/extract_hosts_from_script.sh"
SCRIPT_PATHS="$(printf '%s' "$CMD" | grep -oE '(^|[[:space:]])(python3?|node|deno|bun|bash|sh|perl|ruby|ego-browser)[[:space:]]+[^[:space:]|;&]+' 2>/dev/null | awk '{print $NF}' | grep -E '\.(py|js|mjs|cjs|ts|sh)$' || true)"
if [ -n "$SCRIPT_PATHS" ] && [ -x "$EXTRACT" ]; then
  while IFS= read -r sp; do
    [ -z "$sp" ] && continue
    case "$sp" in
      /*) f="$sp" ;;
      *)  f="$ROOT/$sp" ;;
    esac
    # Guard/harness sendiri: isinya memuat literal loopback & host contoh.
    # Memindainya = false positive pasti. Lewati.
    case "$f" in
      */scripts/scope-guard.sh|*/scripts/test-scope-guard.sh|*/scripts/test-harness.sh|*/scripts/test-guard-consumed.sh) continue ;;
    esac
    _extracted="$("$EXTRACT" "$f" 2>/dev/null || true)"
    [ -n "$_extracted" ] && CMD="$CMD
$_extracted"
  done <<< "$SCRIPT_PATHS"
  SCAN="$CMD"
  if command -v sed >/dev/null 2>&1; then
    SCAN="$(printf '%s' "$CMD" | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}//g')"
  fi
fi

# --- (4) scope check ---
# Buang alamat email dulu: "admin@juice-sh.op" bukan host target.
SCAN="$CMD"
if command -v sed >/dev/null 2>&1; then
  SCAN="$(printf '%s' "$CMD" | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}//g')"
fi
# Buang nilai parameter query (?redirect=evil.example, ?url=x.com) — nilai query
# adalah DATA, bukan host yang di-request langsung. Ini menutup FP "?redirect=evil"
# yang terbukti. Target request tetap ketangkap lewat bagian path/argumen.
if command -v sed >/dev/null 2>&1; then
  SCAN="$(printf '%s' "$SCAN" | sed -E 's/([?&][a-zA-Z0-9_%.-]+=)[^[:space:]"'"'"'`&]+/\1REDACTED/g')"
fi
# Buang nilai header (-H "K: V", --header "K: V") dan body (-d '...', --data '...',
# -A 'UA', -b 'cookie') — semua ber-titik di dalamnya adalah NILAI, bukan target.
if command -v sed >/dev/null 2>&1; then
  SCAN="$(printf '%s' "$SCAN" | sed -E \
    -e 's/(-H|--header)[[:space:]]+("[^"]*"|'"'"'[^'"'"']*'"'"')/FLAGHDR/g' \
    -e 's/(-d|--data|--data-binary|--data-urlencode|-A|--user-agent|-b|--cookie|-e|--referer)[[:space:]]+("[^"]*"|'"'"'[^'"'"']*'"'"')/FLAGVAL/g')"
fi
# Buang nilai header/body yang ber-titik: -H "Origin: x.com", -H "X-Fwd: x.com",
# -d '{"email":"a@b.co"}', -A "Chrome/1.2.3.4". Ini nilai, bukan target.
mapfile -t raws < <(printf '%s' "$SCAN" | grep -oEi '(https?|wss?|ftp)://[^ /"'"'"'`]+|([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}|([0-9]{1,3}\.){3}[0-9]{1,3}' 2>/dev/null | sort -u)
[ "${#raws[@]}" -eq 0 ] && _allow "tak ada token target jaringan"

FILE_EXT_RE='\.(py|md|txt|json|yaml|yml|sh|bash|js|mjs|cjs|ts|tsx|jsx|go|mod|sum|html|htm|xml|csv|tsv|log|png|jpg|jpeg|gif|svg|sql|toml|cfg|ini|conf|lock|zip|gz|tar|whl|pem|key|db|sqlite|jar|apk|css|scss|map|webmanifest|ico|woff2?|ttf|eot|pdf|wasm|avif|webp|php|phtml|asp|aspx|jsp|bak|old|orig|save|swp|sql|zip|tar|gz|7z|rar|conf|dist|env|sample|json5)$'

_host_of() {
  local t="$1"
  t="${t#http://}"; t="${t#https://}"; t="${t#ws://}"; t="${t#wss://}"; t="${t#ftp://}"
  t="${t%%/*}"; t="${t##*@}"; t="${t%%:*}"; t="${t%%.}"
  printf '%s' "$t" | tr 'A-Z' 'a-z'
}

allow_tool() {
  [ -f "$TOOL_HOSTS" ] || return 1
  local d
  while read -r d; do
    [ -z "$d" ] && continue
    case "$d" in \#*) continue;; esac
    [ "$1" = "$d" ] && return 0
    case "$1" in *".$d") return 0;; esac
  done <"$TOOL_HOSTS"
  return 1
}

in_scope=0
[ -f "$SCOPE_FILE" ] && grep -qiE '^[[:space:]]*authorized[[:space:]]*:[[:space:]]*(true|yes)' "$SCOPE_FILE" && in_scope=1
[ "$in_scope" -ne 1 ] && _deny "gak ada scope aktif yang ter-authorize. Isi $SCOPE_FILE dulu (authorized: true + daftar host)."

# Ekstrak host dari blok scope, BUANG baris komentar (#...) supaya host yang
# disebut hanya di catatan/penjelasan tidak ikut terdaftar (over-permissive /
# over-block). Hanya baris data (hosts:/wildcards:) yang dibaca.
_scope_blk() {
  local key="$1" re="$2"
  awk -v k="$key" '
    $0 ~ "^[[:space:]]*"k":[[:space:]]*$" {f=1; next}
    /^[a-z_]+:/ {f=0}
    f && $0 !~ /^[[:space:]]*#/ && $0 !~ /^[[:space:]]*-[[:space:]]*#/ {print}
  ' "$SCOPE_FILE" 2>/dev/null | grep -oEi "$re" | sort -u
}
_oos="$(_scope_blk out_of_scope '([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}|([0-9]{1,3}\.){3}[0-9]{1,3}')"
_ins="$(_scope_blk in_scope '([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}|([0-9]{1,3}\.){3}[0-9]{1,3}|\*[a-z0-9.-]+')"
# consumed_by_target: host infra yang DIKONSUMSI aplikasi target (API backend di host
# beda, bucket S3/CDN milik target, dsb). Ini BUKAN scope hunt — hanya host yang
# dipakai target, diizinkan guard supaya testing alur (mis. upload ke bucket, panggil
# API) tidak ketolak. Tetap fail-closed: harus didaftarkan eksplisit.
_cons="$(_scope_blk consumed_by_target '([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}|([0-9]{1,3}\.){3}[0-9]{1,3}|\*[a-z0-9.-]+')"
_loopback_ok=0; grep -qiE '^[[:space:]]*loopback[[:space:]]*:[[:space:]]*(true|yes)' "$SCOPE_FILE" && _loopback_ok=1

match_list() {
  local h="$1"; shift; local d
  for d in $*; do
    [ "$h" = "$d" ] && return 0
    case "$d" in
      \**) case "$h" in *"${d#\*}") return 0;; esac ;;
      *)   case "$h" in *".$d") return 0;; esac ;;
    esac
  done
  return 1
}

# Klasifikasi: token hanya dianggap HOST kalau muncul di konteks jaringan NYATA:
#   (a) scheme://host  (https://evil.com, wss://x.io)  -> pasti host
#   (b) argumen BARE untuk tool jaringan: `curl evil.com`, `nmap 1.2.3.4`,
#       `dig host.com`  -> host target.
#   (c) BUKAN host: nilai header/body/UA/query (`-H "Origin: x.com"`,
#       `-d '{"email":"a@b.co"}'`, `-A "Chrome/1.2.3.4"`, `?redirect=x.com`)
#       dan identifier kode (`json.load`, `data.products`, `exc.code`).
# Ini menutup FP yang terbukti: Origin/X-Forwarded-Host/email/UA/query ber-titik
# salah dianggap target, sementara host jahat sebagai URL/argumen tetap ketangkap.
is_network_host() {
  local h="$1"
  local esc="${h//./\\.}"
  # (a) scheme://host — PASTI host target.
  printf '%s' "$SCAN" | grep -qE "://${esc}([/:'\"[:space:]]|$)" && return 0
  # (b) bare argumen untuk tool jaringan: didahului spasi/pipe/petik DAN
  #     diikuti akhir/spasi/:/kutip.
  if printf '%s' "$SCAN" | grep -qE "(^|[[:space:]|;&(])${esc}([/:'\"[:space:];&)]|$)"; then
    # JANGAN anggap host kalau token adalah NILAI flag yang memang memegang nilai
    # non-target: -H/-A/-d/-b/-e/-o/-D/-F/--header/--data/--user-agent/--cookie.
    # `curl -s evil.com` -> -s bukan flag nilai, jadi evil.com TETAP host.
    # `curl -H "Origin: evil.com"` -> -H flag nilai -> evil.com bukan host.
    if printf '%s' "$SCAN" | grep -qE "[[:space:]]-(H|A|d|b|e|o|D|F)([[:space:]]|$)|[[:space:]]--(header|data|data-binary|data-urlencode|user-agent|cookie|referer|output|dump-header|form)([[:space:]]|$)" 2>/dev/null; then
      # Cek lebih spesifik: apakah token ini benar-benar nilai dari flag tsb
      # (langsung setelah flag nilai) — kalau ya, bukan host.
      if printf '%s' "$SCAN" | grep -qE "[[:space:]]-(H|A|d|b|e|o|D|F)([[:space:]\"'])+${esc}([/:'\"[:space:]]|$)|[[:space:]]--(header|data|data-binary|data-urlencode|user-agent|cookie|referer|output|dump-header|form)([[:space:]\"'])+${esc}([/:'\"[:space:]]|$)" 2>/dev/null; then
        return 1
      fi
    fi
    return 0
  fi
  return 1
}

for raw in "${raws[@]}"; do
  h="$(_host_of "$raw")"
  [ -z "$h" ] && continue
  # bukan host kalau tidak muncul di konteks jaringan
  is_network_host "$h" || continue
  # template string: ${...}, {host}, $p di dalam token
  case "$h" in *'$'*|*'{'*|*'}'*) continue;; esac
  # Akses properti / path jq: ".authentication.token", "data.email", "$obj.key"
  # Kalau SEMUA kemunculan token didahului '.' atau '$', itu bukan host.
  _total=$(printf '%s' "$SCAN" | grep -oF "$h" 2>/dev/null | wc -l)
  _prop=$(printf '%s' "$SCAN" | grep -oF ".$h" 2>/dev/null | wc -l)
  _var=$(printf '%s' "$SCAN" | grep -oF "\$$h" 2>/dev/null | wc -l)
  if [ "$_total" -gt 0 ] && [ $((_prop + _var)) -ge "$_total" ]; then
    continue
  fi
  # Properti/panggilan Python: json.load(, base64.urlsafe_b64decode(, b.strip()
  # Semua kemunculan didahului '.' atau '(' DAN tidak pernah muncul di URL/path.
  _before=$(printf '%s' "$SCAN" | grep -oE ".${h//./\.}" 2>/dev/null | cut -c1 | sort -u | tr -d '\n')
  _url_hit=$(printf '%s' "$SCAN" | grep -cE "://${h//./\.}|/${h//./\.}([/:\" ]|$)" 2>/dev/null || true)
  if [ -n "$_before" ] && [ "${_url_hit:-0}" -eq 0 ]; then
    case "$_before" in
      *.*|*\(*|*=*) continue ;;
    esac
  fi
  # Nama modul setelah `-m`: `python3 -m http.server` — bukan host.
  if printf '%s' "$SCAN" | grep -qE "(python3?|node)[[:space:]]+-m[[:space:]]+${h//./\\.}([[:space:]]|$)" 2>/dev/null; then
    continue
  fi
  # Nama modul/paket pada pernyataan impor: `import urllib.request`,
  # `from os.path import x`, `import xml.etree as e`, `require('fs.promises')`.
  # Titik di sini pemisah paket Python/JS, bukan host — `import X.Y` TIDAK pernah
  # menembak jaringan (import tidak fetch URL; request nyata tetap ketangkap lewat
  # urlopen('https://...')). Lewati kalau SEMUA kemunculan berupa impor DAN token
  # tidak pernah muncul sebagai URL/host (`://h` atau argumen bare `h/`).
  _imp=$(printf '%s' "$SCAN" | grep -oiE "(import|from|require[[:space:]]*\(['\"]?)[[:space:]]*${h//./\\.}" 2>/dev/null | wc -l)
  if [ "${_imp:-0}" -gt 0 ]; then
    if ! printf '%s' "$SCAN" | grep -qiE "://${h//./\\.}|[[:space:]\"'\`]${h//./\\.}/" 2>/dev/null; then
      continue
    fi
  fi
  # Argumen script untuk interpreter: `python3 probe.py`, `node x.js` — bukan host.
  if printf '%s' "$SCAN" | grep -qE "(python3?|node|deno|bun|bash|sh|perl|ruby)[[:space:]]+${h//./\\.}([[:space:]]|$)" 2>/dev/null; then
    continue
  fi
  # Skip nama file, TAPI jangan pernah skip token yang muncul sebagai URL/host.
  # Sejumlah TLD nyata sama dengan ekstensi file (.zip, .sh) — tanpa penjagaan
  # ini, `https://apa-saja.zip/` lolos dari scope check.
  #
  # Konteks "pasti host" sengaja TIDAK memasukkan tanda kutip: string ber-kutip
  # seperti "attacker.html" adalah nama file di source, bukan target. Host nyata
  # muncul sebagai `scheme://host` atau sebagai argumen bare (`curl evil.zip`).
  if printf '%s' "$raw" | grep -qE "$FILE_EXT_RE"; then
    # Kalau muncul sebagai URL -> host nyata (mis. https://evil.zip/).
    if printf '%s' "$SCAN" | grep -qE "://${h//./\\.}([/:\"'[:space:]]|$)" 2>/dev/null; then
      : # lanjut ke scope check
    else
      # Bare argumen: `subs.txt`, `list.json`, `probe.py`.
      # Hanya dianggap host kalau ekstensinya TLD nyata yang juga dipakai sebagai
      # domain (zip/mov/dev/app/sh/io/...). Selain itu = nama file lokal.
      # TLD yang juga dipakai sebagai ekstensi file. Selain ini -> nama file lokal.
      case "$h" in
        *.zip|*.mov|*.dev|*.app|*.sh|*.io|*.me|*.tv|*.cc|*.ws|*.so|*.gg|*.ai|*.md|*.pl|*.rs|*.to|*.run|*.page|*.link|*.cloud|*.site|*.online|*.store|*.tech|*.space|*.host|*.email|*.codes|*.works|*.world|*.live|*.life|*.one|*.now|*.today|*.digital|*.studio|*.design|*.art|*.network|*.systems|*.solutions|*.services|*.tools|*.software|*.download|*.file|*.doc|*.docs)
          AMBIG=1 ;;
        *)
          AMBIG=0 ;;
      esac
      [ "$AMBIG" -eq 0 ] && continue
    fi
  fi
  [ -e "$ROOT/$h" ] && continue
  # Pemanggilan fungsi/metode: `ap.add_argument(`, `glob.glob(`, `data.get(`,
  # `argparse.ArgumentParser(`. Token yang langsung diikuti '(' atau '_' adalah
  # identifier, bukan host — hostname tidak boleh mengandung '_' dan tidak pernah
  # langsung diikuti '('. Case-insensitive: `_host_of` menurunkan huruf, source
  # Python/CamelCase tidak. Hanya dilewati kalau SEMUA kemunculan berbentuk
  # identifier DAN tidak ada kemunculan dalam bentuk URL/host.
  _total_i=$(printf '%s' "$SCAN" | grep -oiF "$h" 2>/dev/null | wc -l)
  _call=$(printf '%s' "$SCAN" | grep -oiE "${h//./\\.}[(_]" 2>/dev/null | wc -l)
  if [ "${_call:-0}" -gt 0 ] && [ "${_call:-0}" -ge "${_total_i:-0}" ]; then
    if ! printf '%s' "$SCAN" | grep -qE "://${h//./\\.}|[[:space:]\"'\`]${h//./\\.}([[:space:]/:\"'\`]|$)" 2>/dev/null; then
      continue
    fi
  fi
  # Template string: `https://{host}{path}`, `https://{base_url}/x`, `${VAR}`.
  # `{`/`}` bukan karakter sah pada hostname (RFC 1123: huruf, angka, '-', '.').
  # Token yang mengandung kurung kurawal adalah placeholder, bukan host nyata —
  # tidak mungkin jadi target, jadi tidak perlu di-resolve terhadap scope.
  case "$h" in
    *'{'*|*'}'*) continue ;;
  esac
  # Path file lokal: token muncul di dalam path absolut (/tmp/tmp.X/...) atau relatif
  if printf '%s' "$SCAN" | grep -qiE "(/[^[:space:]|;]*${h//./\\.}[^[:space:]|;]*|[^[:space:]|;]*${h//./\\.}/)" 2>/dev/null; then
    # hanya lewati kalau TIDAK muncul sebagai host di URL (case-insensitive: path bisa beda huruf)
    if ! printf '%s' "$SCAN" | grep -qiE "://${h//./\\.}|[[:space:]]${h//./\\.}([[:space:]/:]|$)" 2>/dev/null; then
      continue
    fi
  fi
  case "$h" in
    127.*|localhost|::1|\[::1\])
      [ "$_loopback_ok" -eq 1 ] && continue || _deny "loopback ($h) tapi 'loopback: true' gak diset di scope" ;;
    0.0.0.0)
      # 0.0.0.0 sering muncul sebagai literal bind/argumen, bukan target.
      # Hanya blokir kalau memang dipakai sebagai URL/host eksplisit.
      if printf '%s' "$SCAN" | grep -qE "://0\.0\.0\.0|(^|[[:space:]])0\.0\.0\.0(:[0-9]+)?([[:space:]]|$)"; then
        [ "$_loopback_ok" -eq 1 ] && continue || _deny "loopback (0.0.0.0) tapi 'loopback: true' gak diset di scope"
      fi
      continue ;;
  esac
  allow_tool "$h" && continue
  [ -n "$_oos" ] && match_list "$h" $_oos && _deny "host '$h' eksplisit OUT-OF-SCOPE"
  match_list "$h" $_ins && continue
  # Host yang DIKONSUMSI target (API backend / bucket / CDN) — diizinkan, bukan scope hunt.
  [ -n "$_cons" ] && match_list "$h" $_cons && continue
  _deny "host '$h' GAK ada di scope aktif. Tambahin ke in_scope atau jangan test host itu."
done

_allow "semua target in-scope (${#raws[@]} token)"
