#!/usr/bin/env bash
# extract_hosts_from_script.sh — tarik kandidat host dari isi file script.
#
# Dipakai scope-guard.sh saat memindai `python3 x.py` / `node y.js` / `bash z.sh`.
# Tujuannya menutup bypass "URL disembunyikan di dalam file", TANPA menghasilkan
# false positive dari identifier source code (`exc.code`, `ap.add_argument(`,
# `argparse.ArgumentParser(`) atau nama file ("attacker.html", "frame_result.png")
# yang berbentuk domain bagi regex host.
#
# Aturan:
#   .sh            -> URL, IP, dan semua token host (shell tak punya akses properti)
#   .py/.js/.ts/…  -> URL, IP, dan string ber-kutip yang berbentuk hostname
#                     (`obj.attr` tidak pernah ber-kutip, jadi aman)
#   Semua          -> string ber-kutip yang TLD-nya ekstensi file umum dibuang
#                     ("attacker.html", "out.json"), karena itu nama file.
#
# Pemakaian: extract_hosts_from_script.sh <file>
# Output  : satu kandidat per baris
set -uo pipefail

f="${1:-}"
[ -n "$f" ] && [ -f "$f" ] && [ -r "$f" ] || exit 0

sz=$(wc -c <"$f" 2>/dev/null || echo 0)
[ "${sz:-0}" -le 2000000 ] || exit 0

# Ekstensi file yang sering muncul sebagai nama file di source. TLD nyata yang
# kebetulan sama (.sh, .zip, .app, .dev, .mov) TIDAK dimasukkan ke sini supaya
# host seperti evil.zip tetap tertangkap.
FILE_EXT_QUOTED='\.(html|htm|json|json5|txt|md|yaml|yml|xml|csv|tsv|log|png|jpg|jpeg|gif|svg|css|scss|map|ico|woff2?|ttf|eot|pdf|wasm|avif|webp|py|js|mjs|cjs|ts|tsx|jsx|go|mod|sum|lock|toml|cfg|ini|conf|db|sqlite|jar|apk|pem|key|whl|gz|tar|zip|bak|old|orig|save|swp|sql|php|phtml|asp|aspx|jsp|sample|example)$'

# URL absolut dan IP literal: selalu relevan.
grep -oEi '(https?|wss?|ftp)://[^ /"'"'"'`]+|([0-9]{1,3}\.){3}[0-9]{1,3}' "$f" 2>/dev/null || true

case "$f" in
  *.sh)
    # Shell: token host di mana pun (tidak ada sintaks akses properti).
    grep -oEi '([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}' "$f" 2>/dev/null \
      | grep -vEi "$FILE_EXT_QUOTED" || true
    ;;
  *)
    # Kode: hanya hostname yang berada di dalam string literal, dan bukan nama file.
    grep -oEi '["'"'"'`]([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}["'"'"'`]' "$f" 2>/dev/null \
      | tr -d '"'"'"'`' \
      | grep -vEi "$FILE_EXT_QUOTED" || true
    ;;
esac
