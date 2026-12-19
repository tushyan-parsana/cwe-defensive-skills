#!/usr/bin/env bash
# oast.sh — kelola sesi interactsh untuk bukti blind (SSRF/RCE/XXE/blind XSS).
# Semua callback disimpan ke file, bukan ke konteks.
#
# Pakai:
#   oast.sh start [nama-sesi]   -> cetak domain payload
#   oast.sh domain [nama-sesi]  -> cetak domain lagi (untuk payload)
#   oast.sh poll [nama-sesi]    -> tampilkan interaksi baru
#   oast.sh stop [nama-sesi]
#   oast.sh status
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE="$ROOT/logs/oast"
SESSION="${2:-default}"
DIR="$BASE/$SESSION"

command -v interactsh-client >/dev/null 2>&1 || {
  echo "ERROR: interactsh-client tidak ada. Install: go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest" >&2
  exit 2
}

case "${1:-}" in
  start)
    mkdir -p "$DIR"
    if [ -f "$DIR/pid" ] && kill -0 "$(cat "$DIR/pid")" 2>/dev/null; then
      echo "sesi '$SESSION' sudah jalan (pid $(cat "$DIR/pid"))" >&2; "$0" domain "$SESSION"; exit 0
    fi
    nohup interactsh-client -json -o "$DIR/interactions.jsonl" -psf "$DIR/payloads.txt" \
      >"$DIR/client.log" 2>&1 &
    echo $! >"$DIR/pid"
    for _ in $(seq 1 30); do
      [ -s "$DIR/payloads.txt" ] && break
      sleep 0.5
    done
    if [ -s "$DIR/payloads.txt" ]; then
      echo "sesi '$SESSION' aktif" >&2
      head -1 "$DIR/payloads.txt"
    else
      echo "GAGAL start (cek $DIR/client.log)" >&2; exit 2
    fi
    ;;
  domain)
    [ -s "$DIR/payloads.txt" ] && head -1 "$DIR/payloads.txt" || { echo "sesi '$SESSION' belum ada" >&2; exit 2; }
    ;;
  poll)
    [ -f "$DIR/interactions.jsonl" ] || { echo "belum ada interaksi" >&2; exit 0; }
    if [ -s "$DIR/interactions.jsonl" ]; then
      tail -n "${3:-20}" "$DIR/interactions.jsonl" | jq -c '{proto:.protocol,remote:.remote_address,full:.full_id,time:.timestamp}' 2>/dev/null \
        || tail -n "${3:-20}" "$DIR/interactions.jsonl"
    else
      echo "belum ada interaksi"
    fi
    ;;
  stop)
    if [ -f "$DIR/pid" ]; then kill "$(cat "$DIR/pid")" 2>/dev/null; rm -f "$DIR/pid"; echo "sesi '$SESSION' dihentikan"; else echo "tidak ada pid"; fi
    ;;
  status)
    for d in "$BASE"/*/; do
      [ -d "$d" ] || continue
      n=$(basename "$d"); p=$(cat "$d/pid" 2>/dev/null)
      if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then st=aktif; else st=mati; fi
      printf '%-12s %-6s %s interaksi\n' "$n" "$st" "$(wc -l <"$d/interactions.jsonl" 2>/dev/null || echo 0)"
    done
    ;;
  *)
    sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
