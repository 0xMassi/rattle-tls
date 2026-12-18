#!/usr/bin/env bash
set -euo pipefail
client=$1
label=$2
out=$3
urls=${4:-urls.txt}
runs=${RUNS:-10}
body=$(mktemp)
homes=$(mktemp -d)
trap 'rm -rf "$body" "$homes"' EXIT

with_curl() {
  local format="%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{http_code}\n"
  curl -s -o "$body" --http1.1 --tlsv1.3 --max-time 20 -A "webclaw-rattle-baseline" -H "Connection: close" -w "$format" "$@" \
    | awk '{printf "%.2f,%.2f,%.2f,0,%.2f,%.2f,%s", $1*1000, ($2-$1)*1000, ($3-$2)*1000, ($4-$3)*1000, $5*1000, $6}'
}

with_client() {
  local line
  mkdir -p "$2"
  line=$(HOME=$2 "$client" "$1" "$body" 2>>"$out.errors") || true
  printf '%s' "${line#"$1",}"
}

echo "url,run,client,dns_ms,connect_ms,tls_ms,revocation_ms,ttfb_ms,total_ms,http_code,bytes" > "$out"
: > "$out.errors"
while read -r url; do
  [ -z "$url" ] && continue
  for run in $(seq 1 "$runs"); do
    for who in curl curl-unchecked "$label" "$label-cold"; do
      : > "$body"
      case $who in
        curl) row=$(with_curl "$url" || true) ;;
        curl-unchecked) row=$(with_curl -k "$url" || true) ;;
        *-cold) row=$(with_client "$url" "$(mktemp -d "$homes/cold.XXXXXX")") ;;
        *) row=$(with_client "$url" "$homes/kept") ;;
      esac
      echo "$url,$run,$who,$row,$(wc -c < "$body")" >> "$out"
    done
  done
done < "$urls"

python3 - "$out" <<'PY'
import csv, sys, statistics as s
rows = list(csv.DictReader(open(sys.argv[1])))
cols = ["dns_ms", "connect_ms", "tls_ms", "revocation_ms", "ttfb_ms", "total_ms"]
print(f"{'median ms':30} {'client':16}" + "".join(f"{c[:-3][:8]:>9}" for c in cols) + "  ok/runs  codes  bytes")
for url, who in dict.fromkeys((r["url"], r["client"]) for r in rows):
    mine = [r for r in rows if (r["url"], r["client"]) == (url, who)]
    good = [r for r in mine if r["http_code"] != "000"]
    cells = "".join(f"{s.median(float(r[c]) for r in good):9.1f}" for c in cols) if good else " " * 54
    codes = "/".join(sorted({r["http_code"] for r in mine}))
    sizes = sorted({int(r["bytes"]) for r in good})
    size = f"{sizes[0]}" if len(sizes) == 1 else f"{sizes[0]}-{sizes[-1]}" if sizes else "-"
    print(f"{url[8:38]:30} {who:16}{cells}  {len(good)}/{len(mine)}  {codes}  {size}")
PY
