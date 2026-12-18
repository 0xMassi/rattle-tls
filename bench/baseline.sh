#!/usr/bin/env bash
set -euo pipefail
runs=${RUNS:-10}
urls=${1:-urls.txt}
out=${2:-baseline.csv}
echo "url,run,dns_ms,connect_ms,tls_ms,ttfb_ms,total_ms,http_code" > "$out"
while read -r url; do
  [ -z "$url" ] && continue
  for i in $(seq 1 "$runs"); do
    curl -s -o /dev/null --http1.1 --tlsv1.3 --max-time 20 -A "webclaw-rattle-baseline" \
      -w "%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{http_code}\n" "$url" 2>/dev/null \
    | awk -v u="$url" -v r="$i" '{printf "%s,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%s\n", u, r, $1*1000, ($2-$1)*1000, ($3-$2)*1000, ($4-$3)*1000, $5*1000, $6}' >> "$out" \
    || echo "$url,$i,,,,,,fail" >> "$out"
  done
done < "$urls"
python3 - "$out" <<'PY'
import csv, sys, statistics as s
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r["total_ms"]]
cols = ["dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms"]
print(f"{'url':55} " + " ".join(f"{c[:-3]:>8}" for c in cols) + "  (median ms)")
for u in dict.fromkeys(r["url"] for r in rows):
    rs = [r for r in rows if r["url"] == u]
    print(f"{u[:55]:55} " + " ".join(f"{s.median(float(r[c]) for r in rs):8.1f}" for c in cols) + f"  n={len(rs)} codes={sorted(set(r['http_code'] for r in rs))}")
PY
