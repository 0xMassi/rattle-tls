#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
webclaw=${1:?usage: hard.sh WEBCLAW OUT_FOLDER [urls]}
out=${2:?usage: hard.sh WEBCLAW OUT_FOLDER [urls]}
urls=${3:-$here/hard.txt}
mkdir -p "$out"
out=$(cd "$out" && pwd)

agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
headers=(
  "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
  "Accept-Language: en-US,en;q=0.9"
  "Upgrade-Insecure-Requests: 1"
  "Sec-Fetch-Site: none"
  "Sec-Fetch-Mode: navigate"
  "Sec-Fetch-User: ?1"
  "Sec-Fetch-Dest: document"
)

if [ -n "${CLIENT:-}" ]; then cp "$CLIENT" "$out/client"; else
  rustc --edition 2024 -O "$here/../client/src/main.rs" -o "$out/client"
fi

dress=(-A "$agent")
for header in "${headers[@]}"; do dress+=(-H "$header"); done

ask() {
  local who=$1 url=$2 body=$3
  case $who in
    curl) curl -sL -b "" --http2 --max-time 30 -A webclaw-rattle-baseline -o "$body" -w '%{http_code}' "$url" ;;
    curl-dressed) curl -sL -b "" --http2 --max-time 30 "${dress[@]}" -o "$body" -w '%{http_code}' "$url" ;;
    ours) "$out/client" "$url" "$body" 2> "$body.error" | tail -1 | sed 's/.*,//' ;;
    reference) "$REFERENCE" -sL -b "" --max-time 30 -o "$body" -w '%{http_code}' "$url" ;;
    webclaw) timeout 40 "$webclaw" "$url" --raw-html > "$body" 2> "$body.error" && echo ok || echo failed ;;
  esac
}

echo "url,round,client,code,bytes,title" > "$out/hard.csv"
site() {
  local url=$1 round who body code
  for round in 1 2; do
    order=(curl curl-dressed ours ${REFERENCE:+reference} webclaw)
    [ "$round" = 1 ] || order=(webclaw ${REFERENCE:+reference} ours curl-dressed curl)
    for who in "${order[@]}"; do
      body="$out/$(sed 's|https://||; s|[^a-z0-9]|_|g' <<< "$url").$round.$who"
      : > "$body"
      code=$(ask "$who" "$url" "$body" < /dev/null || true)
      python3 - "$url" "$round" "$who" "$code" "$body" "$out/hard.csv" <<'PY'
import csv, re, sys
url, round_, who, code, body, out = sys.argv[1:]
text = open(body, "rb").read().decode(errors="replace")
found = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
title = " ".join(found.group(1).split())[:80] if found else ""
row = [url, round_, who, code.strip(), len(text.encode()), title]
csv.writer(open(out, "a"), lineterminator="\n").writerow(row)
print(*row, sep=" | ", flush=True)
PY
      sleep 3
    done
  done
}

while read -r url; do
  site "$url" &
done < "$urls"
wait
