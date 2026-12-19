#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
client=${1:?usage: profiles.sh CLIENT OUT_FOLDER [urls]}
out=${2:?usage: profiles.sh CLIENT OUT_FOLDER [urls]}
urls=${3:-$here/hard.txt}
mkdir -p "$out"
out=$(cd "$out" && pwd)
echo "url,round,profile,code,bytes,title" > "$out/profiles.csv"

site() {
  local url=$1 round profile body code
  for round in 1 2; do
    order=(chrome safari)
    [ "$round" = 1 ] || order=(safari chrome)
    for profile in "${order[@]}"; do
      body="$out/$(sed 's|https://||; s|[^a-z0-9]|_|g' <<< "$url").$round.$profile"
      : > "$body"
      flag=()
      [ "$profile" = chrome ] || flag=(--safari)
      code=$("$client" ${flag[@]+"${flag[@]}"} "$url" "$body" 2> "$body.error" < /dev/null | tail -1 | sed 's/.*,//' || true)
      python3 - "$url" "$round" "$profile" "$code" "$body" "$out/profiles.csv" <<'PY'
import csv, re, sys
url, round_, who, code, body, out = sys.argv[1:]
text = open(body, "rb").read().decode(errors="replace")
found = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
title = " ".join(found.group(1).split())[:80] if found else ""
csv.writer(open(out, "a"), lineterminator="\n").writerow([url, round_, who, code.strip(), len(text.encode()), title])
PY
      sleep 3
    done
  done
}

while read -r url; do
  site "$url" &
done < "$urls"
wait
