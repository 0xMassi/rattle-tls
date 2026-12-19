#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: capture.sh OUTPUT_FOLDER [BROWSER_COMMAND..]}
mkdir -p "$out"
out=$(cd "$out" && pwd)
shift
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/authority.key" \
  -out "$work/authority" -days 2 -subj "/CN=capture authority" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key" -out "$work/request" \
  -subj /CN=localhost 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > "$work/extensions"
openssl x509 -req -in "$work/request" -CA "$work/authority" -CAkey "$work/authority.key" -days 2 \
  -extfile "$work/extensions" -out "$work/certificate" 2>/dev/null
pin=$(openssl x509 -in "$work/certificate" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)

browse() {
  local url=$1
  if [ $# -gt 1 ]; then
    SSL_CERT_FILE="$work/authority" "${@:2}" "$url" > /dev/null 2>&1 || true
  else
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --user-data-dir="$work/profile-$RANDOM" \
      --no-first-run --no-default-browser-check --disable-quic --ignore-certificate-errors-spki-list="$pin" \
      --accept-lang=en-US,en "$url" > /dev/null 2>&1 &
    local browser=$!
    sleep ${BROWSER_WAIT:-6}
    kill $browser 2>/dev/null || true
    wait $browser 2>/dev/null || true
  fi
}

run() {
  local name=$1 url=$2
  shift 2
  python3 "$here/relay.py" 18450 127.0.0.1 18444 8 > "$out/$name.wire" &
  local relay=$!
  sleep 1
  browse "$url" ${browser[@]+"${browser[@]}"}
  sleep 2
  kill $relay 2>/dev/null || true
}

browser=("$@")
serve() {
  exec python3 "$here/server.py" "$@" "$work/certificate" "$work/key"
}

serve 18444 1 > "$out/plain.http" &
run plain "https://localhost:18450/some/path?q=1"
serve 18444 1 --curve prime256v1 > "$out/retry.http" &
run retry "https://localhost:18450/some/path?q=1"
serve 18444 1 --redirect "https://localhost:18445/next?x=1" > "$out/redirect.http" &
serve 18445 1 > "$out/cookies.http" &
run redirect "https://localhost:18450/start"
serve 18444 1 --http1 --redirect "https://localhost:18445/next?x=1" > "$out/redirect1.http" &
serve 18445 1 --http1 > "$out/cookies1.http" &
run redirect1 "https://localhost:18450/start"
serve 18444 1 --redirect "/second?x=1" --redirect "/third" > "$out/again.http" &
run again "https://localhost:18450/start"
serve 18444 1 --http1 --redirect "/second?x=1" --redirect "/third" > "$out/again1.http" &
run again1 "https://localhost:18450/start"
serve 18444 2 --close --redirect "/second?x=1" > "$out/resume.http" &
run resume "https://localhost:18450/start"
serve 18444 2 --http1 --close --redirect "/second?x=1" > "$out/resume1.http" &
run resume1 "https://localhost:18450/start"
serve 18444 1 --table 65536 --redirect "/second?x=1" --redirect "/third" > "$out/table.http" &
run table "https://localhost:18450/start"
serve 18444 1 --table 0 --redirect "/second?x=1" --redirect "/third" > "$out/empty.http" &
run empty "https://localhost:18450/start"
serve 18444 1 --large 20000000 > "$out/large.http" &
run large "https://localhost:18450/large"
sleep 1
