#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
client=${1:-../../client/src}
plain() {
  perl -0pe '
    s/^#\[cfg\(test\)\].*//ms;
    s/^#!\[targets\(.*?\)\]\n\n//;
    s/^[ \t]*#\[(total|never_panics|derive\(Drop\))\]\n//mg;
    s/^[ \t]*(ghost|requires|ensures)\b.*\}( \},|,)?\n//mg;
    s/\n[ \t]*\{\n/ {\n/g;
    s/\s+\z/\n/;
  ' "$1"
}
for m in hash hmac hkdf; do
  diff -u <(plain "src/$m.rt") <(plain "$client/$m.rs")
done
echo "the proved code is the client's code"
