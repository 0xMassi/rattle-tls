#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
client=${1:-../../client/src/sha512.rs}
plain() {
  perl -0pe '
    s/^#\[cfg\(test\)\].*//ms;
    s/^#!\[targets\(.*?\)\]\n\n//;
    s/^[ \t]*#\[(total|derive\(Drop\))\]\n//mg;
    s/^[ \t]*(ghost|requires|ensures)\b.*\}( \},|,)?\n//mg;
    s/\n[ \t]*\{\n/ {\n/g;
    s/\s+\z/\n/;
  ' "$1"
}
diff <(plain src/lib.rt) <(plain "$client") && echo "the proved code is the client's code"
