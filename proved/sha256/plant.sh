#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
code=src/lib.rt
kept=$(mktemp)
cp "$code" "$kept"
trap 'cp "$kept" "$code"' EXIT
missed=0

plant() {
  cp "$kept" "$code"
  if [ "$(grep -cF -- "$1" "$code")" != 1 ]; then
    echo "NOT PLANTED: $1"
    missed=$((missed + 1))
    return
  fi
  FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$code"
  if bazel run //sha256:sha256.dev > plant.log 2>&1; then
    echo "MISSED: $1 -> $2"
    missed=$((missed + 1))
  else
    echo "caught: $1 -> $2 | $(grep -E '^    goal|^error' plant.log | head -2 | cut -c1-90 | tr '\n' '|')"
  fi
}

plant '0x428a2f98' '0x428a2f99'
plant '0x5be0cd19' '0x5be0cd18'
plant 'far.rotate_right(7)' 'far.rotate_right(8)'
plant '(near >> 10)' '(near >> 11)'
plant 'w[t - 7]' 'w[t - 6]'
plant 'w[t - 16]' 'w[t - 17]'
plant 'e.rotate_right(25)' 'e.rotate_right(26)'
plant '(!e & g)' '(e & g)'
plant '(b & c)' '(b | c)'
plant 'd.wrapping_add(temp1)' 'c.wrapping_add(temp1)'
plant 'state[7].wrapping_add(h)' 'state[7].wrapping_add(g)'
plant 'self.push(0x80)' 'self.push(0x81)'
plant 'self.filled != 56' 'self.filled != 55'
plant 'self.length * 8' 'self.length * 4'
plant 'self.length += data.len() as u64' 'self.length += 1'
plant 'self.filled == 64' 'self.filled == 63'
plant 'self.state[i / 4].to_be_bytes()' 'self.state[i / 4].to_le_bytes()'

cp "$kept" "$code"
if bazel run //sha256:sha256.dev > plant.log 2>&1; then echo "unchanged code: accepted"; else echo "unchanged code: REFUSED"; missed=$((missed + 1)); fi
rm -f plant.log
echo "$missed missed"
[ "$missed" = 0 ]
