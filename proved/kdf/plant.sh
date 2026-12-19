#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
missed=0

plant() {
  local code=$1 from=$2 to=$3
  local kept
  kept=$(mktemp)
  cp "$code" "$kept"
  if [ "$(grep -cF -- "$from" "$code")" != 1 ]; then
    echo "NOT PLANTED ($code): $from"
    cp "$kept" "$code"
    rm -f "$kept"
    missed=$((missed + 1))
    return
  fi
  FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$code"
  if bazel run //kdf:kdf.dev > plant.log 2>&1; then
    echo "MISSED ($code): $from -> $to"
    missed=$((missed + 1))
  else
    echo "caught ($code): $from -> $to | $(grep -E '^    goal|^error' plant.log | head -2 | cut -c1-90 | tr '\n' '|')"
  fi
  cp "$kept" "$code"
  rm -f "$kept"
}

plant src/hash.rt 'Hash::Sha256 => 32' 'Hash::Sha256 => 33'
plant src/hash.rt 'Hash::Sha384 => 48' 'Hash::Sha384 => 49'
plant src/hash.rt 'Hash::Sha512 => 64' 'Hash::Sha512 => 65'
plant src/hash.rt 'sha512::digest_384(data).to_vec()' 'sha512::digest_512(data).to_vec()'
plant src/hmac.rt '{ 64 } else { 128 }' '{ 64 } else { 64 }'
plant src/hmac.rt 'key.len() > width' 'key.len() >= width'
plant src/hmac.rt 'short.resize(width, 0)' 'short.resize(width, 1)'
plant src/hmac.rt 'byte ^ 0x36' 'byte ^ 0x37'
plant src/hmac.rt 'byte ^ 0x5c' 'byte ^ 0x5d'
plant src/hmac.rt 'inner.extend_from_slice(data)' 'outer.extend_from_slice(data)'
plant src/hmac.rt 'outer.extend_from_slice(&hash.digest(&inner))' 'outer.extend_from_slice(&inner)'
plant src/hkdf.rt 'hmac(hash, salt, secret)' 'hmac(hash, secret, salt)'
plant src/hkdf.rt 'count += 1' 'count += 2'
plant src/hkdf.rt 'block.extend_from_slice(info)' 'block.extend_from_slice(key)'
plant src/hkdf.rt 'block.push(count)' 'block.push(0)'
plant src/hkdf.rt 'hmac(hash, key, &block)' 'hmac(hash, &block, key)'
plant src/hkdf.rt '&block[..part.len()]' '&block[1..part.len() + 1]'

if bazel run //kdf:kdf.dev > plant.log 2>&1; then echo "unchanged code: accepted"; else echo "unchanged code: REFUSED"; missed=$((missed + 1)); fi
rm -f plant.log
echo "$missed missed"
[ "$missed" = 0 ]
