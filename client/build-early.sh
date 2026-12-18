#!/usr/bin/env bash
set -euo pipefail
output=$(realpath -m "${1:?usage: build-early.sh OUTPUT ROOT}")
root=$(realpath "$2")
home=${RATTLE_HOME:-$HOME/rattle/rattle}
compiler=${RATTLE:-$home/build/stage1/bootstrap}
built=${BUILT:-$home/build/stage2}
work=$(mktemp -d)
step() {
  "$compiler" "$1" --library-crates core,os,access,heap,global,alloc,std --crate-name client --output "$2" "${@:3}"
}
cd "$home"
step object "$work/client.object" --interface "$built/core.interface" --codegen-interface "$built/core.codegen-interface" \
  --interface "$built/std.interface" --codegen-interface "$built/std.codegen-interface" --baseline "$root"
step link "$output" --unproved "$built"/{core,os,access,heap,global,alloc,std}.object "$work/client.object"
chmod +x "$output"
