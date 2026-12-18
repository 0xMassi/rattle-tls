#!/usr/bin/env bash
set -euo pipefail
output=$(realpath -m "${1:?usage: build.sh OUTPUT [OPTION..]}")
client=$(realpath "$(dirname "$0")")
rattle_home=${RATTLE_HOME:-$HOME/rattle/rattle}
compiler=${RATTLE:-$rattle_home/build/rattle}
cd "$rattle_home"

source bootstrap/steps.sh
crates_below=()
for crate in $(crates library/std); do
  entry=$(name "$crate")=$(root "$crate")
  for dependency in $(dependencies "$crate"); do
    [ "$dependency" = "$crate" ] || entry+=,$(name "$dependency")
  done
  crates_below+=("$entry")
done

${RUN_UNDER:-} "$compiler" build --unproved --crate-name client --output "$output" \
  --library-crates core,os,access,heap,global,alloc,std "${@:2}" \
  "${crates_below[@]}" "client=$client/src/main.rs,core,std"
