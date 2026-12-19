#!/usr/bin/env bash
set -euo pipefail
client=$(realpath "$(dirname "$0")")
work=$(realpath -m "${1:?usage: unit.sh WORK_FOLDER}")
rattle_home=${RATTLE_HOME:-$HOME/rattle/rattle}
compiler=${RATTLE:-$rattle_home/build/rattle}
mkdir -p "$work"
cd "$rattle_home"
source bootstrap/steps.sh

run() {
  "$compiler" "$1" --library-crates core,os,access,heap,global,alloc,std --crate-name "$2" --output "$work/$2.$1" "${@:3}"
}

below=()
objects=()
add() {
  local crate=$1 root=$2 options=$3 dependency used=()
  shift 3
  for dependency; do
    used+=(--interface "$work/$dependency.interface" --codegen-interface "$work/$dependency.codegen-interface")
  done
  for step in interface codegen-interface bodies; do
    run "$step" "$crate" $options ${used[@]+"${used[@]}"} "$root"
  done
  run object "$crate" -O3 "$work/$crate.bodies" ${below[@]+"${below[@]}"}
  below+=("$work/$crate.bodies")
  objects+=("$work/$crate.object")
}

for crate in $(crates library/std); do
  names=()
  for dependency in $(dependencies "$crate"); do
    [ "$dependency" = "$crate" ] || names+=("$(name "$dependency")")
  done
  add "$(name "$crate")" "$(root "$crate")" "" ${names[@]+"${names[@]}"}
done
add client "$client/src/main.rs" --tests core std
add harness "$client/harness.rt" "" core std client
"$compiler" link --library-crates core,os,access,heap,global,alloc,std --crate-name harness \
  --output "$work/harness" --unproved "${objects[@]}"
chmod +x "$work/harness"

cd "$work"
wanted=$(grep -rh '#\[should_panic\]' "$client/src" | wc -l)
passed=0
panicked=0
total=0
while read -r id name; do
  total=$((total + 1))
  status=0
  ./harness "$id" > "$id.out" 2> "$id.err" < /dev/null || status=$?
  case $status in
    50) passed=$((passed + 1)) ;;
    *) panicked=$((panicked + 1)); echo "$name ended with $status: $(tr '\n' ' ' < "$id.err")" ;;
  esac
done < <(./harness)
echo "$total tests: $passed returned, $panicked did not, $wanted should panic"
[ "$total" -gt 0 ] && [ "$panicked" = "$wanted" ]
