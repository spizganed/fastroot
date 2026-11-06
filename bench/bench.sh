#!/bin/bash
# fastroot against proot: runs the tasks of tasks.sh in a Linux system of a MeowTTY debug app, through adb run-as.
# Run it on a machine with adb to the phone (the MeowTTY Linux system of the phone works too).
#
#   bash bench.sh setup                      install the tools and sources in the guest (network, once)
#   bash bench.sh [options] [task...]        run the tasks (default: all) and print a Markdown table
#     -n N        runs of each task in each mode (default 3); the table shows the median
#     -m MODES    proot,fastroot (default) or one of them
#     -a APP      the app id (default com.spizganed.meowtty.dev)
#     -d DISTRO   the Linux system (default ubuntu)
#     -s FILE     a new build of libfastroot.so to test in place of the one in the app (setup uses it too)
#
# Each run appends "task<TAB>mode<TAB>ms" to results/<date>.tsv, so a stopped run keeps its numbers.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
APP=com.spizganed.meowtty.dev DISTRO=ubuntu N=3 MODES=proot,fastroot TEST_SHIM=
while getopts n:m:a:d:s: o; do case $o in
  n) N=$OPTARG ;; m) MODES=$OPTARG ;; a) APP=$OPTARG ;; d) DISTRO=$OPTARG ;; s) TEST_SHIM=$OPTARG ;; *) exit 2 ;;
esac; done
shift $((OPTIND - 1))

NLD=$(dirname "$(adb shell pm path "$APP" | head -1 | cut -d: -f2 | tr -d '\r')")/lib/arm64
put() { adb shell "run-as $APP sh -c 'mkdir -p \$(dirname $2) && cat > $2'" < "$1"; }
put "$HERE/run-in.sh" cache/run-in.sh
put "$HERE/setup.sh" "files/$DISTRO/root/fr-bench/setup.sh"
put "$HERE/tasks.sh" "files/$DISTRO/root/fr-bench/tasks.sh"
SHIM_ENV=
if [ -n "$TEST_SHIM" ]; then put "$TEST_SHIM" cache/libfastroot-test.so; SHIM_ENV="env SHIM=/data/data/$APP/cache/libfastroot-test.so"; fi
guest() { local mode=$1; shift; adb shell "run-as $APP $SHIM_ENV sh cache/run-in.sh $mode $DISTRO $NLD '$*'" | tr -d '\r'; }

if [ "${1:-}" = setup ]; then guest fastroot bash /root/fr-bench/setup.sh; exit; fi

[ $# -gt 0 ] || set -- $(guest fastroot bash /root/fr-bench/tasks.sh list)
mkdir -p "$HERE/results"
OUT=$HERE/results/$(date +%Y-%m-%d-%H%M).tsv
# The conditions of the run, next to the numbers: a video or a build in the background changes them.
{ date; echo "front: $(adb shell dumpsys activity activities | grep -m1 topResumedActivity | tr -d '\r')"
  adb shell cat /proc/meminfo | head -3 | tr -d '\r'; adb shell dumpsys battery | grep -E 'level|temperature|status' | tr -d '\r'
  echo "fastroot: $(git -C "$HERE" log -1 --format=%h 2>/dev/null)"; } > "${OUT%.tsv}.conditions" 2>/dev/null || true
IFS=, read -ra MODE_LIST <<< "$MODES"

median() { sort -n | awk '{ a[NR] = $1 } END { if (NR) print a[int((NR + 1) / 2)] }'; }
sec() { [ -n "$1" ] && awk -v m="$1" 'BEGIN { printf "%.1f s", m / 1000 }' || echo fail; }

printf '| Task |'; printf ' %s |' "${MODE_LIST[@]}"; [ ${#MODE_LIST[@]} = 2 ] && printf ' Speed-up |'; echo
printf '|---|'; printf -- '---:|%.0s' "${MODE_LIST[@]}"; [ ${#MODE_LIST[@]} = 2 ] && printf -- '---:|'; echo
for task in "$@"; do
  declare -A med=()
  for mode in "${MODE_LIST[@]}"; do
    times=()
    for _ in $(seq "$N"); do
      ms=$(guest "$mode" bash /root/fr-bench/tasks.sh "$task" 2>>"$OUT.err" | tail -1 || true)
      printf '%s\t%s\t%s\n' "$task" "$mode" "$ms" >> "$OUT"
      [[ $ms =~ ^[0-9]+$ ]] || break
      times+=("$ms")
    done
    med[$mode]=$( [ ${#times[@]} = "$N" ] && printf '%s\n' "${times[@]}" | median || true)
  done
  row="| $task |"
  for mode in "${MODE_LIST[@]}"; do row+=" $(sec "${med[$mode]}") |"; done
  if [ ${#MODE_LIST[@]} = 2 ]; then
    a=${med[${MODE_LIST[0]}]} b=${med[${MODE_LIST[1]}]}
    row+=" $([ -n "$a" ] && [ -n "$b" ] && awk -v a="$a" -v b="$b" 'BEGIN { printf "%.1fx", a / b }' || echo -) |"
  fi
  echo "$row"
  unset med
done
