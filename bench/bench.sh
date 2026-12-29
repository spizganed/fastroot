#!/bin/bash
# sidepod against proot: runs the tasks of tasks.sh in a Linux system of a mtty debug app, through adb run-as.
# Run it on a machine with adb to the phone (the mtty Linux system of the phone works too).
# The unattended comparison, with the software and compat checks: night.sh.
#
#   bash bench.sh setup                      install the tools and sources in the guest (network, once)
#   bash bench.sh [options] [task...]        run the tasks (default: all) and print a Markdown table
#     -n N        runs of each task in each mode (default 3); the table shows the median
#     -m MODES    proot,sidepod (default) or one of them
#     -a APP      the app id (default com.spizganed.mtty.dev)
#     -d DISTRO   the Linux system (default ubuntu)
#     -b DIR      a build to test (sidepod-launch and libsidepod.so of `make`) in place of the one in the app
#
# Each run appends "task<TAB>mode<TAB>ms" to results/<date>.tsv, so a stopped run keeps its numbers.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
APP=com.spizganed.mtty.dev DISTRO=ubuntu N=3 MODES=proot,sidepod BUILD=
while getopts n:m:a:d:b: o; do case $o in
  n) N=$OPTARG ;; m) MODES=$OPTARG ;; a) APP=$OPTARG ;; d) DISTRO=$OPTARG ;; b) BUILD=$OPTARG ;; *) exit 2 ;;
esac; done
shift $((OPTIND - 1))

NLD=$(dirname "$(adb shell pm path "$APP" | head -1 | cut -d: -f2 | tr -d '\r')")/lib/arm64
put() { adb shell "run-as $APP sh -c 'mkdir -p \$(dirname $2) && cat > $2'" < "$1"; }
# The programs of both engines, in a folder of the app: its own sidepod, or the build of -b, and the proot of Termux.
LIB=/data/data/$APP/files/nb/lib
adb shell "run-as $APP sh -c 'mkdir -p files/nb/lib && rm -f files/nb/lib/libfastroot*.so files/nb/lib/libsidepod*.so; cp $NLD/libsidepod*.so files/nb/lib/ 2>/dev/null || cp $NLD/libfastroot*.so files/nb/lib/'"
if [ -n "$BUILD" ]; then
  put "$BUILD/sidepod-launch" files/nb/lib/libsidepod-launch.so
  put "$BUILD/libsidepod.so" files/nb/lib/libsidepod.so
fi
case $MODES in *proot*) P=$(bash "$HERE/get-proot.sh"); for f in "$P"/lib*; do put "$f" "files/nb/lib/${f##*/}"; done ;; esac
adb shell "run-as $APP sh -c 'chmod 755 files/nb/lib/*'"
put "$HERE/run-in.sh" cache/run-in.sh
put "$HERE/setup.sh" "files/$DISTRO/root/pod-bench/setup.sh"
put "$HERE/tasks.sh" "files/$DISTRO/root/pod-bench/tasks.sh"
guest() { local mode=$1; shift; adb shell "run-as $APP sh cache/run-in.sh $mode $DISTRO $LIB '$*'" | tr -d '\r'; }

if [ "${1:-}" = setup ]; then guest sidepod bash /root/pod-bench/setup.sh all; exit; fi

[ $# -gt 0 ] || set -- $(guest sidepod bash /root/pod-bench/tasks.sh list)
mkdir -p "$HERE/results"
OUT=$HERE/results/$(date +%Y-%m-%d-%H%M).tsv
# The conditions of the run, next to the numbers: a video or a build in the background changes them.
{ date; echo "front: $(adb shell dumpsys activity activities | grep -m1 topResumedActivity | tr -d '\r')"
  adb shell cat /proc/meminfo | head -3 | tr -d '\r'; adb shell dumpsys battery | grep -E 'level|temperature|status' | tr -d '\r'
  echo "sidepod: $(git -C "$HERE" log -1 --format=%h 2>/dev/null)"; } > "${OUT%.tsv}.conditions" 2>/dev/null || true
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
      ms=$(guest "$mode" bash /root/pod-bench/tasks.sh "$task" 2>>"$OUT.err" | tail -1 || true)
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
