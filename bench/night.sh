#!/bin/bash
# proot against sidepod, unattended: a pre-check, software, compat.sh and the timed tasks, in two new Linux systems
# of a debug app. It runs on the phone, detached, with the screen off. Run this on a machine with adb to the phone.
#   bash night.sh              start, or go on where a stopped run ended
#   bash night.sh check        the pre-check only
#   bash night.sh dry          seconds: the pre-check and one tiny task for each engine
#   bash night.sh status       the last lines of the log
#   bash night.sh fetch        copy the results to results/night/ and write report.md
#   bash night.sh stop         stop the run; `bash night.sh` goes on
#   bash night.sh clean        delete the run: its results and systems on the phone
# Settings: HOURS=6 ROUNDS=4 TASK_LIMIT=900 (seconds) APP=<debug app id> BUILD=<folder with sidepod-launch and libsidepod.so>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
NAME=sidepod
APP=${APP:-com.spizganed.mtty.dev}
HOURS=${HOURS:-6} ROUNDS=${ROUNDS:-4} TASK_LIMIT=${TASK_LIMIT:-900}
BUILD=${BUILD:-$HERE/..}
CACHE=${BENCH_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sidepod-bench}
ROOTFS=ubuntu-base-26.04.1-base-arm64.tar.gz ROOTFS_SHA=5a1906794ced63a71a8119c3f211ef5f0bbe0a243001b4bbd41fdf80c5b219fd
CMD=${1:-start}
D=/data/local/tmp/$NAME-night
case $CMD in dry|check) D=/data/local/tmp/$NAME-dry ;; esac   # a folder of its own: a run keeps its builds
OUT=$HERE/results/night

running() { adb shell "[ -f $D/pid ] && grep -qs night-phone /proc/\$(cat $D/pid)/cmdline && echo yes" | grep -q yes; }
sweep() { adb shell "run-as $APP sh -c 'ls -l /proc/[0-9]*/exe 2>/dev/null | grep /files/nb/lib/ | grep -o \"/proc/[0-9]*/exe\" | while IFS=/ read -r _ _ p _; do kill -9 \$p; done; true'"; }
stop() { running && adb shell "kill -- -\$(cat $D/pid)" || true; sweep; adb shell "rm -f $D/pid $D/running"; }

# Downloads, checks and copies to the phone what the run needs. A run that exists keeps its builds and scripts.
prepare() {
  adb shell "run-as $APP true" || { echo "no debug app $APP on the phone (adb run-as)"; exit 1; }
  if adb shell "[ -f $D/conf ] && echo old" | grep -q old; then
    echo "going on with the run of $(adb shell "grep ^COMMIT= $D/conf" | tr -d '\r'). For a new run: night.sh clean"
    adb shell "sed -i 's/^HOURS=.*/HOURS=$HOURS/; s/^ROUNDS=.*/ROUNDS=$ROUNDS/; s/^TASK_LIMIT=.*/TASK_LIMIT=$TASK_LIMIT/' $D/conf"
    return
  fi
  for f in sidepod-launch libsidepod.so; do [ -f "$BUILD/$f" ] || { echo "no $BUILD/$f: run make first (BUILD=<folder>)"; exit 1; }; done
  local P S
  P=$(bash "$HERE/get-proot.sh")
  mkdir -p "$CACHE"
  [ -f "$CACHE/$ROOTFS" ] || { curl -fsSL -o "$CACHE/$ROOTFS.part" "https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/$ROOTFS" && mv "$CACHE/$ROOTFS.part" "$CACHE/$ROOTFS"; }
  echo "$ROOTFS_SHA  $CACHE/$ROOTFS" | sha256sum -c --quiet
  # An app cannot make a hard link, so the tar of Android cannot unpack one. The tarball gets the list of them
  # (var/lib/nb-links) and each engine makes them itself, with its own hard link emulation, as in a real system.
  # One of them, env, starts every command: it is a copy.
  python3 -I - "$CACHE/$ROOTFS" "$CACHE/nolinks-$ROOTFS" <<'PY'
import io, os, sys, tarfile
with tarfile.open(sys.argv[1]) as a, tarfile.open(sys.argv[2] + '.part', 'w:gz', compresslevel=1) as b:
    links = []
    for m in a:
        if m.islnk() and os.path.basename(m.name) != 'env':
            links.append(f'{m.name} {m.linkname}\n')
            continue
        data = a.extractfile(m) if m.isreg() or m.islnk() else None
        if m.islnk():
            m.type, m.size, m.linkname = tarfile.REGTYPE, a.getmember(m.linkname).size, ''
        b.addfile(m, data)
    text = ''.join(links).encode()
    info = tarfile.TarInfo('var/lib/nb-links')
    info.size = len(text)
    b.addfile(info, io.BytesIO(text))
os.rename(sys.argv[2] + '.part', sys.argv[2])
PY
  S=$(mktemp -d)
  mkdir "$S/lib"
  cp "$P"/lib* "$S/lib/"
  cp "$BUILD/libsidepod.so" "$S/lib/lib$NAME.so"
  cp "$BUILD/sidepod-launch" "$S/lib/lib$NAME-launch.so"
  cp "$HERE"/{night-phone.sh,run-in.sh,setup.sh,tasks.sh,sysv-test.py,guard-test.py} "$HERE/../compat.sh" "$S/"
  cp "$CACHE/nolinks-$ROOTFS" "$S/rootfs.tar.gz"
  local commit; commit=$(git -C "$HERE" log -1 --format=%h 2>/dev/null || echo unknown)
  [ -z "$(git -C "$HERE" status --porcelain -- .. ':!.' 2>/dev/null)" ] || commit="$commit with uncommitted changes"
  printf 'NAME=%s\nAPP=%s\nROUNDS=%s\nHOURS=%s\nTASK_LIMIT=%s\nCOMMIT="%s"\nPROOT_VER=%s\n' \
    "$NAME" "$APP" "$ROUNDS" "$HOURS" "$TASK_LIMIT" "$commit" "${P##*proot-}" > "$S/conf"
  adb shell "mkdir -p $D"
  adb push "$S/." "$D/" >/dev/null
  rm -rf "$S"   # the folder that mktemp made above
}

case $CMD in
  start)
    running && { echo "already running: night.sh status"; exit; }
    prepare
    adb shell "cd $D && setsid nohup sh night-phone.sh run >> log 2>&1 </dev/null &"
    sleep 20
    adb shell "cat $D/precheck.txt | tail -40; echo; tail -3 $D/log"
    running && echo "RUNNING. Turn the screen off. Results in the morning: bash bench/night.sh fetch" || { echo "NOT RUNNING: bash bench/night.sh status"; exit 1; } ;;
  dry|check) adb shell "rm -rf $D"; prepare; adb shell "sh $D/night-phone.sh $CMD"; adb shell "rm -rf $D" ;;   # the folder for dry runs, made above
  status)
    running && echo running || echo "not running"
    adb shell "tail -15 $D/log; echo; wc -l < $D/results.tsv; cat $D/finished 2>/dev/null" ;;
  fetch)
    mkdir -p "$OUT"
    for f in $(adb shell "cd $D && ls results.tsv precheck.txt log compat-*.txt src-*.txt gaps conf 2>/dev/null" | tr -d '\r'); do adb pull "$D/$f" "$OUT/$f" >/dev/null; done
    python3 -I "$HERE/report.py" "$OUT" "$HERE/../compat.sh" > "$OUT/report.md"
    echo "$OUT/report.md"
    running && echo "NOTE: the run is still going" || true ;;
  stop) stop ;;
  clean)
    stop
    echo "deletes $D on the phone, and files/nb, files/nb-proot, files/nb-$NAME of $APP (the two test systems)"
    adb shell "rm -rf $D; run-as $APP rm -rf files/nb files/nb-proot files/nb-$NAME" ;;
  *) echo "usage: night.sh [start|check|dry|status|fetch|stop|clean]" >&2; exit 2 ;;
esac
