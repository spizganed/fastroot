#!/system/bin/sh
# The phone side of night.sh. It runs as the adb shell user, detached, and needs no computer and no screen.
#   night-phone.sh run|dry|check    in the folder that night.sh filled
# It reads the settings of the phone and changes none. It kills only the processes that it started in its own folders of the app.
D=$(cd "$(dirname "$0")" && pwd)
. $D/conf   # NAME APP ROUNDS HOURS TASK_LIMIT COMMIT PROOT_VER
MODE=${1:-run}
P=nb; [ $MODE = dry ] && P=nbdry   # folders in files/ of the app: $P (programs), $P-proot and $P-$NAME (the two systems)
A=/data/data/$APP
T=$(printf '\t')
cd $D || exit 1
touch done results.tsv gaps

app() { run-as $APP sh -c "$1"; }
put() { cat "$1" | run-as $APP sh -c "mkdir -p \$(dirname $2) && cat > $2"; }
now() { date +%s; }
say() { echo "$(date '+%F %T') $*"; }
temp() { dumpsys battery | awk '$1 == "temperature:" { print $2; exit }'; }
thermal() { dumpsys thermalservice | sed -n 's/^Thermal Status: //p' | head -1; }
slept() { awk '{ s += $1 } END { print s + 0 }' gaps; }
# Every process of a run has its executable in files/$P/lib: the launcher (sidepod), the loader (proot) or proot itself.
ours() { app "ls -l /proc/[0-9]*/exe 2>/dev/null | sed -n 's|.* /proc/\\([0-9]*\\)/exe -> .*/files/$P/lib/.*|\\1|p'"; }
sweep() { l=$(ours); [ -z "$l" ] || app "kill -9 $(echo $l) 2>/dev/null; true"; }

precheck() {
  echo "== pre-check $(date '+%F %T %Z')"
  echo "phone: $(getprop ro.product.manufacturer) $(getprop ro.product.model), $(getprop ro.soc.model); Android $(getprop ro.build.version.release) ($(getprop ro.build.id))"
  echo "kernel: $(uname -r)"
  echo "$NAME: commit $COMMIT"
  [ -d lib ] && (cd lib && md5sum lib$NAME.so lib$NAME-launch.so 2>/dev/null)
  echo "proot: Termux $PROOT_VER"
  dumpsys battery | grep -E 'AC powered|USB powered|Wireless powered|level:|temperature:|status:'
  dumpsys battery | grep -qE '(AC|USB|Wireless) powered: true' || echo "WARNING: no charger"
  s=$(thermal); echo "thermal status: $s"
  grep -E 'MemTotal|MemFree|MemAvailable|SwapFree' /proc/meminfo
  df -h /data | tail -1 | awk '{ print "storage free: " $4 " of " $2 }'
  for c in /sys/devices/system/cpu/cpu[0-9]*; do echo "${c##*/} $(cat $c/cpufreq/scaling_governor 2>/dev/null) $(cat $c/cpufreq/cpuinfo_max_freq 2>/dev/null)"; done | tr '\n' ';'; echo
  app 'grep Cpus_allowed_list /proc/self/status' | sed 's/^/cores of the tests: /'
  w=$(dumpsys power 2>/dev/null | sed -n 's/^ *mWakefulness=//p' | head -1); echo "screen: $w"
  [ "$w" = Awake ] && echo "NOTE: the screen is on now. Turn it off after the start."
  locks=$(dumpsys power 2>/dev/null | grep -E 'PARTIAL_WAKE_LOCK' | awk '{ print $2 }' | tr -d "'" | tr '\n' ' ')
  echo "wake locks: ${locks:-none}"
  [ -z "$locks" ] && echo "WARNING: no wake lock. The phone can sleep and stop the tests: keep a server of mtty running."
  echo "top processes (cpu%, rss kB, name):"
  ps -A -o %CPU,RSS,NAME --sort=-%cpu | head -9 | tail -8
  echo "agent processes: claude $(ps -A -o ARGS | grep -c '[c]laude '), codex $(ps -A -o ARGS | grep -c '[c]odex '), opencode $(ps -A -o ARGS | grep -c '[o]pencode ')"
  echo "CLOSE before the night (nothing is stopped here): other chats and agents, mtty dev, servers that use CPU or RAM, heavy apps."
}

# Waits while the phone is hot: thermal status 2 or more, or a battery at 40 C or more. At most 10 minutes.
cool() {
  n=0
  while [ $n -lt 600 ] && { [ "$(thermal)" -ge 2 ] || [ "$(temp)" -ge 400 ]; } 2>/dev/null; do sleep 30; n=$((n + 30)); done
  [ $n -gt 0 ] && say "waited ${n}s for the phone to cool (status $(thermal), battery $(temp))"
}

left() { echo $((END - $(now))); }
isdone() { grep -qxF "$1" done; }
# phase item engine round value note slept
record() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$(temp)" "$(thermal)" "$7" "$(now)" >> results.tsv
  echo "$1|$2|$3|$4" >> done
}
# Runs a command in the system of an engine with a time limit. The output goes to the file out, the exit code to RC.
# The output stays in a file of the app until the processes are gone: a daemon cannot hold a pipe open.
guest() { # engine limit command
  t0=$(now)
  lim=$2; l=$(left); [ $lim -gt $l ] && lim=$l
  if [ $lim -lt 1 ]; then say "time limit of $HOURS h reached"; finish 0; fi
  e=$1; [ $e = $NAME ] && e=sidepod
  app "timeout -k 10 $lim sh files/$P/run-in.sh $e $P-$1 $A/files/$P/lib '$3' </dev/null >files/$P/out 2>files/$P/err; echo \$? >files/$P/rc"
  RC=$(app "cat files/$P/rc")
  sweep
  app "cat files/$P/out" | cat > out
  app "cat files/$P/err" | cat > err
  [ $MODE = dry ] && say "  step $1: $(($(now) - t0))s"
}
note() { cat out err | grep -v '^[[:space:]]*$' | tail -1 | tr '\t\r' '  ' | cut -c1-160; }
why() { [ "$RC" = 124 -o "$RC" = 137 ] && echo "time limit: $(note)" || note; }
order() { if [ $(($1 % 2)) = 1 ]; then echo "proot $NAME"; else echo "$NAME proot"; fi; }

finish() {
  say "end of the run"
  [ $1 = 0 ] && echo "$(date '+%F %T')" > finished
  sweep
  rm -f running pid
  exit $1
}

rootfs() { # engine: the same tarball, unpacked by the tar of Android, so no engine shapes the files
  R=files/$P-$1
  isdone "root|rootfs|$1|0" && return
  say "unpack the system of $1"
  app "rm -rf $R; mkdir -p $R"
  if cat rootfs.tar.gz | run-as $APP sh -c "tar -xzf - -C $R"; then
    app "rm -f $R/etc/resolv.conf; printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > $R/etc/resolv.conf
      echo '127.0.0.1 localhost' > $R/etc/hosts
      echo 'APT::Sandbox::User \"root\";' > $R/etc/apt/apt.conf.d/99nb
      printf '#!/bin/sh\nexit 101\n' > $R/usr/sbin/policy-rc.d; chmod 755 $R/usr/sbin/policy-rc.d
      mkdir -p $R/var/lib/fastroot; : > $R/var/lib/fastroot/modes-kept"
    guest $1 600 'while read -r n t; do /usr/bin/coreutils ln -f "/$t" "/$n" || exit 1; done < /var/lib/nb-links; id -u'
    [ "$RC" = 0 ] || { say "cannot make the hard links of $1: $(note)"; finish 1; }
    record root rootfs $1 0 yes "" 0
  else
    say "cannot unpack the system of $1"; finish 1
  fi
}

push_guest() { # engine
  R=files/$P-$1/root
  put setup.sh $R/pod-bench/setup.sh
  put tasks.sh $R/pod-bench/tasks.sh
  put compat.sh $R/nb/compat.sh
  put sysv-test.py $R/nb/bench/sysv-test.py
  put guard-test.py $R/nb/bench/guard-test.py
}

prepare() {
  app "mkdir -p files/$P/lib files/shm cache"
  for f in lib/*; do put $f files/$P/$f; done
  put run-in.sh files/$P/run-in.sh
  app "chmod 755 files/$P/lib/*"
  # run-in.sh wants the names of the app
  [ $NAME = sidepod ] || app "cp files/$P/lib/lib$NAME.so files/$P/lib/libsidepod.so; cp files/$P/lib/lib$NAME-launch.so files/$P/lib/libsidepod-launch.so"
  for e in proot $NAME; do rootfs $e; push_guest $e; done
}
proot_version() { echo "proot version: $(app "cd files/$P/lib && LD_LIBRARY_PATH=. ./libproot.so --version" 2>&1 | grep -E '[0-9]\.[0-9]' | head -3 | tr '\n' ' ' | cut -c1-200)"; }
task_names() { sed -n '/^TASKS=(/,/^)/{/^TASKS=(/d;/^)/d;p;}' tasks.sh; }

case $MODE in
  check) precheck; exit ;;
  dry)
    END=$(($(now) + 300)); HOURS=dry
    precheck; prepare; proot_version
    for e in proot $NAME; do
      guest $e 60 'id -u; uname -r; head -1 /etc/os-release; cd /tmp && echo a >f && ln -f f g && cat g'
      echo "-- $e: rc=$RC"; cat out err
      s=$(now); guest $e 60 'bash /root/pod-bench/tasks.sh true-200'
      echo "-- $e true-200: rc=$RC ms=$(tail -1 out) (step $(($(now) - s))s)"; cat err
      guest $e 30 'bash /root/pod-bench/setup.sh check multicall'; echo "-- $e check multicall: rc=$RC $(note)"
      guest $e 60 'sh /root/nb/compat.sh walk'; echo "-- $e compat.sh walk: rc=$RC"; cat out err
      guest $e 30 'bash /root/pod-bench/setup.sh list'; echo "-- $e software list: $(tr '\n' ' ' < out)"
    done
    echo "-- tasks: $(task_names | tr '\n' ' ')"
    echo "-- left over processes: $(ours | wc -l)"
    echo "-- delete the folders of the dry run (files/$P, files/$P-proot, files/$P-$NAME of $APP)"
    app "rm -rf files/$P files/$P-proot files/$P-$NAME"
    exit ;;
  run) ;;
  *) echo "usage: night-phone.sh run|dry|check" >&2; exit 2 ;;
esac

if [ -f pid ] && grep -qs night-phone /proc/$(cat pid)/cmdline; then say "already running (pid $(cat pid))"; exit 1; fi
echo $$ > pid; touch running; rm -f finished
END=$(($(now) + HOURS * 3600))
say "start: at most $HOURS h, $ROUNDS rounds"
precheck | tee -a precheck.txt
# While the phone sleeps, `sleep` stands still and the clock goes on: the difference shows in the results.
( last=$(now); while [ -f running ] && [ -d /proc/$$ ]; do sleep 30; t=$(now); g=$((t - last - 30)); [ $g -gt 20 ] && echo $g >> gaps; last=$t; done ) &
prepare
proot_version | tee -a precheck.txt

# 1. Software: install, start, one real thing. 30 minutes to install, 5 to check.
n=0
for item in $(sed -n 's/^ITEMS="\(.*\)"$/\1/p' setup.sh); do
  n=$((n + 1))
  for e in $(order $n); do
    isdone "sw|$item|$e|0" && continue
    cool; say "software $item, $e"
    z=$(slept); s=$(now)
    guest $e 1800 "bash /root/pod-bench/setup.sh install $item"
    secs=$(($(now) - s))
    if [ "$RC" != 0 ]; then record sw $item $e 0 no "install: $(why)" $(($(slept) - z)); continue; fi
    guest $e 300 "bash /root/pod-bench/setup.sh check $item"
    if [ "$RC" = 0 ]; then record sw $item $e 0 yes "$(note) (install ${secs}s)" $(($(slept) - z))
    else record sw $item $e 0 no "start: $(why)" $(($(slept) - z)); fi
  done
done

# 2. compat.sh under both. It writes one line for each check, so a stopped run keeps its lines.
for e in proot $NAME; do
  isdone "compat|all|$e|0" && continue
  cool; say "compat, $e"
  z=$(slept)
  guest $e 3600 'sh /root/nb/compat.sh'
  cp out compat-$e.txt
  record compat all $e 0 $RC "$(tail -1 out | cut -c1-160)" $(($(slept) - z))
done

# 3. The sources of the tasks, fetched by each engine for itself.
for e in proot $NAME; do
  isdone "src|all|$e|0" && continue
  cool; say "sources, $e"
  z=$(slept)
  guest $e 2400 'bash /root/pod-bench/setup.sh src'
  cp out src-$e.txt; cat err >> src-$e.txt
  record src all $e 0 $RC "$(grep FAILED out | tr '\n' ' ')" $(($(slept) - z))
done
# The tree and du tasks walk the system: its size tells if both walk the same amount.
for e in proot $NAME; do
  isdone "size|usr|$e|0" && continue
  guest $e 900 'find /usr | wc -l'
  record size usr $e 0 "$(tail -1 out)" "" 0
done

# 4. The tasks: proot, new, new, proot, and again.
r=1
while [ $r -le $ROUNDS ]; do
  for task in $(task_names); do
    for e in $(order $r); do
      isdone "bench|$task|$e|$r" && continue
      # A task that hit the time limit once would hit it in each round.
      grep -qs "^bench$T$task$T$e$T[0-9]*${T}fail${T}time limit" results.tsv && continue
      cool; say "round $r: $task, $e"
      z=$(slept)
      guest $e $TASK_LIMIT "bash /root/pod-bench/tasks.sh $task"
      v=$(tail -1 out)
      case $v in ''|*[!0-9]*) v=fail ;; esac
      if [ $v = fail ]; then record bench $task $e $r fail "$(why)" $(($(slept) - z)); else record bench $task $e $r $v "" $(($(slept) - z)); fi
    done
  done
  r=$((r + 1))
done
precheck | tee -a precheck.txt
finish 0
