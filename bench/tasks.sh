#!/bin/bash
# The benchmark tasks, run in the guest. setup.sh must run first. No task uses the network.
# Usage: tasks.sh list          prints the task names
#        tasks.sh <name>        runs the preparation (not timed), then the task; prints the time in ms
# The task output goes to /dev/null. A failed task prints "fail".
set -uo pipefail
B=/root/fr-bench
S=$B/src
W=/tmp/fr-bench          # the work folder of a task: empty before each task
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true GOFLAGS=-mod=mod GOPROXY=off
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-arm64 PATH=/usr/lib/jvm/java-21-openjdk-arm64/bin:$PATH

# Each task is a pair of functions: p_<name> prepares (optional), t_<name> is timed.
TASKS=(
  tree find du untar rm rg dpkg npm-ci true-200 python-20 node-20 agent-cli
  git-clone git-status git-checkout git-log firefox ffmpeg
  c-lua c-sqlite cpp-fmt rust-ripgrep go-fzf java-commons-lang ts-vite python-pyyaml csharp-dotnet kotlin-android
)

t_tree() { tree -x /; }
t_find() { find / -xdev -name '*.so*'; }
t_du() { du -sh /usr; }
t_untar() { tar -xf $B/node_modules.tar -C $W; }
p_rm() { tar -xf $B/node_modules.tar -C $W; }
t_rm() { rm -rf $W/node_modules; }
t_rg() { rg -c 'fn |func |class |int ' $S; }
t_dpkg() { dpkg -i $B/debs/*.deb; }
p_npm-ci() { cp -a $S/vite-app/. $W/; rm -rf $W/node_modules; }
t_npm-ci() { cd $W && npm ci --offline --no-audit --no-fund; }
t_true-200() { for i in $(seq 200); do /bin/true; done; }
t_python-20() { for i in $(seq 20); do python3 -c pass; done; }
t_node-20() { for i in $(seq 20); do node -e 0; done; }
t_agent-cli() { for i in 1 2 3 4 5; do claude --version && codex --version; done; }
t_git-clone() { git clone -q file://$S/ripgrep $W/rg; }
p_git-status() { git clone -q file://$S/ripgrep $W/rg; }
t_git-status() { cd $W/rg && for i in 1 2 3 4 5; do git status; done; }
p_git-checkout() { git clone -q file://$S/ripgrep $W/rg; }
t_git-checkout() { cd $W/rg && git checkout -q 0.10.0 && git checkout -q 14.1.1; }
t_git-log() { git -C $S/ripgrep log -p; }
t_firefox() { MOZ_SHM_NO_SEALS=1 MOZ_DISABLE_CONTENT_SANDBOX=1 MOZ_DISABLE_GMP_SANDBOX=1 MOZ_DISABLE_RDD_SANDBOX=1 MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1 MOZ_DISABLE_GPU_SANDBOX=1 HOME=$W timeout 120 firefox --headless --screenshot $W/shot.png file://$B/page.html && [ -s $W/shot.png ]; }
t_ffmpeg() { ffmpeg -v error -f lavfi -i testsrc=duration=10:size=1280x720:rate=30 -c:v mpeg4 -f null -; }
p_c-lua() { cp -a $S/lua/. $W/; }
t_c-lua() { make -C $W -j8 linux; }
p_c-sqlite() { cp -a $S/sqlite/. $W/; }
t_c-sqlite() { cd $W && ./configure -q && make -j8; }
t_cpp-fmt() { cmake -S $S/fmt -B $W -G Ninja -DFMT_TEST=ON && ninja -C $W -j8; }
t_rust-ripgrep() { cd $S/ripgrep && cargo build --release --offline --target-dir $W; }
t_go-fzf() { cd $S/fzf && GOCACHE=$W/gocache go build -o $W/fzf .; }
t_java-commons-lang() { javac -nowarn -d $W $(find $S/commons-lang/src/main/java -name '*.java'); }
p_ts-vite() { cp -a $S/vite-app/. $W/; rm -rf $W/dist; }
t_ts-vite() { cd $W && npm run build; }
t_python-pyyaml() { python3 -m venv $W/venv && $W/venv/bin/pip install -q --no-index --find-links $B/wheels --no-binary pyyaml pyyaml; }
p_csharp-dotnet() { cp -a $S/dotnet-app/. $W/; rm -rf $W/bin $W/obj; }
t_csharp-dotnet() { cd $W && dotnet build -nologo; }
t_kotlin-android() { cd $S/meowtty && sh gradlew -q --no-daemon --max-workers=2 -Dorg.gradle.jvmargs=-Xmx1g -Dkotlin.daemon.jvm.options=-Xmx768m --offline --rerun-tasks assembleRelease; }

case ${1:-} in
  list) printf '%s\n' "${TASKS[@]}" ;;
  '') echo "usage: tasks.sh list | <task>" >&2; exit 2 ;;
  *)
    name=$1
    declare -F "t_$name" >/dev/null || { echo "unknown task: $name" >&2; exit 2; }
    rm -rf $W; mkdir -p $W
    if declare -F "p_$name" >/dev/null; then ("p_$name") >/dev/null 2>&1 || { echo fail; exit 1; }; fi
    sync
    s=$(date +%s%N)
    ("t_$name") >/dev/null 2>$W.err; rc=$?
    e=$(date +%s%N)
    rm -rf $W
    [ $rc = 0 ] && echo $(( (e - s) / 1000000 )) || { echo fail; tail -5 $W.err >&2; exit 1; }
    ;;
esac
