#!/bin/bash
# The software of the benchmarks and of the night comparison, run in the guest (Ubuntu 26.04, arm64). It uses the network.
#   setup.sh list              the names
#   setup.sh install <name>    install one (fixed versions where the source allows it)
#   setup.sh check <name>      start it and do one real thing; prints one line of proof
#   setup.sh src               the sources and caches of the timed tasks (tasks.sh uses no network)
#   setup.sh all               install all, then src (bench.sh setup)
set -uo pipefail
B=/root/pod-bench
S=$B/src
T=/tmp/nb-sw
export DEBIAN_FRONTEND=noninteractive JAVA_HOME=/usr/lib/jvm/java-21-openjdk-arm64 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export DISABLE_AUTOUPDATER=1
GRADLE=9.9.4 GRADLE_SHA=b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b
FIREFOX=162.0.2 FIREFOX_SHA=de62283e2f965c2e25a55d51e65842b96da354445abaa22417a1eceee81d5dac
# base first: the others need it. node before the agent CLIs.
ITEMS="base multicall git node python go rust c sqlite ripgrep tmux fakeroot sudo redis nginx postgresql java-gradle dotnet ffmpeg firefox claude-code codex opencode"

apt_() { dpkg --configure -a >/dev/null 2>&1 || true; apt-get install -y -qq --no-install-recommends "$@" >/dev/null; }
get() { curl -fsSL -o "$2" "$1" && echo "$3  $2" | sha256sum -c --quiet; }   # url file sha256
npm_() { npm install -g --no-audit --no-fund "$1" >/dev/null; }

i_base() { apt-get update -qq && apt_ ca-certificates curl git xz-utils unzip tree; }
c_base() { curl -fsSIo /dev/null https://cdimage.ubuntu.com/ && tree -L 1 / | tail -1; }
# A program that picks its job by its name, started by a symbolic link: the kernel gives it the name of the link.
i_multicall() { :; }
c_multicall() { ln -sfn /usr/bin/coreutils $T/whoami && $T/whoami; }
i_git() { apt_ git; }
c_git() { git clone -q https://github.com/BurntSushi/ripgrep $T/rg && git -C $T/rg status --porcelain && echo "$(git -C $T/rg rev-list --count HEAD) commits"; }
i_node() { apt_ nodejs npm; }
c_node() { cd $T && npm init -y >/dev/null && npm install --no-audit --no-fund is-odd@3.0.1 >/dev/null && node -e 'if (!require("is-odd")(3)) process.exit(1); console.log("node", process.version)'; }
i_python() { apt_ python3 python3-venv python3-dev libyaml-dev gcc; }
c_python() { python3 -m venv $T/v && $T/v/bin/pip install -q six==1.17.0 && $T/v/bin/python -c 'import six; print("venv and pip", six.__version__)'; }
i_go() { apt_ golang-go; }
c_go() { cd $T && printf 'package main\nimport "fmt"\nfunc main() { fmt.Println("go-ok") }\n' > m.go && GOCACHE=$T/gc go run m.go; }
i_rust() { apt_ cargo rustc gcc; }
c_rust() { cargo new -q $T/hi && cd $T/hi && cargo run -q --offline; }
i_c() { apt_ gcc g++ make cmake ninja-build; }
c_c() { cd $T && echo 'int f(void) { return 0; }' > f.c && echo 'int f(void); int main(void) { return f(); }' > m.c && printf 'a: m.o f.o\n\t$(CC) -o a m.o f.o\n' > Makefile && make -s -j2 && ./a && echo "make and gcc ok"; }
i_sqlite() { apt_ sqlite3; }
c_sqlite() { sqlite3 $T/db 'create table t(x); insert into t values(41); select x+1 from t;'; }
i_ripgrep() { apt_ ripgrep; }
c_ripgrep() { echo needle > $T/f && rg -r found needle $T; }
i_tmux() { apt_ tmux; }
c_tmux() { tmux -S $T/s new-session -d && tmux -S $T/s send-keys 'echo tm$((6*7))' Enter && sleep 3 && tmux -S $T/s capture-pane -p | grep -m1 '^tm42'; r=$?; tmux -S $T/s kill-server; return $r; }
i_fakeroot() { apt_ fakeroot; }
c_fakeroot() { cd $T && [ "$(fakeroot sh -c 'touch x && chown 1000 x && stat -c %u x')" = 1000 ] && echo "chown under fakeroot ok"; }
i_sudo() { apt_ sudo; id nbuser >/dev/null 2>&1 || useradd -m nbuser; echo 'nbuser ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/nbuser; chmod 440 /etc/sudoers.d/nbuser; }
c_sudo() { [ "$(runuser -u nbuser -- sudo -n id -u)" = 0 ] && echo "user to root ok"; }
i_redis() { apt_ redis-server redis-tools; }
c_redis() { redis-server --port 0 --unixsocket $T/r.sock --dir $T --daemonize yes >/dev/null && sleep 2 && redis-cli -s $T/r.sock set k redis-ok >/dev/null && redis-cli -s $T/r.sock get k; r=$?; redis-cli -s $T/r.sock shutdown nosave >/dev/null 2>&1; return $r; }
i_nginx() { apt_ nginx curl; }
c_nginx() {
  local c=$T/n.conf p
  { echo "pid $T/n.pid; error_log $T/n.log; events {} http { access_log off;"
    for p in client_body proxy fastcgi uwsgi scgi; do echo "${p}_temp_path $T/n_$p;"; done
    echo 'server { listen 127.0.0.1:18099; location / { return 200 "nginx-ok\n"; } } }'; } > $c
  chmod 755 $T; nginx -c $c && sleep 1 && curl -fsS http://127.0.0.1:18099/; local r=$?; nginx -c $c -s stop 2>/dev/null; return $r
}
i_postgresql() { apt_ postgresql; }
c_postgresql() {
  local bin; bin=$(ls -d /usr/lib/postgresql/*/bin | tail -1)
  install -d -o postgres $T/pg && cd $T/pg &&
  runuser -u postgres -- $bin/initdb -D $T/pg/d -A trust >/dev/null &&
  runuser -u postgres -- $bin/pg_ctl -D $T/pg/d -l $T/pg/log -w -t 90 -o "-p 15432 -k $T/pg -c listen_addresses=" start >/dev/null || { tail -2 $T/pg/log; return 1; }
  $bin/psql -h $T/pg -p 15432 -U postgres -tAc "select 'postgres-ok'"; local r=$?
  runuser -u postgres -- $bin/pg_ctl -D $T/pg/d -m immediate stop >/dev/null; return $r
}
i_java-gradle() { apt_ openjdk-21-jdk-headless unzip curl ca-certificates && get https://services.gradle.org/distributions/gradle-$GRADLE-bin.zip /tmp/gradle.zip $GRADLE_SHA && unzip -qo /tmp/gradle.zip -d /opt && ln -sf /opt/gradle-$GRADLE/bin/gradle /usr/local/bin/gradle && rm /tmp/gradle.zip; }
c_java-gradle() {
  mkdir -p $T/g/src/main/java && cd $T/g &&
  printf 'plugins { id "application" }\napplication { mainClass = "M" }\n' > build.gradle && echo 'rootProject.name = "g"' > settings.gradle &&
  echo 'public class M { public static void main(String[] a) { System.out.println("gradle-ok"); } }' > src/main/java/M.java &&
  gradle -q --no-daemon --offline -Dorg.gradle.jvmargs=-Xmx768m run
}
i_dotnet() { apt_ dotnet-sdk-10.0; }
c_dotnet() { dotnet new console -o $T/dn >/dev/null && cd $T/dn && dotnet run; }
i_ffmpeg() { apt_ ffmpeg; }
c_ffmpeg() { ffmpeg -v error -f lavfi -i testsrc=duration=1:size=320x240:rate=10 -c:v mpeg4 $T/a.mp4 && echo "encoded $(stat -c %s $T/a.mp4) bytes"; }
# Ubuntu has Firefox only as a snap: the build of Mozilla.
i_firefox() { apt_ curl ca-certificates xz-utils libgtk-3-0t64 libx11-xcb1 libasound2t64 && get https://ftp.mozilla.org/pub/firefox/releases/$FIREFOX/linux-aarch64/en-US/firefox-$FIREFOX.tar.xz /tmp/ff.tar.xz $FIREFOX_SHA && tar -xJf /tmp/ff.tar.xz --no-same-owner -C /opt && ln -sf /opt/firefox/firefox /usr/local/bin/firefox && rm /tmp/ff.tar.xz; }
c_firefox() {
  echo '<h1>nb</h1>' > $T/p.html
  MOZ_SHM_NO_SEALS=1 MOZ_DISABLE_CONTENT_SANDBOX=1 MOZ_DISABLE_GMP_SANDBOX=1 MOZ_DISABLE_RDD_SANDBOX=1 MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1 MOZ_DISABLE_GPU_SANDBOX=1 HOME=$T \
    timeout 120 firefox --headless --screenshot $T/shot.png file://$T/p.html >/dev/null 2>&1 && [ -s $T/shot.png ] && echo "screenshot ok"
}
# The agent CLIs: version and help only. No sign-in, no tokens.
i_claude-code() { npm_ @anthropic-ai/claude-code@2.1.358; }
c_claude-code() { claude --help >/dev/null && claude --version; }
i_codex() { npm_ @openai/codex@0.180.0; }
c_codex() { codex --help >/dev/null && codex --version; }
i_opencode() { npm_ opencode-ai@1.19.6; }
c_opencode() { opencode --help >/dev/null 2>&1 && opencode --version; }

src() {
  set -e
  mkdir -p $S $B/cache
  step() { echo "== $*"; }
  step debs for the dpkg task   # installed once here, so each timed run is a reinstall
  if [ ! -d $B/debs ]; then mkdir -p $B/debs.new; (cd $B/debs.new && apt-get download -qq git git-man vim-runtime perl-modules-5.40); mv $B/debs.new $B/debs; fi
  dpkg -i $B/debs/*.deb >/dev/null
  # One source that fails leaves the others: its tasks then fail by themselves.
  local rc=0
  part() { step "$1"; (set -e; "$1"); [ $? = 0 ] || { echo "FAILED $1"; rc=1; }; }
  set +e
  for p in s_lua s_sqlite s_fmt s_ripgrep s_fzf s_commons s_vite s_wheels s_dotnet s_page; do part $p; done
  return $rc
}
tgz() { [ -d $S/$2 ] && return; rm -rf $T/x; mkdir -p $T/x; curl -fsSL $1 | tar -xz --no-same-owner -C $T/x && mv $T/x/* $S/$2; }
clone() { [ -d $S/$3 ] && return; rm -rf $S/$3.new; git clone -q --depth 1 -b $2 https://github.com/$1 $S/$3.new && mv $S/$3.new $S/$3; }
s_lua() { tgz https://www.lua.org/ftp/lua-5.4.7.tar.gz lua; }
s_sqlite() { tgz https://www.sqlite.org/2024/sqlite-autoconf-3470200.tar.gz sqlite; }
s_fmt() { clone fmtlib/fmt 11.0.2 fmt; }
s_ripgrep() {   # full history: the git tasks use it too
  [ -d $S/ripgrep ] || git clone -q https://github.com/BurntSushi/ripgrep $S/ripgrep
  git -C $S/ripgrep checkout -q 14.1.1; (cd $S/ripgrep && cargo fetch -q)
}
s_fzf() { clone junegunn/fzf v0.56.3 fzf; (cd $S/fzf && go mod download); }
s_commons() { clone apache/commons-lang rel/commons-lang-3.17.0 commons-lang; }
s_vite() {
  [ -d $S/vite-app ] || (cd $S && npx -y create-vite@6.1.1 vite-app --template react-ts >/dev/null)
  [ -d $S/vite-app/node_modules ] || (cd $S/vite-app && npm install --no-audit --no-fund >/dev/null)
  [ -f $B/node_modules.tar ] || tar -cf $B/node_modules.tar -C $S/vite-app node_modules
}
s_wheels() {
  [ -d $B/wheels ] && return
  rm -rf $B/venv-dl $B/wheels.new; python3 -m venv $B/venv-dl
  $B/venv-dl/bin/pip -q download -d $B/wheels.new setuptools wheel "cython<3.1"
  $B/venv-dl/bin/pip -q download -d $B/wheels.new --no-binary :all: --no-deps pyyaml==6.0.2
  rm -rf $B/venv-dl; mv $B/wheels.new $B/wheels
}
s_dotnet() { [ -d $S/dotnet-app/obj ] && return; rm -rf $S/dotnet-app; dotnet new console -o $S/dotnet-app >/dev/null; (cd $S/dotnet-app && dotnet restore >/dev/null); }
s_page() { echo '<!doctype html><title>pod-bench</title><h1>sidepod bench</h1>' > $B/page.html; }

case ${1:-} in
  list) printf '%s\n' $ITEMS ;;
  install) set -e; "i_$2" ;;
  check) rm -rf $T; mkdir -p $T; cd $T; "c_$2"; r=$?; cd /; rm -rf $T; exit $r ;;
  src) mkdir -p $T; src ;;
  all) for n in $ITEMS; do echo "== $n"; bash "$0" install $n || echo "FAILED $n"; done; bash "$0" src ;;
  *) echo "usage: setup.sh list | install <name> | check <name> | src | all" >&2; exit 2 ;;
esac
