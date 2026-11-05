#!/bin/bash
# Prepares the benchmarks in the guest (Ubuntu 26.04, arm64): tools, sources at fixed versions, caches.
# It uses the network. Run it once, under fastroot (it is faster). Each step is skipped when its result exists.
# Memory: the phone has about 3 GB free. Gradle gets at most 1 GB heap and 2 workers: with more, lmkd killed the apps (2026-11-05).
# The timed tasks (tasks.sh) use no network.
set -euo pipefail
B=/root/fr-bench
S=$B/src
mkdir -p "$S" "$B/cache"
export DEBIAN_FRONTEND=noninteractive JAVA_HOME=/usr/lib/jvm/java-21-openjdk-arm64 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
step() { echo "== $*"; }

step apt
apt-get update -qq
apt-get install -y -qq tree ripgrep git gcc g++ make cmake ninja-build cargo rustc golang-go \
  openjdk-21-jdk-headless python3-venv python3-dev libyaml-dev ffmpeg nodejs npm dotnet-sdk-10.0 >/dev/null

step debs for the dpkg task
if [ ! -d "$B/debs" ]; then mkdir -p "$B/debs"; (cd "$B/debs" && apt-get download -qq git git-man vim-runtime perl-modules-5.40); fi

step "C: Lua 5.4.7"
[ -d "$S/lua" ] || { curl -fsSL https://www.lua.org/ftp/lua-5.4.7.tar.gz | tar -xz --no-same-owner -C "$S" && mv "$S/lua-5.4.7" "$S/lua"; }

step "C: SQLite 3.47.2"
[ -d "$S/sqlite" ] || { curl -fsSL https://www.sqlite.org/2024/sqlite-autoconf-3470200.tar.gz | tar -xz --no-same-owner -C "$S" && mv "$S/sqlite-autoconf-3470200" "$S/sqlite"; }

step "C++: fmt 11.0.2"
[ -d "$S/fmt" ] || git clone -q --depth 1 -b 11.0.2 https://github.com/fmtlib/fmt "$S/fmt"

step "Rust: ripgrep 14.1.1 (full history: the git tasks use it too)"
[ -d "$S/ripgrep" ] || git clone -q https://github.com/BurntSushi/ripgrep "$S/ripgrep"
git -C "$S/ripgrep" checkout -q 14.1.1
(cd "$S/ripgrep" && cargo fetch -q)

step "Go: fzf v0.56.3"
[ -d "$S/fzf" ] || git clone -q --depth 1 -b v0.56.3 https://github.com/junegunn/fzf "$S/fzf"
(cd "$S/fzf" && go mod download)

step "Java: commons-lang 3.17.0"
[ -d "$S/commons-lang" ] || git clone -q --depth 1 -b rel/commons-lang-3.17.0 https://github.com/apache/commons-lang "$S/commons-lang"

step "TypeScript: Vite React app (create-vite 6.1.1)"
[ -d "$S/vite-app" ] || (cd "$S" && npx -y create-vite@6.1.1 vite-app --template react-ts >/dev/null)
[ -d "$S/vite-app/node_modules" ] || (cd "$S/vite-app" && npm install --no-audit --no-fund >/dev/null)
[ -f "$B/node_modules.tar" ] || tar -cf "$B/node_modules.tar" -C "$S/vite-app" node_modules

step "Python: PyYAML 6.0.2 from source, with its build tools as wheels"
if [ ! -d "$B/wheels" ]; then
  python3 -m venv "$B/venv-dl"
  "$B/venv-dl/bin/pip" -q download -d "$B/wheels" setuptools wheel "cython<3.1"
  "$B/venv-dl/bin/pip" -q download -d "$B/wheels" --no-binary :all: --no-deps pyyaml==6.0.2
  rm -rf "$B/venv-dl"
fi

step "C#: .NET console app"
if [ ! -d "$S/dotnet-app" ]; then
  export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
  dotnet new console -o "$S/dotnet-app" >/dev/null
  (cd "$S/dotnet-app" && dotnet restore >/dev/null)
fi

step "Kotlin/Android: MeowTTY at a fixed commit, Gradle caches warm"
if [ ! -d "$S/meowtty" ]; then
  git clone -q /root/projects/MeowTTY "$S/meowtty"
  git -C "$S/meowtty" checkout -q de4116b
fi
(cd "$S/meowtty" && sh gradlew -q --no-daemon --max-workers=2 -Dorg.gradle.jvmargs=-Xmx1g -Dkotlin.daemon.jvm.options=-Xmx768m assembleRelease >/dev/null)

step "Firefox: a local page"
echo '<!doctype html><title>fr-bench</title><h1>fastroot bench</h1>' > "$B/page.html"

echo "setup done"
