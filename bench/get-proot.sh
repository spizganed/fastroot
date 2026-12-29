#!/bin/bash
# Puts the proot of Termux (arm64, pinned version and SHA-256) into a cache folder outside the repo and prints the folder.
# The names are those that run-in.sh wants. Termux removes old versions from its server: keep the cache, or move the pin.
set -euo pipefail
CACHE=${BENCH_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sidepod-bench}
VER=5.1.107.106
OUT=$CACHE/proot-$VER
POOL=https://packages.termux.dev/apt/termux-main/pool/main
[ -f "$OUT/ok" ] && { echo "$OUT"; exit; }
mkdir -p "$OUT"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT   # the folder that mktemp made just now
get() { # path sha256
  local f=$CACHE/${1##*/}
  [ -f "$f" ] || { curl -fsSL -o "$f.part" "$POOL/$1" && mv "$f.part" "$f"; }
  echo "$2  $f" | sha256sum -c --quiet >&2
  local d; d=$(mktemp -d -p "$work")
  (cd "$d" && ar x "$f" && tar -xf data.tar.xz)
  eval "D_$3=\$d/data/data/com.termux/files/usr"
}
get p/proot/proot_${VER}_aarch64.deb 0ac16044ed235e085e9f18ad834ae96220ef46d60a81449b60a65aa18de7c5fa proot
get libt/libtalloc/libtalloc_2.6.0_aarch64.deb 9e1a28ccd53d96cf3f45ee51275f006f642cada4ee551dc38a1a96d4978d753d talloc
get liba/libandroid-shmem/libandroid-shmem_0.7_aarch64.deb 0da3a24d558b93c92bcf8d611e0826a99ff96e396b148e6cdf33b47c47c57ff6 shmem
cp "$D_proot/bin/proot" "$OUT/libproot.so"
cp "$D_proot/libexec/proot/loader" "$OUT/libproot-loader.so"
cp -L "$D_talloc/lib/libtalloc.so.2" "$OUT/libtalloc.so.2"
cp -L "$D_shmem/lib/libandroid-shmem.so" "$OUT/libandroid-shmem.so"
chmod 755 "$OUT"/lib*
touch "$OUT/ok"
echo "$OUT"
