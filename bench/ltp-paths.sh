#!/bin/bash
# LTP tests of the path calls under fastroot: build them in the Linux system, run each test, write a summary.
# Usage: bash ltp-paths.sh [folder for the LTP tree, default /root/ltp] [result file, default /tmp/ltp-paths.txt]
# Each line of the result: the test, its exit code, the counts; then up to 5 TFAIL or TBROK lines.
# Expect TBROK for the tests that need a loop device or a mount: an app cannot have them.
L=${1:-/root/ltp}; out=${2:-/tmp/ltp-paths.txt}
CALLS="open openat open_tree creat stat lstat fstatat statx link linkat unlink unlinkat rename renameat renameat2 mkdir mkdirat rmdir
chmod fchmod fchmodat chown fchown fchownat lchown readlink readlinkat symlink symlinkat access faccessat faccessat2 getdents utime utimes
utimensat truncate ftruncate chdir fchdir getcwd mknod mknodat"
set -e
[ -d "$L" ] || git clone -q --depth 1 https://github.com/linux-test-project/ltp "$L"
cd "$L"
command -v autoconf >/dev/null || apt-get install -y -qq autoconf automake m4 pkg-config >/dev/null
[ -f configure ] || make autotools >/dev/null 2>&1
[ -f include/config.h ] || ./configure -q >/dev/null 2>&1
make -C lib -j4 -s >/dev/null 2>&1
for d in $CALLS; do [ -d testcases/kernel/syscalls/$d ] && make -C testcases/kernel/syscalls/$d -j4 -s >/dev/null 2>&1 || echo "no build: $d"; done
set +e
cd testcases/kernel/syscalls
export LTP_TIMEOUT_MUL=2 TMPDIR=/tmp
: > "$out"
for d in $CALLS; do
  for t in $d/*; do
    [ -f "$t" ] && [ -x "$t" ] && head -c4 "$t" | grep -q ELF || continue
    r=$(cd $d && timeout 120 ./$(basename $t) 2>&1 < /dev/null); rc=$?
    echo "$t rc=$rc $(printf '%s\n' "$r" | grep -E '^(passed|failed|broken|skipped)' | awk '{printf "%s=%s ", $1, $2}')" >> "$out"
    printf '%s\n' "$r" | grep -E 'TFAIL|TBROK' | head -5 | sed 's|^|    |' >> "$out"
  done
done
echo "tests: $(grep -c ' rc=' "$out"), with a TFAIL: $(grep -c 'failed=[1-9]' "$out")" >> "$out"
