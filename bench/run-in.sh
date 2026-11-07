#!/system/bin/sh
# Runs one command in a Linux system of a MeowTTY app, under proot or fastroot. The command lines follow Userland.kt.
# Run it as the app user: adb shell run-as <app id> sh cache/run-in.sh proot|fastroot <distro> <nativeLibraryDir> 'command'
MODE=$1 DISTRO=$2 N=$3; shift 3
SHIM=${SHIM:-$N/libfastroot.so}  # SHIM=<path>: test a new build of the shim; ld.so maps it from the app folder
LAUNCH=${LAUNCH:-$N/libfastroot-launch.so}  # LAUNCH=<path>: a new build of the launcher (run-as can start a file of the app folder)
APP=${PWD#/data/user/0/}; APP=${APP#/data/data/}; APP=${APP%%/*}
F=/data/data/$APP/files R=/data/data/$APP/files/$DISTRO
export TMPDIR=/data/data/$APP/cache
# The fake /proc files that the app writes (Userland.kt fakeProc): Android blocks the real ones.
PB= FB=
for f in stat loadavg uptime version; do [ -f $F/fakeproc/$f ] && PB="$PB -b $F/fakeproc/$f:/proc/$f" && FB="$FB;/proc/$f=$F/fakeproc/$f"; done
E='HOME=/root LANG=C.UTF-8 TERM=xterm-256color PATH=/root/.cargo/bin:/root/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
if [ "$MODE" = proot ]; then
  LD_LIBRARY_PATH=$N PROOT_LOADER=$N/libproot-loader.so PROOT_TMP_DIR=$TMPDIR \
  exec $N/libproot.so --kill-on-exit --link2symlink --sysvipc -L -0 -r $R -w /root -b /dev -b /proc -b /sys \
    -b /dev/urandom:/dev/random -b /proc/self/fd:/dev/fd -b $F/shm:/dev/shm $PB \
    /usr/bin/env -i $E bash -c "$*"
fi
# The loader and the library folders as Userland.kt finds them: Debian and Ubuntu, or Fedora (usr/lib64).
LD=; for l in usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 usr/lib/ld-linux-aarch64.so.1 usr/lib64/ld-linux-aarch64.so.1; do [ -e $R/$l ] && { LD=$R/$l; break; }; done
MAIN=; for l in usr/lib/aarch64-linux-gnu usr/lib64 usr/lib; do [ -d $R/$l ] && MAIN="$MAIN:$R/$l"; done
MAIN=${MAIN#:}; L=$MAIN
for d in ${MAIN%%:*}/*/; do ls $d | grep -q '^lib.*\.so' && L=$L:${d%/}; done
cd $R/root && exec env -u LD_LIBRARY_PATH FR_ROOT=$R FR_SHIM=$SHIM FR_LIBPATH=$L \
  "FR_BINDS=/dev/shm=$F/shm;/dev/fd=/proc/self/fd;/dev/stdin=/proc/self/fd/0;/dev/stdout=/proc/self/fd/1;/dev/stderr=/proc/self/fd/2$FB" \
  FR_LAUNCH=$LAUNCH FR_EXE=/usr/bin/env \
  $LAUNCH $LD --library-path $L --preload $SHIM \
  $R/usr/bin/env -i $E bash -c "$*"
