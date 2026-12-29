#!/system/bin/sh
# Runs one command in a Linux system of a mtty app, under proot or sidepod. The sidepod command line follows Userland.kt.
# <distro> is a folder of files/. proot needs libproot.so, libproot-loader.so, libtalloc.so.2 and libandroid-shmem.so
# in <nativeLibraryDir> (get-proot.sh).
# Run it as the app user: adb shell run-as <app id> sh cache/run-in.sh proot|sidepod <distro> <nativeLibraryDir> 'command'
MODE=$1 DISTRO=$2 N=$3; shift 3
# An app before 4.0 has the engine with its old name, fastroot, which reads FR_ variables.
EN=sidepod V=POD; [ -f $N/libsidepod.so ] || { EN=fastroot V=FR; }
SHIM=${SHIM:-$N/lib$EN.so}  # SHIM=<path>: test a new build of the shim; ld.so maps it from the app folder
LAUNCH=${LAUNCH:-$N/lib$EN-launch.so}  # LAUNCH=<path>: a new build of the launcher (run-as can start a file of the app folder)
APP=${PWD#/data/user/0/}; APP=${APP#/data/data/}; APP=${APP%%/*}
F=/data/data/$APP/files R=/data/data/$APP/files/$DISTRO
export TMPDIR=/data/data/$APP/cache
# The fake /proc files that the app writes (Userland.kt fakeProc): Android blocks the real ones.
FB=
for f in stat loadavg uptime version; do [ -f $F/fakeproc/$f ] && FB="$FB;/proc/$f=$F/fakeproc/$f"; done
mkdir -p $F/shm
E='HOME=/root LANG=C.UTF-8 TERM=xterm-256color PATH=/root/.cargo/bin:/root/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
# The app marks a system whose unpack kept the file modes; it then checks the rights of fake users (POD_DAC).
[ -e $R/var/lib/fastroot/modes-kept ] && export ${V}_DAC=1 && E="$E ${V}_DAC=1"
if [ "$MODE" = proot ]; then
  # The flags of `proot-distro login` as root (proot-distro 5.12.0, session_command.py). Left out: its binds of
  # Android and Termux folders. sidepod gets none of them here, and fewer binds is faster for proot.
  mkdir -p $R/.l2s
  STD=; [ -e /dev/fd ] || STD="--bind=/proc/self/fd:/dev/fd"
  KR='\Linux\localhost\6.17.0-PRoot-Distro\#1 SMP PREEMPT_DYNAMIC Fri, 10 Oct 2025 00:00:00 +0000\aarch64\localdomain\-1\'
  PB=; for f in stat loadavg uptime version; do [ -f $F/fakeproc/$f ] && PB="$PB --bind=$F/fakeproc/$f:/proc/$f"; done
  export LD_LIBRARY_PATH=$N PROOT_LOADER=$N/libproot-loader.so PROOT_TMP_DIR=$TMPDIR PROOT_L2S_DIR=$R/.l2s
  exec $N/libproot.so --kill-on-exit --link2symlink --sysvipc "--kernel-release=$KR" -L --change-id=0:0 \
    --rootfs=$R --cwd=/root --bind=/dev --bind=/proc --bind=/sys --bind=/dev/urandom:/dev/random $STD $PB \
    --bind=$F/shm:/dev/shm /usr/bin/env -i $E bash -c "$*"
fi
# The loader and the library folders as Userland.kt finds them: Debian and Ubuntu, or Fedora (usr/lib64).
LD=; for l in usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 usr/lib/ld-linux-aarch64.so.1 usr/lib64/ld-linux-aarch64.so.1; do [ -e $R/$l ] && { LD=$R/$l; break; }; done
MAIN=; for l in usr/lib/aarch64-linux-gnu usr/lib64 usr/lib; do [ -d $R/$l ] && MAIN="$MAIN:$R/$l"; done
MAIN=${MAIN#:}; L=$MAIN
for d in ${MAIN%%:*}/*/; do ls $d | grep -q '^lib.*\.so' && L=$L:${d%/}; done
cd $R/root && exec env -u LD_LIBRARY_PATH ${V}_ROOT=$R ${V}_SHIM=$SHIM ${V}_LIBPATH=$L \
  "${V}_BINDS=/dev/shm=$F/shm;/dev/fd=/proc/self/fd;/dev/stdin=/proc/self/fd/0;/dev/stdout=/proc/self/fd/1;/dev/stderr=/proc/self/fd/2$FB" \
  ${V}_LAUNCH=$LAUNCH ${V}_EXE=/usr/bin/env \
  $LAUNCH $LD --library-path $L --preload $SHIM \
  $R/usr/bin/env -i $E bash -c "$*"
