#!/bin/sh
# Runs programs of the Linux system and checks their output. Run it inside fastroot (the Dev app with fastroot on, the default),
# then inside proot (delete the marker), and compare the lists: a line with FAIL under fastroot only is a fastroot bug.
#   sh compat.sh [name-filter]    one line for each check: PASS or FAIL, the name, 1 line of output
# Needs the programs of the Dev Ubuntu. A program that is not installed gives SKIP.
export PATH="$HOME/.opencode/bin:$HOME/.local/bin:$PATH"
D=$(cd "$(dirname "$0")" && pwd); SYSV=$D/bench/sysv-test.py; [ -f "$SYSV" ] || SYSV=$D/sysv-test.py; export SYSV
export W=/tmp/compat.$$
mkdir -p "$W" && cd "$W" || exit 1
# The patch cache of the programs of this run goes to a folder of its own, not to the /var/cache/fastroot of the system.
[ -n "${FR_ROOT:-}" ] && export FR_CACHE="$FR_ROOT$W/cache"
FILTER=${1:-}
pass=0; fail=0

# check NAME PROGRAM 'SH COMMAND' 'EXPECTED REGEX'
check() {
  name=$1; prog=$2; cmd=$3; want=$4
  case $name in *"$FILTER"*) ;; *) return ;; esac
  if [ "$prog" != - ] && ! command -v "$prog" >/dev/null 2>&1; then printf 'SKIP %s (no %s)\n' "$name" "$prog"; return; fi
  out=$(timeout 90 sh -c "$cmd" </dev/null 2>&1 | tail -3 | tr '\n' ' ' | cut -c1-110)
  if printf '%s' "$out" | grep -Eq -- "$want"; then pass=$((pass + 1)); printf 'PASS %s\n' "$name"
  else fail=$((fail + 1)); printf 'FAIL %s: %s\n' "$name" "$out"; fi
}

# The shell and the file system
check id - 'id -u' '^0'
check shebang - 'printf "#!/bin/sh\necho shebang-ok\n" > s.sh; chmod +x s.sh; ./s.sh' 'shebang-ok'
check symlink - 'echo a > f; ln -s f l; cat l; readlink l' 'a f'
check hardlink - 'echo a > f; ln f g; echo b >> g; cat f' 'a b'
# esbuild: a hard link moves into a deeper folder, over an old file
check hardlink-rename - 'mkdir -p hd/bin; echo a > hf; ln hf hd/t; echo s > hd/bin/x; mv hd/t hd/bin/x; cat hd/bin/x' '^a'
check hardlink-rename-count - 'echo a > rf; ln rf rg; echo b > rh; mv rh rg; stat -c %h rf; n=$(ls -A /.l2s | wc -l); echo old > rx; ln rx ry; echo new > rz; mv rz rx; rm ry rx rf rg; test $(ls -A /.l2s | wc -l) -le $n && echo no-leak' '^1 no-leak'
check hardlink-dtype - 'echo a > da; ln da db; find . -maxdepth 1 -name "d?" -type f | wc -l; python3 -c "import os; print(sum(e.is_symlink() for e in os.scandir(chr(46)) if e.name in [chr(100)+chr(97), chr(100)+chr(98)]))"' '^2 0'
check hardlink-fstat - 'echo a > fa; ln fa fb; python3 -c "import os; fd=os.open(chr(102)+chr(97),os.O_RDONLY); print(os.fstat(fd).st_nlink)"' '^2'
# The bits that name / and /dev for getdents64 follow the fd number when it is closed and used again: dup of a directory fd with fcntl
# (Python listdir of an fd), and an fd from a socket. Without it: /.l2s shows in the list of /, null shows in the list of another folder.
check dirfd-reuse python3 'python3 -c "import os, socket
D = os.O_RDONLY | os.O_DIRECTORY; r = os.open(\"/\", D); e = os.open(\"/etc\", D)
def used(p): os.close(os.open(p, D))
used(\"/etc\"); print(\".l2s\" in os.listdir(r))
used(\"/dev\"); print(\"null\" in os.listdir(e))
a, b = socket.socketpair(); socket.send_fds(a, [b\"x\"], [r]); used(\"/etc\"); f = socket.recv_fds(b, 1, 1)[1][0]; used(\"/dev\"); print(\".l2s\" in os.listdir(f))"' '^False False False'
# 8 threads open and list folders: the bits of 64 fds share a word. Without it: about 1 list of 150 was wrong.
check dirfd-threads gcc 'cat > dt.c <<EOF
#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
static int bad;
static int has(const char *d, const char *n) { DIR *p = opendir(d); struct dirent *e; int k = 0; while ((e = readdir(p))) k += !strcmp(e->d_name, n); closedir(p); return k; }
static void *run(void *a) { for (int i = 0; i < 2000; i++) if (has("/", ".l2s") || has("/etc/apt", "null") || !has("/dev", "null")) __atomic_fetch_add(&bad, 1, 5); return a; }
int main(void) { pthread_t t[8]; for (int i = 0; i < 8; i++) pthread_create(t + i, 0, run, 0); for (int i = 0; i < 8; i++) pthread_join(t[i], 0); puts(bad ? "bad" : "ok"); return 0; }
EOF
gcc -O2 -pthread -o dt dt.c && ./dt' '^ok'
# scandir: d_ino of a hard link is the inode that lstat shows. Without it: the inode of the symlink on disk (Python test_os TestScandir).
check hardlink-dino python3 'echo a > ia; ln ia ib; python3 -c "import os; print(all(e.inode() == os.lstat(e.path).st_ino for e in os.scandir(chr(46)) if e.name in (chr(105)+chr(97), chr(105)+chr(98))))"' '^True'
# A tty ioctl on a file gives ENOTTY. Without it: EACCES (SELinux), and Python get_terminal_size raised PermissionError.
check tty-ioctl-file python3 'python3 -c "import os, sys
try: os.get_terminal_size(1)
except OSError as e: sys.stderr.write(str(e.errno) + chr(10))
import termios
try: termios.tcgetattr(1)
except termios.error as e: sys.stderr.write(str(e.args[0]) + chr(10))" > tz; true' '^25 25'
# 8 parallel ln of one file, 10 rounds: no ENOENT and the right count. Without it: about 1 ln of 40 failed (the move to the store had no lock).
# ls -la of a name after the first name of the hard link is gone. Without it: EINVAL (the hidden file was next to the first name).
# link of a symbolic link with no follow (link(2), linkat without AT_SYMLINK_FOLLOW): a second name of the same inode, as on Linux.
# Without it: a second symbolic link with the same text (Python test_os test_link_follow_symlinks)
# Python before 3.14 ignores follow_symlinks=True of os.link: y4 is then a link of the symbolic link, and the counts differ.
check hardlink-symlink python3 'echo a > hs; ln -s hs y1; python3 -c "
import os
n0 = len(os.listdir(\"/.l2s\"))
os.link(\"y1\", \"y2\", follow_symlinks=False); os.link(\"y1\", \"y3\", follow_symlinks=False); os.link(\"y2\", \"y4\", follow_symlinks=True)
a, b, c = os.lstat(\"y1\"), os.lstat(\"y2\"), os.lstat(\"y3\")
e = [x for x in os.scandir() if x.name == \"y2\"][0]
print(a == b == c, b.st_nlink, os.readlink(\"y2\"), open(\"y3\").read().strip(), e.is_symlink(), e.inode() == a.st_ino, os.lstat(\"y4\") == os.lstat(\"hs\"), end=\" \")
os.unlink(\"y1\"); print(os.lstat(\"y2\").st_nlink, os.readlink(\"y3\"), end=\" \")
os.unlink(\"y2\"); os.unlink(\"y3\"); os.unlink(\"y4\"); os.unlink(\"hs\"); print(\"leak\", len(os.listdir(\"/.l2s\")) - n0)"' '^True (3 hs a True True True 2|4 hs a True True False 3) hs leak 0'
# fstat of an O_PATH fd of a hard-linked symbolic link shows the count. Without it: 1 (only a regular file was asked).
check hardlink-symlink-fstat python3 'echo a > ht; ln -s ht z1; ln -P z1 z2; python3 -c "
import os
fd = os.open(\"z2\", os.O_PATH | os.O_NOFOLLOW); s = os.fstat(fd); l = os.lstat(\"z2\")
print(s.st_nlink, s.st_ino == l.st_ino, oct(s.st_mode)[:4])"; rm -f z1 z2 ht' '^2 True 0o12'
# the text of a hard-linked symbolic link is followed from the folder of each name, as on Linux
check hardlink-symlink-rel - '(mkdir -p q1/q2 && echo top > q1/t && echo deep > q1/q2/t && ln -s t q1/q2/s && ln -P q1/q2/s q1/s2 && cat q1/s2 q1/q2/s && readlink q1/s2 && rm q1/q2/s && cat q1/s2) | tr "\n" " "' '^top deep t top'
# the links of proot (--link2symlink): a name, a hidden link ".l2s.X0001", the file ".l2s.X0001.0002" (the count in the name)
check hardlink-proot-chain python3 'echo x > .l2s.pf0001.0002 && ln -s .l2s.pf0001.0002 .l2s.pf0001 && ln -s .l2s.pf0001 pa && ln -s .l2s.pf0001 pb && python3 -c "
import os
e = {x.name: x for x in os.scandir() if x.name in (\"pa\", \"pb\")}
print(all(x.is_file() and not x.is_symlink() and x.inode() == os.lstat(x.name).st_ino for x in e.values()), os.lstat(\"pa\").st_nlink, open(\"pb\").read().strip())"' '^True 2 x'
check hardlink-first-gone - 'echo a > g1; ln g1 g2; ln g1 g3; rm g1; ls -la g2 | awk "{print \$2}"; cat g3' '^2 a'
# A new hard link after the second name is gone keeps the file (count 1 to 2). Without it: the count stayed 1, and rm of the new name
# deleted the file (data loss; LTP linkat01).
check hardlink-relink - 'rm -f r1 r2 r3; echo a > r1; ln r1 r2; rm r2; ln r1 r3; rm r3; cat r1; stat -c %h r1' '^a 1'
check hardlink-move-rmdir - 'rm -rf hq ho; mkdir -p hq/d ho/d; echo a > hq/d/t; ln hq/d/t hq/d/x; rm hq/d/t; ln hq/d/x ho/d/x; rm hq/d/x; rm -r hq; cat ho/d/x' '^a *$'
check hardlink-move-deeper - 'rm -rf hd hs; mkdir -p hd/o hs; echo a > hd/o/f; ln hd/o/f hd/o/g; mv hd hs/; cat hs/hd/o/f hs/hd/o/g | tr -d "\\n"; echo; stat -c %h hs/hd/o/f; rm hs/hd/o/g; stat -c %h hs/hd/o/f' '^aa 2 1'
check hardlink-ro - 'rm -f ro1 ro2; echo a > ro1; chmod 444 ro1; ln ro1 ro2; stat -c %h ro1; rm ro2; stat -c "%h %a" ro1' '^2 1 444'
check hardlink-parallel - 'for r in 1 2 3 4 5 6 7 8 9 10; do rm -f pa pb*; echo a > pa; for i in 1 2 3 4 5 6 7 8; do ln pa pb$i 2>>lerr & done; wait; done; ls pb* | wc -l; stat -c %h pa; cat lerr | wc -l' '^8 9 0'
# A signal that ends the wait for the count lock (no SA_RESTART). Without it: the count went on with no lock, came out too low, and the
# file was deleted while names were left (data loss).
check hardlink-lock-signal gcc 'cat > hls.c <<EOF
#include <stdio.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
static void h(int s) { (void)s; }
int main(void) {
  close(open("hla", O_CREAT | O_WRONLY, 0644)); link("hla", "hlk");
  for (int p = 0; p < 6; p++) if (!fork()) {
    struct sigaction s = {.sa_handler = h}; sigaction(SIGALRM, &s, 0);
    struct itimerval t = {{0, 700}, {0, 700 + p * 37}}; setitimer(ITIMER_REAL, &t, 0);
    char w[8]; sprintf(w, "hlw%d", p);
    for (int i = 0; i < 1000; i++) { link("hla", w); unlink(w); }
    _exit(0);
  }
  while (wait(0) > 0) ;
  struct stat a, b; int x = stat("hla", &a), y = stat("hlk", &b);
  printf("%d %d %d\n", x, y, x ? 0 : (int)a.st_nlink);
}
EOF
rm -f hla hlk hlw?; gcc -w -o hls hls.c && ./hls' '^0 0 2'
# The first ln of a file, with a reader: the name always exists. Without it: 1 open of 5 to 20 got ENOENT.
check hardlink-first-reader gcc 'cat > hfr.c <<EOF
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
int main(void) {
  volatile int *stop = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0); int bad = 0, n = 0;
  close(open("fr1", O_CREAT | O_WRONLY, 0644));
  if (!fork()) { for (int i = 0; i < 300; i++) { close(open("frn", O_CREAT | O_WRONLY, 0644)); rename("frn", "fr1"); unlink("fr2"); link("fr1", "fr2"); } *stop = 1; _exit(0); }
  while (!*stop) { int f = open("fr1", O_RDONLY); n++; if (f < 0) bad++; else close(f); }
  wait(0); printf("%d %d", bad, n > 100); return 0;
}
EOF
gcc -w -o hfr hfr.c && ./hfr' '^0 1'
# rename of one name of a file over another name of it does nothing (Linux). Without it: the old name was gone.
check hardlink-rename-same python3 'echo a > sa; ln sa sb; python3 -c "import os; os.rename(\"sa\", \"sb\"); print(os.stat(\"sa\").st_nlink, os.path.exists(\"sb\"))"' '^2 True'
# cp -a copies the xattr with the link count: the copy has one name. Without it: fstat said 2, lstat 1.
check hardlink-copy-count python3 'echo a > ca; ln ca cb; cp -a ca cc; python3 -c "import os
print(os.fstat(os.open(\"cc\", 0)).st_nlink, os.lstat(\"cc\").st_nlink, os.fstat(os.open(\"cb\", 0)).st_nlink)"' '^1 1 2'
# "link/" in rmdir, rename and mkdir is the link, not its folder. Without it: the folder was gone.
check link-slash python3 'mkdir ls1; ln -s ls1 ls2; ln -s nowhere ls3; python3 -c "
import os
for f in (lambda: os.rmdir(\"ls2/\"), lambda: os.rename(\"ls2/\", \"ls4\"), lambda: os.mkdir(\"ls3/\")):
    try: f(); print(0, end=\" \")
    except OSError as e: print(e.errno, end=\" \")
print(os.path.isdir(\"ls1\"), os.path.exists(\"nowhere\"))"; mkdir ls5/; rmdir ls5/ && test ! -e ls5 && echo ok' '^20 20 17 True False ok'
# The program holds a flock of a hard-linked file and removes a name of it. Without it: a hang (the count used the same lock).
check hardlink-flock python3 'timeout -s KILL 20 python3 -c "
import fcntl, os
f = open(\"hf1\", \"w\"); os.link(\"hf1\", \"hf2\"); fcntl.flock(f, fcntl.LOCK_EX); os.unlink(\"hf2\"); print(os.fstat(f.fileno()).st_nlink)"' '^1'
# A signal handler that links and unlinks while its thread does the same. Without it: the thread waited for its own lock for ever.
check hardlink-handler gcc 'cat > hha.c <<EOF
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>
static volatile int k;
static void h(int s) { (void)s; if (k++ & 1) unlink("hah"); else link("ha1", "hah"); }
int main(void) {
  close(open("ha1", O_CREAT | O_WRONLY, 0644)); link("ha1", "ha2"); signal(SIGPROF, h); alarm(30);
  struct itimerval t = {{0, 900}, {0, 900}}, z = {{0, 0}, {0, 0}}; setitimer(ITIMER_PROF, &t, 0);
  for (int i = 0; i < 4000; i++) { link("ha1", "ha3"); unlink("ha3"); }
  setitimer(ITIMER_PROF, &z, 0); unlink("hah"); struct stat a; stat("ha1", &a); printf("nlink %d", (int)a.st_nlink); return 0;
}
EOF
gcc -w -o hha hha.c && ./hha' '^nlink 2'
# A rename of a hard link over a hard link, with a reader. Without it: about 1 open of 4 got ENOENT.
check hardlink-rename-reader gcc 'cat > hrr.c <<EOF
#include <stdio.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
static void mk(void) { unlink("hrt/f"); close(open("hrt/f", O_CREAT | O_WRONLY, 0644)); link("hrt/f", "hrt/g"); rename("hrt/g", "hrd"); }
int main(void) {
  mkdir("hrt", 0755); mk();
  pid_t p = fork(); if (!p) for (;;) mk();
  long bad = 0, n = 0; struct stat st; time_t e = time(0) + 3;
  while (time(0) < e) { int fd = open("hrd", O_RDONLY); if (fd < 0) bad++; else close(fd); if (stat("hrd", &st)) bad++; n++; }
  kill(p, SIGKILL); wait(0); printf("%ld %s\n", bad, n > 100 ? "many" : "few");
}
EOF
gcc -w -o hrr hrr.c && ./hrr' '^0 many'
# A program with a hard link runs after its folder moved to another depth. Without it: "required file not found".
check hardlink-exec-moved - 'rm -rf xq xd; mkdir -p xq xd/e; printf "#!/bin/sh\necho script\n" > xq/s; chmod +x xq/s; ln xq/s xq/s2; cp "$(command -v gzip)" xq/g; ln xq/g xq/g2; mv xq xd/e/; ./xd/e/xq/s2 | tr "\n" " "; echo a | "$W/xd/e/xq/g2" | gzip -d' '^script a'
check groups-root python3 'python3 -c "
import os, subprocess
a = os.getgroups(); os.setgid(65534); b = os.getgroups(); os.setgroups([])
print(a, b, subprocess.run([\"id\", \"-G\"], capture_output=True, text=True).stdout.strip())"' '^\[0\] \[0\] 65534 *$'
check setuid-rules python3 'python3 -c "
import os
os.setresuid(0, 0, 0)
os.setgid(1000); os.setuid(1000)
try:
    os.setuid(0); print(\"regained\")
except PermissionError:
    print(\"eperm\", os.getuid())
"' '^eperm 1000'
check setreuid-saved python3 'python3 -c "
import os
os.setreuid(1000, 1000)
print(os.getresuid())
"' '^\(1000, 1000, 1000\)'
check setpriv-ids setpriv 'setpriv --reuid 65534 --regid 65534 --clear-groups id' '^uid=65534.* gid=65534'
check setres-order python3 'python3 -c "
import os, subprocess
os.setgroups([]); os.setresgid(65534, 65534, 65534); os.setresuid(65534, 65534, 65534)
a = os.getresgid()
try: os.setgroups([]); b = \"regained\"
except PermissionError: b = \"eperm\"
try: os.setresgid(0, 0, 0); c = \"regained\"
except PermissionError: c = \"eperm\"
print(a, b, c)"' '^\(65534, 65534, 65534\) eperm eperm'
check setres-keepcaps python3 'python3 -c "
import os, ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl(8, 1, 0, 0, 0)
os.setresuid(65534, 65534, 65534)
class H(ctypes.Structure): _fields_ = [(\"v\", ctypes.c_uint32), (\"p\", ctypes.c_int)]
D = ctypes.c_uint32 * 6
h = H(0x20080522, 0); d = D()
libc.capget(ctypes.byref(h), d); lost = d[0]
d[0] = d[1]; d[3] = d[4]
r = libc.capset(ctypes.byref(h), d)
os.setgroups([]); os.setresgid(65534, 65534, 65534)
print(lost, r, os.getresgid())"' '^0 0 \(65534, 65534, 65534\)'
check exec-enoexec - 'printf "echo ok\n" > ns; chmod +x ns; sh -c ./ns; env ./ns; python3 -c "import subprocess; print(subprocess.run([\"./ns\"], capture_output=True).returncode)" 2>&1 | head -1' 'ok'
check exec-not-aarch64 - 'printf "\177ELF\002\001\001\000" > x86; head -c 64 /dev/zero >> x86; chmod +x x86; ./x86 2>&1 | head -1; sh -c "./x86; echo rc=\$?" 2>&1 | tail -1' 'rc=(126|2|127|8)'
check store-hidden - 'echo a > sa; ln sa sb; ls -A / | grep -c "^[.]l2s$"; python3 -c "import os; print(len([e for e in os.listdir(chr(47)) if e.startswith(chr(46) + chr(108))]))"; ls -A / | wc -l' '^0 0 [0-9]'
check getcwd-bind - 'cd /dev/shm && python3 -c "import os; print(os.getcwd())"; cd /dev/shm && pwd -P' '^/dev/shm /dev/shm'
check recvfrom-peer python3 'python3 -c "
import socket, os
os.makedirs(\"/tmp/sk\", exist_ok=True)
for n in (\"s\", \"c\"):
    try: os.unlink(\"/tmp/sk/\" + n)
    except OSError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(\"/tmp/sk/s\")
c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.bind(\"/tmp/sk/c\"); c.sendto(b\"x\", \"/tmp/sk/s\")
print(s.recvfrom(10)[1])
"' '^/tmp/sk/c'
# SCM_CREDENTIALS: a process sends its fake ids (uid 0) over a unix socket. The kernel refuses the fake uid (EPERM); the hook
# sends the real ids, and shows the fake ids to the peer. D-Bus auth EXTERNAL needs this (GDBus, xfconf; a black XFCE desktop).
check scm-credentials python3 'python3 -c "
import socket, struct, os
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
b.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
cred = struct.pack(\"iII\", os.getpid(), os.geteuid(), os.getegid())
a.sendmsg([b\"x\"], [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, cred)])
m, anc, fl, ad = b.recvmsg(1, socket.CMSG_SPACE(struct.calcsize(\"iII\")))
pid, uid, gid = struct.unpack(\"iII\", anc[0][2][:struct.calcsize(\"iII\")])
print(uid, gid)
"' '^0 0'
# SO_PEERCRED: the peer of a unix socket shows its fake ids (uid 0), as on Linux (D-Bus can read the peer uid this way too).
check so-peercred python3 'python3 -c "
import socket, struct
a, b = socket.socketpair()
pid, uid, gid = struct.unpack(\"iII\", a.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(\"iII\")))
print(uid, gid)
"' '^0 0'
# The readlink waits for the exec of sleep: right after the fork it shows the shell (a race, also on Linux).
check proc-exe - 'sleep 30 & P=$!; for i in 1 2 3 4 5 6 7 8 9 10; do x=$(readlink /proc/$P/exe); case $x in */sleep) break;; esac; sleep 0.2; done; echo $x; kill $P; python3 -c "import os; print(open(\"/proc/self/exe\", \"rb\").read(4) == b\"\\x7fELF\", os.stat(\"/proc/self/exe\").st_size == os.stat(os.path.realpath(\"/usr/bin/python3\")).st_size)"' '^/.*/sleep True True'
# The exe link of another process, for each place of its FR_EXE in the environment. Without it: the launcher, when a block of 4 KB cut the text.
check proc-exe-env python3 'python3 -c "
import os, subprocess
bad = 0
for n in list(range(3000, 4200, 7)) + [9000]:
    e = dict(os.environ, A=\"x\" * n); r, w = os.pipe()
    p = subprocess.Popen([\"/bin/cat\"], stdin=subprocess.PIPE, stdout=w, env=e); p.stdin.write(b\"a\"); p.stdin.flush(); os.read(r, 1)
    bad += \"launch\" in os.readlink(\"/proc/%d/exe\" % p.pid); p.stdin.close(); p.wait(); os.close(r); os.close(w)
print(\"bad\", bad)"' '^bad 0'
check trailing-slash - 'echo a > tf; test -f tf/ && echo wrong; test -d tf/ && echo wrong2; cat tf/ 2>&1 | head -1; mkdir td; test -d td/ && echo dir-ok' 'Not a directory.*dir-ok|ot a directory dir-ok'
# open of "name/" with O_CREAT gives EISDIR and makes no file; O_TRUNC of "file/" keeps the data. Without it: a file "name"; an empty file.
check trailing-slash-open python3 'echo keep > tk; python3 -c "import os
for p, f in ((\"tn/\", os.O_CREAT | os.O_WRONLY), (\"tq/x/\", os.O_CREAT | os.O_WRONLY), (\"tk/\", os.O_WRONLY | os.O_TRUNC)):
    try: os.open(p, f, 0o644); print(\"opened\", end=\" \")
    except OSError as e: print(e.errno, end=\" \")"; ls tn 2>&1 | grep -c "No such"; cat tk' '^21 2 20 1 keep'
# The fake root reads a name in a folder with mode 0, as Linux root does. Without it: EACCES (Python test_pathlib test_glob_inaccessible).
check root-mode0-dir - 'mkdir m0; echo abc > m0/f; chmod 0 m0; echo $(stat -c %s m0/f) $(test -e m0/f && echo e-ok) $(ls m0); chmod 755 m0; rm -r m0 && echo rm-ok' '^4 e-ok f rm-ok'
# Root opens a folder in a folder with mode 0 (opendir: the cleanup of Python regrtest after test_glob_inaccessible). Without it: EACCES.
check root-mode0-opendir - 'rm -rf m1; mkdir -p m1/m2; touch m1/m2/f; chmod 0 m1; echo $(ls m1/m2) $(stat -c %a m1); chmod 755 m1; rm -r m1 && echo rm-ok' '^f 0 rm-ok'
# The owner of a symbolic link (lchown; /.l2s/own.<inode>), and a link of a fake user belongs to that user. Without it: root always
# (Python test_pathlib test_owner_no_follow_symlinks, tar and cp -a of the files of a user).
# The fake root and more calls on names with no rights: mv of a folder 0555, truncate and setxattr of a 0444 file, getxattr of a file of mode 0,
# readlink, statfs and listxattr in a folder of mode 0, chdir to it, fgetxattr and fremovexattr with no r or w. The modes stay. Without it: EACCES.
check root-more-calls python3 'mkdir rm; python3 -c "
import os
os.makedirs(\"rm/a/d\"); os.mkdir(\"rm/b\"); os.chmod(\"rm/a/d\", 0o555); os.rename(\"rm/a/d\", \"rm/b/d\")
f = open(\"rm/t\", \"w\"); f.write(\"abc\"); f.close(); os.chmod(\"rm/t\", 0o444); os.truncate(\"rm/t\", 1); os.setxattr(\"rm/t\", \"user.a\", b\"1\"); os.chmod(\"rm/t\", 0)
x = os.getxattr(\"rm/t\", \"user.a\"); os.mkdir(\"rm/z\"); os.symlink(\"q\", \"rm/z/l\"); open(\"rm/z/l2\", \"w\").close(); open(\"rm/w\", \"w\").close(); os.chmod(\"rm/z\", 0); l = os.readlink(\"rm/z/l\"); os.chdir(\"rm/z\")
os.chdir(\"../..\"); s = os.statvfs(\"rm/z/l2\").f_bsize > 0; ls = os.listxattr(\"rm/z/l2\"); os.setxattr(\"rm/w\", \"user.a\", b\"1\"); os.chmod(\"rm/w\", 0o200)
f = os.open(\"rm/w\", os.O_WRONLY); g = os.getxattr(f, \"user.a\"); os.chmod(\"rm/w\", 0o400); os.removexattr(f, \"user.a\")
print(x.decode(), l, s, type(ls).__name__, g.decode())"; echo $(stat -c %a rm/b/d rm/t rm/z rm/w)' '^1 q True list 1 555 0 0 400'
check symlink-owner - 'rm -f sl; ln -s nowhere sl; chown -h 1:2 sl; a=$(stat -c %u:%g sl); chown -h 3 sl; b=$(stat -c %u:%g sl); chown -h 0:0 sl; echo $a $b $(stat -c %u:%g sl)' '^1:2 3:2 0:0'
check symlink-owner-user su 'rm -f /tmp/sln; su nobody -s /bin/sh -c "ln -s x /tmp/sln"; stat -c %U /tmp/sln; rm -f /tmp/sln' '^nobody'
check symlink-owner-opath python3 'rm -f so sl2; echo a > so; ln -s so sl2; python3 -c "
import ctypes,os
l=ctypes.CDLL(None,use_errno=True); fd=os.open(\"sl2\",os.O_PATH|os.O_NOFOLLOW)
r=l.syscall(54,fd,b\"\",7,8,0x1000); print(r,os.lstat(\"sl2\").st_uid,os.lstat(\"sl2\").st_gid,os.stat(\"so\").st_uid)"' '^0 7 8 0'
# A FIFO keeps its owner too (the store of sym_set). A new name in a setgid folder gets the group of the folder; a new folder gets
# S_ISGID (Linux). Without it: root (LTP open10, creat08, mkdir02, mknod03 to mknod05, mknod08).
check fifo-owner mkfifo 'rm -f pf; mkfifo pf; chown 5:6 pf; stat -c %u:%g pf' '^5:6'
check setgid-dir-group mkfifo 'rm -rf sg; mkdir sg; chown 0:11 sg; chmod 2775 sg; touch sg/f; mkdir sg/d; mkfifo sg/p; ln -s x sg/l; echo $(stat -c %g sg/f sg/d sg/p sg/l) $(stat -c %A sg/d | cut -c7)' '^11 11 11 11 [sS]'
# Old bugs that LTP found (2026-11-17). A file with no read for the owner shows its stored owner (stat01); a folder 0400 of nobody is
# owned by nobody (fchdir03); a file in the middle of a path gives ENOTDIR, not EACCES (truncate03). Without it: root, EACCES, EACCES.
check ltp-owner-modes python3 'm=$(stat -c %a .); chmod 1777 .; python3 -c "
import os
os.setgid(65534); os.setuid(65534)
open(\"ltr\", \"w\").write(\"x\"); os.chmod(\"ltr\", 0o222); os.mkdir(\"ltd\", 0o400)
fd = os.open(\"ltd\", os.O_RDONLY); open(\"ltf\", \"w\").close()
try: os.truncate(\"ltf/x\", 0); e = 0
except OSError as x: e = x.errno
print(os.stat(\"ltr\").st_uid, os.stat(\"ltd\").st_uid, e)"; chmod $m .' '^65534 65534 20'
# chown clears S_ISUID, and S_ISGID when the group has x, also for root (chown02). Root chmods and touches a name in a folder with mode 0. Without it: 6770; EACCES.
check ltp-chown-chmod - 'echo x > ltc; chmod 6770 ltc; chown 1:1 ltc; mkdir lt0; echo x > lt0/f; chmod 0 lt0; echo $(stat -c %a ltc) $(chmod 640 lt0/f && echo chmod-ok) $(touch -d @0 lt0/f && echo touch-ok); chmod 700 lt0/.; stat -c %a lt0; chmod 755 lt0' '^770 chmod-ok touch-ok 700'
# Root: access of a name in a folder with no x, and unlinkat(dirfd, name) in a folder 0444 (LTP access01 and its cleanup). Without it: EACCES.
check ltp-root-noexec-dir python3 'mkdir lta; echo a > lta/f; echo b > lta/g; chmod 0444 lta; python3 -c "import os
fd = os.open(\"lta\", os.O_RDONLY | os.O_DIRECTORY)
print(os.access(\"lta/f\", os.W_OK), end=\" \"); os.unlink(\"g\", dir_fd=fd); print(\"unlinked\")"; chmod 755 lta' '^True unlinked'
# A fake user with no x on a folder of the path: chown gives EACCES, not EPERM (LTP chown04).
check ltp-chown-order python3 'mkdir ltx; echo a > ltx/f; chmod 0700 ltx; python3 -c "import os
os.setgid(65534); os.setuid(65534)
try: os.chown(\"ltx/f\", 65534, 65534); print(\"ok\")
except OSError as e: print(e.errno)"; chmod 755 ltx' '^13'
check root-only-calls python3 'python3 -c "
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
print(libc.sethostname(b\"fr-test\", 7), libc.setfsuid(0))
"' '^0 0'
check walk-missing - 'echo a > wf; cat nowhere/../wf 2>&1' 'No such file'
check walk-file - 'echo a > wf; cat wf/../wf 2>&1' 'Not a directory'
check walk-ok - 'echo a > wf; mkdir wd; cat wd/../wf; test -f /usr/../etc/hostname && echo yes' '^a yes'
check openat2-noresolve gcc 'printf "#include <unistd.h>\n#include <fcntl.h>\n#include <stdint.h>\n#include <sys/syscall.h>\nstruct h { uint64_t f, m, r; };\nint main(){ struct h h = {0, 0, 4}; long fd = syscall(437, AT_FDCWD, \"/etc/os-release\", &h, sizeof h); printf(\"%%s\\n\", fd >= 0 ? \"openat2-ok\" : \"openat2-fail\"); return 0; }\n" > o2.c; sed -i "1i #include <stdio.h>" o2.c; gcc o2.c -o o2 && ./o2' 'openat2-ok'
check vfork-ids python3 'python3 -c "
import os
os.setresuid(0, 1000, 0)
p = os.posix_spawn(\"/bin/true\", [\"true\"], os.environ, resetids=True); os.waitpid(p, 0)
print(os.geteuid())
"' '^1000'
# The ids and the root belong to a process: a fork child of a child that dropped root stays that user; a vfork child that sets its ids or its root
# leaves its parent alone. Without it: root again; the parent was uid 1000 and saw the new root.
check ids-root-processes gcc 'mkdir -p vcr/in; cat > irp.c <<EOF
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/wait.h>
int main(void) {
  struct stat s; volatile int in = 9; int c[2]; pipe(c);
  if (!vfork()) { setresuid(1000, 1000, 1000); _exit(0); } wait(0); int me = getuid();
  if (!vfork()) { chroot("vcr"); chdir("/"); in = stat("/in", &s); _exit(0); } wait(0); int out = stat("/etc/passwd", &s);
  gid_t g = 0; setgroups(1, &g);
  if (!fork()) { setresuid(1000, 1000, 1000); if (!fork()) { usleep(50000); int r[2] = {getuid(), setresuid(0, 0, 0)}; write(c[1], r, sizeof r); _exit(0); } _exit(0); }
  int r[2]; read(c[0], r, sizeof r); printf("%d %d %d %d %d", me, in, out, r[0], r[1]); return 0;
}
EOF
gcc -w -o irp irp.c && ./irp' '^0 0 0 1000 -1'
# After a chroot, the listing of the new root hides its own store. Without it: .l2s was in the list.
check chroot-store-hidden python3 'mkdir -p csr/d; python3 -c "
import os
os.listdir(\"/\"); os.chroot(\"csr\"); os.chdir(\"/\"); open(\"a\", \"w\").close(); os.link(\"a\", \"b\"); print(sorted(x for x in os.listdir(\"/\") if len(x) < 5), os.path.isdir(\"/.l2s\"))"' "^\['a', 'b', 'd'\] True"
check dev-listing - 'ls /dev | grep -cx -e null -e zero -e shm -e fd' '^4'
check proc-sys-uname - '[ "$(cat /proc/sys/kernel/hostname)" = "$(uname -n)" ] && [ "$(cat /proc/sys/kernel/osrelease)" = "$(uname -r)" ] && [ "$(cat /proc/sys/kernel/ostype)" = Linux ] && test -r /proc/sys/kernel/hostname && stat -c "same %a %U" /proc/sys/kernel/hostname' '^same 644 root'
check mounts-small - 'wc -l < /proc/self/mountinfo; wc -l < /proc/mounts; df / 2>&1 | tail -1 | cut -c1-20' '^6 6'
# The made files of /proc by a link (/etc/mtab) and by a relative path. Without it: the 177 mounts of the phone, and the real uid.
check proc-relative - 'ln -sf /proc/self/mounts mtb; wc -l < mtb; cd /proc; grep -c "^Uid:.0.0" self/status; cd self; wc -l < mounts' '^6 1 6'
# /proc/self/root is the root of the Linux system, and stat of a relative name in /proc/sys/kernel works. Without it: EACCES.
check proc-self-root - 'ls /proc/self/root | grep -c "^etc$"; cmp /proc/self/root/etc/passwd /etc/passwd && readlink /proc/self/root; cd /proc/sys/kernel; stat -c %a hostname' '^1 / 644'
check mounts-root-type - 'head -1 /proc/mounts | cut -d" " -f1,3; df / | tail -1 | cut -d" " -f1' '^/dev/root (f2fs|ext4|btrfs|xfs) /dev/root'
# A fake /proc file (maps, status) of a process with a closed stdin is fd 0. Without it: the memfd stayed on fd 0 and the real file opened.
check proc-fake-fd0 python3 'exec 0<&-; python3 -c "import os
try: os.fstat(0); print(\"open\")
except OSError as e: print(\"closed\", e.errno)"; grep ^Uid: /proc/self/status | cut -f2' '^closed 9 0'
check ld-library-path gcc 'mkdir -p ll; echo "int zzq(void){return 7;}" > zz.c; gcc -shared -fPIC zz.c -o ll/libzzq.so; echo "int zzq(void); int main(void){return zzq() == 7 ? 0 : 1;}" > ldt.c; gcc ldt.c -o ldt -Lll -lzzq; ./ldt 2>&1 | head -1 | cut -c1-30; LD_LIBRARY_PATH=$PWD/ll ./ldt && echo lp-ok' 'lp-ok'
check ld-library-path-child gcc 'LD_LIBRARY_PATH=/x/y sh -c "bash -c \"printenv LD_LIBRARY_PATH\""' '^/x/y'
check ld-preload - 'mkdir -p ll; cp /usr/lib/aarch64-linux-gnu/libz.so.1 ll/libzz.so; LD_PRELOAD=$PWD/ll/libzz.so /bin/true 2>&1; LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libm.so.6 /bin/true 2>&1; echo pre-ok' '^pre-ok'
check cp-a-dir - 'mkdir cpd; echo a > cpd/x; cp -a cpd cpd2 && diff -r cpd cpd2 && echo cp-a-ok' 'cp-a-ok'
check spawn-leak python3 'python3 -c "
import os
def vm():
    for l in open(\"/proc/self/status\"):
        if l.startswith(\"VmSize\"): return int(l.split()[1])
a = vm()
for i in range(200):
    p = os.posix_spawn(\"/bin/true\", [\"true\"], os.environ); os.waitpid(p, 0)
print(\"ok\" if vm() - a < 2500 else \"leak\", vm() - a)
"' '^ok'
# uv: the cache folder goes (rm -rf), the venv keeps its links
check hardlink-rmdir - 'mkdir -p hc hv; echo a > hc/f; ln hc/f hv/f; rm -rf hc; cat hv/f' '^a'
check cp-a-folder - 'mkdir -p cps/d cpd; echo a > cps/d/f; cp -a cps/. cpd/ && cat cpd/d/f' '^a *$'
check rename - 'echo a > r1; mv r1 r2; cat r2; ls r1 2>&1' 'a.*(No such|cannot)'
check tmpfile-python - 'python3 -c "import tempfile; f=tempfile.TemporaryFile(); f.write(b\"x\"); f.seek(0); print(f.read())"' "b'x'"
check flock - 'python3 -c "import fcntl; f=open(\"lk\",\"w\"); fcntl.flock(f,fcntl.LOCK_EX); print(\"locked\")"' 'locked'
check proc-self-exe - 'readlink /proc/self/exe' '/'
check unix-socket python3 'python3 -c "
import socket,os
p=\"/tmp/compat-s.$$\"
s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1)
c=socket.socket(socket.AF_UNIX); c.connect(p); a,_=s.accept(); c.send(b\"hi\"); print(a.recv(2)); os.unlink(p)"' "b'hi'"
check unix-socket-long python3 'python3 -c "
import socket,os
d=\"/tmp/\"+\"x\"*80; os.makedirs(d, exist_ok=True); p=d+\"/\"+\"y\"*20
s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1)
c=socket.socket(socket.AF_UNIX); c.connect(p); a,_=s.accept(); c.send(b\"hi\"); print(a.recv(2)); os.unlink(p); os.rmdir(d)"' "b'hi'"
check unix-sockname python3 'python3 -c "
import socket,os
s=socket.socket(socket.AF_UNIX); s.bind(\"/tmp/compat-n.$$\"); print(s.getsockname()); os.unlink(\"/tmp/compat-n.$$\")"' '^/tmp/compat-n'
check proc-comm - 'sleep 2 & p=$!; sleep 0.3; cat /proc/$p/comm; kill $p' '^sleep'
check proc-cmdline - 'sleep 3 & p=$!; sleep 0.3; tr "\0" " " < /proc/$p/cmdline; kill $p' '^sleep 3'
check pgrep-f pgrep 'sleep 7.5 & p=$!; sleep 0.3; pgrep -f "sleep 7.5"; kill $p' '^[0-9]'
check fexecve python3 'python3 -c "import os; fd=os.open(\"/usr/bin/git\", os.O_RDONLY); os.execve(fd, [\"git\", \"--version\"], {})"' 'git version'
# execve of a bare name runs the file in the working folder, as on Linux (a relative path). Without it: the loader of the old path searched
# it as a library ("cannot open shared object file"; LTP creat07).
check stat-slash - 'rm -rf ssf ssd ssl ssk; touch ssf; mkdir ssd; ln -s ssf ssl; ln -s ssd ssk; stat -c %n ssl/ 2>&1 | grep -c "Not a directory"; stat -c %F ssk/' '^1 directory'
check chown-ctime python3 'rm -f cct cctl; touch cct; ln -s cct cctl; python3 -c "
import os, time
a = os.stat(\"cct\").st_ctime_ns; time.sleep(1.1); os.chown(\"cct\", 0, 0)
print(os.stat(\"cct\").st_ctime_ns > a)
try: os.chown(\"cctl/\", 0, 0); print(\"ok\")
except OSError as e: print(e.errno)"' '^True 20'
check open-excl-link python3 'rm -f oel oet; ln -s oet oel; python3 -c "
import os
try: os.open(\"oel\", os.O_WRONLY | os.O_CREAT | os.O_EXCL); print(\"made\")
except OSError as e: print(e.errno)"; ls oet 2>&1 | grep -c "No such"' '^17 1'
check exec-no-x python3 'printf "#!/bin/sh\necho ran\n" > nx.sh; chmod 644 nx.sh; python3 -c "
import os
for p in (\"./nx.sh\", \".\"):
    try: os.execv(p, [p])
    except OSError as e: print(e.errno)"' '^13 13'
check access-empty-path gcc 'printf "#define _GNU_SOURCE\n#include <stdio.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <sys/syscall.h>\nint main(void) { int a = open(\"/bin/sh\", O_PATH), b = open(\"ae.c\", O_PATH); printf(\"%%ld %%ld\\\\n\", syscall(SYS_faccessat2, a, \"\", X_OK, AT_EMPTY_PATH), syscall(SYS_faccessat2, b, \"\", X_OK, AT_EMPTY_PATH)); return 0; }\n" > ae.c && gcc -o ae ae.c && ./ae' '^0 -1'
check exec-bare-name gcc 'printf "#include <stdio.h>\nint main(void) { puts(\"bare-ok\"); return 0; }\n" > yb.c && gcc -o yb yb.c && python3 -c "import os; os.execv(\"yb\", [\"yb\"])"' '^bare-ok'
check mknod-dev - 'mknod nd c 1 3 && echo mknod-ok' 'mknod-ok'
check cp-reflink - 'echo a > rf; cp --reflink=always rf rg 2>&1; cp --reflink=auto rf rh && cat rh' '[Nn]ot supported.*a'
check groupadd groupadd 'groupadd -g 4242 compatg && getent group compatg; groupdel compatg' 'compatg'
check sysv-ipc python3 'python3 "$SYSV" 2>&1 | tail -1' '^34 passed, 0 failed'
# stat and cat of /proc/sysvipc/shm (uutils cat stats first). Without it: ENOENT.
check sysvipc-cat - 'cat /proc/sysvipc/shm | head -1 | cut -c1-25; stat -c %A /proc/sysvipc/sem' 'key +shmid.* -r--r--r--'
check chown-stored - 'echo a > co; chown 1234:5678 co; stat -c %u:%g co; chown 0:0 co; stat -c %u:%g co' '1234:5678 0:0'
check root-override - 'echo a > rw; chmod 444 rw; echo b > rw; cat rw; mkdir rd; chmod 555 rd; touch rd/x && ls rd; chmod 755 rd' 'b x'
check fake-user runuser 'runuser -u nobody -- sh -c "id -u; touch /tmp/compat-fu.$$; stat -c %u /tmp/compat-fu.$$"; rm -f /tmp/compat-fu.$$' '65534 65534'
# With FR_DAC=1 (a system that keeps its modes): the rights of a fake user. Without it the kernel allows all: SKIP.
if [ "${FR_DAC:-}" = 1 ]; then
# A fake user: chmod of a file whose group it is not in drops S_ISGID; chown of a file of the phone (/dev/null) and lchown of a link of
# root give EPERM (Linux). Without it: S_ISGID stayed, both chowns gave 0 (LTP chmod05, fchmod05, fchownat03, lchown02).
check user-chmod-sgid runuser 'rm -rf /tmp/cs.$$; mkdir /tmp/cs.$$; chown nobody:11 /tmp/cs.$$; runuser -u nobody -- chmod 2777 /tmp/cs.$$; stat -c %a /tmp/cs.$$; rm -rf /tmp/cs.$$' '^777'
check user-chown-foreign runuser 'rm -f /tmp/lo.$$; ln -s x /tmp/lo.$$; runuser -u nobody -- sh -c "chown nobody /dev/null 2>/dev/null; echo \$?; chown -h nobody /tmp/lo.$$ 2>/dev/null; echo \$?"; rm -f /tmp/lo.$$' '^1 1'
# A fake user: mknod of a device is EPERM, O_NOATIME on a file of root is EPERM (Linux). Without it: an empty file, and 0 (LTP mknod07, open02).
check user-mknod-noatime python3 'runuser -u nobody -- python3 -c "
import os
for f in (lambda: os.mknod(\"/tmp/un.%d\" % os.getpid(), 0o20600, os.makedev(1, 3)), lambda: os.open(\"/etc/hostname\", os.O_RDONLY | os.O_NOATIME)):
  try: f(); print(\"ok\", end=\" \")
  except OSError as e: print(e.errno, end=\" \")"' '^1 1'
# A folder that one uid passed is not open to the next uid of the process. Without it: uid 2000 read a file in a 0700 folder of uid 1000.
check user-walk-cache python3 'mkdir -m 700 uwc; echo x > uwc/f; echo y > uwc/g; chmod 644 uwc/f uwc/g; chown 1000 uwc; chmod 755 .; python3 -c "
import os
os.setresuid(0, 1000, 0); a = open(\"$W/uwc/f\").read().strip(); os.seteuid(0); os.setresuid(0, 2000, 0)
try: print(a, open(\"$W/uwc/g\").read())
except OSError as e: print(a, e.errno)"' '^x 13'
check user-rights runuser 'runuser -u nobody -- sh -c "(echo x > /etc/compat-no-$$) 2>/dev/null || echo w-no; cat /etc/shadow >/dev/null 2>&1 || echo r-no; ls /root >/dev/null 2>&1 || echo x-no; head -c4 /etc/passwd; echo; touch /tmp/compat-ur.$$ && rm /tmp/compat-ur.$$ && echo own-ok" | tr "\n" " "' 'w-no r-no x-no root own-ok'
# A relative path needs x on the working folder and after it, not above it (Linux). Without it: EACCES under /root (mode 0700).
check user-cwd-relative runuser 'rm -rf /root/cr.$$; mkdir -m 755 /root/cr.$$; chown nobody /root/cr.$$; echo hi > /root/cr.$$/f; chmod 644 /root/cr.$$/f; cd /root/cr.$$ && runuser -u nobody -- sh -c "cat f; cat /root/cr.$$/f 2>/dev/null || echo abs-no; touch g 2>/dev/null || echo new-no" | tr "\n" " "; cd /; rm -rf /root/cr.$$' '^hi abs-no $'
fi
check tcp-loopback python3 'python3 -c "
import socket
s=socket.socket(); s.bind((\"127.0.0.1\",0)); s.listen(1)
c=socket.socket(); c.connect(s.getsockname()); a,_=s.accept(); c.send(b\"ok\"); print(a.recv(2))"' "b'ok'"
check threads-python python3 'python3 -c "
import threading
r=[]
t=[threading.Thread(target=lambda i=i: r.append(i)) for i in range(50)]
[x.start() for x in t]; [x.join() for x in t]; print(len(r))"' '^50'
check fork-python python3 'python3 -c "
import multiprocessing as m
with m.Pool(4) as p: print(sum(p.map(abs,range(20))))"' '190'
check sqlite python3 'python3 -c "
import sqlite3; c=sqlite3.connect(\"t.db\"); c.execute(\"create table a(x)\"); c.execute(\"insert into a values(1)\"); c.commit(); print(c.execute(\"select * from a\").fetchall())"' '\[\(1,\)\]'
check ctypes python3 'python3 -c "import ctypes; print(ctypes.CDLL(None).getpid()>0)"' 'True'
check netifaces node 'node -e "console.log(Object.keys(require(\"os\").networkInterfaces()).join())"' 'lo'

# Tools
check git git 'git init -q r && cd r && echo a > f && git add f && git -c user.name=t -c user.email=t@t commit -qm m && git log --oneline | wc -l' '^1'
check git-clone-local git 'git init -q a && cd a && echo a > f && git add f && git -c user.name=t -c user.email=t@t commit -qm m && cd .. && git clone -q a b && ls b' '^f'
# A text of 300 MB (Codex 0.180): a svc in its middle is out of the reach of every stub area, and goes over two hops in the padding. Without it:
# the call went to the phone path. The registers and the way back are checked too (x1 to x17 stay).
check far-sites gcc 'printf "%s\n" ".text" ".globl _start" "_start: adrp x9, mid; add x9, x9, :lo12:mid; blr x9; mov x19, x0; adrp x9, mid2; add x9, x9, :lo12:mid2; blr x9; add x19, x19, x0; mov x0, #1; adr x1, ok; mov x2, #3; cmp x19, #0; b.eq 1f; adr x1, no" "1: mov x8, #64; svc #0; mov x0, #0; mov x8, #94; svc #0" "ok: .ascii \"ok\\n\"" "no: .ascii \"no\\n\"" ".balign 4" "ret" ".skip 150<<20" "path: .asciz \"/etc/os-release\"" ".balign 4" ".macro T" "mov x17, #17" "mov x16, #16" "mov x7, #7" "mov x0, #-100" "adrp x1, path" "add x1, x1, :lo12:path" "mov x2, #4" "mov x3, #0" "mov x8, #48" "svc #0" "sub x17, x17, #17" "sub x16, x16, #16" "sub x7, x7, #7" "orr x0, x0, x17" "orr x0, x0, x16" "orr x0, x0, x7" "ret" ".endm" "mid: T" ".skip 4096" "mid2: T" ".skip 80<<20" "ret" ".rept 9; ret; nop; nop; nop; .endr" ".skip 70<<20" "ret" > far.s; gcc -nostdlib -static -o far far.s && FR_DEBUG=1 ./far 2>&1; rm -f far far.s' '^ok'
# A signal in the middle of a hooked call finds x28 as the program left it: Go reads its goroutine there. Without it: a static Go program
# (TypeScript 7) dies with SIGSEGV in 1 of 7 runs.
check svc-x28 gcc 'printf "%s\n" "#include <signal.h>" "#include <sys/time.h>" "#include <ucontext.h>" "#include <unistd.h>" "#define G 0x1234567L" "static volatile int n, bad;" "static void on(int s, siginfo_t *i, void *u) { n++; if (((ucontext_t *)u)->uc_mcontext.regs[28] != G) bad++; }" "int main(void) {" " struct sigaction a = { .sa_sigaction = on, .sa_flags = SA_SIGINFO | SA_RESTART }; sigaction(SIGALRM, &a, 0);" " struct itimerval t = { { 0, 100 }, { 0, 100 } }; setitimer(ITIMER_REAL, &t, 0);" " __asm__ volatile(\"mov x28, %0\" : : \"r\"(G));" " while (n < 4000) { register long x8 __asm__(\"x8\") = 56, x0 __asm__(\"x0\") = -100, x2 __asm__(\"x2\") = 0, x3 __asm__(\"x3\") = 0; register const char *x1 __asm__(\"x1\") = \"/etc/none/none\"; __asm__ volatile(\"svc #0\" : \"+r\"(x0) : \"r\"(x1), \"r\"(x2), \"r\"(x3), \"r\"(x8) : \"memory\"); }" " return write(1, bad ? \"bad\\n\" : \"ok\\n\", bad ? 4 : 3) < 0; }" > x28.c; gcc -O2 -ffixed-x28 -o x28 x28.c && ./x28; rm -f x28 x28.c' '^ok'
# openat2 with RESOLVE_BENEATH (GNU tar 1.35): a name inside opens, a link that leads out gives EXDEV. On a kernel before 5.6 fastroot does it itself.
check openat2-beneath python3 'mkdir -p ob/in; echo a > ob/in/f; echo s > obs; ln -sf ../obs ob/out; python3 -c "import ctypes,os,struct
L=ctypes.CDLL(None,use_errno=True); d=os.open(\"ob\",0); h=struct.pack(\"QQQ\",0,0,8)
o=lambda p: L.syscall(437,d,p,h,ctypes.c_size_t(24)) >= 0 or ctypes.get_errno()
print(o(b\"in/f\"), o(b\"out\"), o(b\"none\"))"' '^True 18 2'
# The same for a name that is a hard link (a link to the store on disk), and NO_XDEV. Without it: EXDEV, ENOENT, ELOOP, EXDEV.
check openat2-hardlink python3 'mkdir -p oh/in; echo a > oh/f; ln -f oh/f oh/in/h; python3 -c "import ctypes,os,struct
L=ctypes.CDLL(None,use_errno=True); d=os.open(\"oh\",0)
o=lambda p,f,r: L.syscall(437,d,p,struct.pack(\"QQQ\",f,0,r),ctypes.c_size_t(24)) >= 0 or ctypes.get_errno()
print(o(b\"in/h\",0,8), o(b\"/in/h\",0,16), o(b\"in/h\",0x8000,8), o(b\"in/h\",0,1), o(b\"../oh/f\",0,8))"' '^True True True True 18'
# openat2 follows the rules of openat: the made files of /proc, the root override, the owner of a new file. Without it: the real uid, EACCES, root.
check openat2-rules python3 'umask 022; chmod 755 .; echo a > o0; chmod 0 o0; mkdir -m 777 od; python3 -c "import ctypes,os,struct
L=ctypes.CDLL(None,use_errno=True)
def o(p,f,m,r):
    n=L.syscall(437,-100,p,struct.pack(\"QQQ\",f,m,r),ctypes.c_size_t(24)); return n if n >= 0 else -ctypes.get_errno()
f=o(b\"/proc/self/status\",0,0,0); print([l for l in os.read(f,4096).split(b\"\\n\") if l[:4]==b\"Uid:\"][0].split()[1].decode(), o(b\"o0\",0,0,0) > 0, o(b\"o0\",0,0,8) > 0, o(b\"o0\",0,0,4) > 0, o(b\"o0\",0,1,0), end=\" \")
os.setresgid(1000,1000,1000); os.setresuid(1000,1000,1000)
for r in (0,4,8): print(os.fstat(o(b\"od/n%d\" % r,0o102,0o644,r)).st_uid, end=\" \")"; stat -c "%a %u" o0 od/n8 | tr "\n" " "' '^0 True True True -22 1000 1000 1000 0 0 644 1000'
check tar - 'echo a > f; tar cf a.tar f && tar xf a.tar -C . && tar tf a.tar' '^f'
check gzip gzip 'echo hello | gzip | gunzip' 'hello'
check curl-https curl 'curl -sI https://example.com | head -1' 'HTTP'
check ssh ssh 'ssh -V' 'OpenSSH'
check tmux tmux 'tmux -V' 'tmux'
check rg rg 'echo abc | rg b' 'abc'
check jq jq 'echo {\"a\":1} | jq .a' '^1'
check fish fish 'fish -c "echo fish-ok"' 'fish-ok'
check apt apt-get 'apt-get --version | head -1' 'apt'
check gh gh 'gh --version | head -1' 'gh version'
# FR_KEXEC=1: the launcher maps the program and its loader, the hook patches each new text. A new thread of gh started an unpatched
# set_robust_list (the text copy merged with the hook stack, and SELinux refused R|X)
check kexec-thread-start gh 'FR_KEXEC=1 sh -c "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do gh --version >/dev/null || exit 1; done; echo ok"' '^ok'
# gdb finds libc now and prints 2 lines about libthread_db, as on Linux: the last line holds the result
check kexec-gdb gdb 'FR_KEXEC=1 sh -c "gdb -q -batch -ex run --args /bin/true" 2>&1 | tail -1' 'exited normally'
check ffmpeg ffmpeg 'ffmpeg -loglevel error -f lavfi -i testsrc=d=1:s=64x64 -y o.mp4 && ls -s o.mp4' 'o.mp4'
check vlc vlc 'vlc --version | head -1' 'VLC'
check firefox firefox 'firefox --version' 'Firefox'
check gcc gcc 'printf "int main(){return 7;}" > t.c; gcc t.c -o t && ./t; echo rc=$?' 'rc=7'
check make make 'make --version | head -1' 'Make'
# A child of make or of posix_spawn has a small stack: the execve hook must stay small (01509fc)
check make-child make 'printf "all:\n\t@printf \"int main(){return 0;}\" > m.c; cc m.c -o m && ./m && echo child-ok\n" > Mk; make -f Mk' 'child-ok'
# A patched svc changes only x0 and no condition flag, as the real one: Bun (LLVM) keeps values in x16 and x17 across a syscall. Without it: the stub used
# them, and Claude Code read no file above 256 KB (a chat resume or a picture failed with EINTR).
check svc-regs gcc 'cat > regs.c <<EOF
#include <stdio.h>
int main(void) {
  register long x0 __asm__("x0") = -100; register const char *x1 __asm__("x1") = "/etc/hostname";
  register long x2 __asm__("x2") = 0; register long x8 __asm__("x8") = 56;
  register long x16 __asm__("x16") = 0x1616; register long x17 __asm__("x17") = 0x1717;
  const char *p = x1; unsigned long fl = 0xf0000000;
  __asm__ volatile("msr nzcv, %4\n\tsvc #0\n\tmrs %4, nzcv" : "+r"(x0), "+r"(x1), "+r"(x16), "+r"(x17), "+r"(fl) : "r"(x2), "r"(x8) : "memory", "cc");
  puts(x16 == 0x1616 && x17 == 0x1717 && x1 == p && x0 >= 0 && fl == 0xf0000000 ? "regs-ok" : "regs-bad");
  return 0;
}
EOF
cc -O1 regs.c -o regs && ./regs' 'regs-ok'
# A program whose program headers lie at the end of the file, with a loader and static (the old path runs a static program with the launcher of the
# app). Without it: "launch: program headers out of reach".
cat > pfar.py <<'EOF'
import os, struct, sys
b = bytearray(open(sys.argv[1], "rb").read()); o, = struct.unpack_from("Q", b, 32); n, = struct.unpack_from("H", b, 56)
t = bytes(b[o:o + 56 * n]); b += bytes(-len(b) % 8 + 20480); struct.pack_into("Q", b, 32, len(b)); open(sys.argv[2], "wb").write(b + t); os.chmod(sys.argv[2], 0o755)
EOF
check phdr-far gcc 'printf "#include <stdio.h>\nstatic __thread int t = 7;\nint main(void) { printf(\"far-%%d\", t); return 0; }\n" > pf.c; gcc -o pf2 pf.c && python3 pfar.py pf2 pf2x && ./pf2x' '^far-7'
[ "${FR_KEXEC:-}" = 0 ] || check phdr-far-static gcc 'printf "void _start(void) { register long a __asm__(\"x0\") = 1, b __asm__(\"x1\") = (long)\"far-ok\", c __asm__(\"x2\") = 6, n __asm__(\"x8\") = 64; __asm__ volatile(\"svc 0\" : \"+r\"(a) : \"r\"(b), \"r\"(c), \"r\"(n)); a = 0; n = 94; __asm__ volatile(\"svc 0\" : : \"r\"(a), \"r\"(n)); }\n" > ps.c; gcc -O1 -static -nostdlib -o ps1 ps.c && python3 pfar.py ps1 ps1x && ./ps1x' '^far-ok'
# Sites whose call number the scan must not guess (scan.h): two calls that share one svc, ldrsw x8, ldp with x8 second. Without it: a native path.
check svc-shapes gcc 'cat > shp.c <<EOF
#include <stdio.h>
__asm__(".text\n"
"sa: mov x8,x3\n mov x8,#56\n b 1f\n mov x8,#172\n1: svc #0\n ret\n"
"sb: mov x8,#172\n adr x9,n1\n ldrsw x8,[x9]\n svc #0\n ret\n"
"sd: mov x8,#172\n adr x9,n2\n ldp x9,x8,[x9]\n svc #0\n ret\n"
".align 3\nn1: .word 56,0\nn2: .quad 0,56\n");
long sa(long, const char *, long), sb(long, const char *, long), sd(long, const char *, long);
int main(void) { const char *p = "/etc/debian_version"; printf("%d %d %d", sa(-100, p, 0) >= 0, sb(-100, p, 0) >= 0, sd(-100, p, 0) >= 0); return 0; }
EOF
gcc -w -o shp shp.c && ./shp' '^1 1 1'
# The hook stacks of a thread. spin: calls that signal handlers with hooked calls interrupt, 2 signals (Without it: SIGSEGV within a second, the stub
# gave the stack back while it was still on it). jump: siglongjmp out of a blocked call (Without it: a hang after 3 jumps). dead: threads that end
# inside the hook (Without it: the next owners of their stacks started at a wrong depth and hung).
cat > hst.c <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
static int sv[2]; static ino_t want; static volatile long bad; static volatile int in, done; static sigjmp_buf jb;
static void chk(void) { struct stat s; int e = errno; if (stat("/etc/passwd", &s) || s.st_ino != want) bad++; errno = e; }
static void on(int s) { (void)s; chk(); }
static void jump(int s) { (void)s; siglongjmp(jb, 1); }
static void quit(int s) { (void)s; pthread_exit(0); }
static void act(int s, void (*h)(int)) { struct sigaction a = {.sa_handler = h}; sigaction(s, &a, 0); }
static int eintr(void) { char b; ssize_t r = recv(sv[0], &b, 1, 0); return r < 0 && errno == EINTR; }
static void *wt(void *a) { (void)a; in = 1; done = eintr() ? 1 : 2; return 0; }
int main(int c, char **v) {
  struct stat s; (void)c; stat("/etc/passwd", &s); want = s.st_ino; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  if (v[1][0] == 's') {
    act(SIGUSR1, on); act(SIGUSR2, on);
    for (int i = 0; i < 2; i++) {
      struct sigevent e = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = i ? SIGUSR2 : SIGUSR1}; timer_t t;
      struct itimerspec p = {{0, 200000 + i * 70000}, {0, 200000}}; timer_create(CLOCK_MONOTONIC, &e, &t); timer_settime(t, 0, &p, 0);
    }
    for (time_t e = time(0) + 4; time(0) < e;) chk();
    printf("bad %ld\n", bad);
  } else if (v[1][0] == 'j') {
    act(SIGALRM, jump);
    for (volatile int i = 0; i < 20; i++) if (!sigsetjmp(jb, 1)) { ualarm(2000, 0); eintr(); }
    act(SIGALRM, on); ualarm(5000, 0); printf("eintr %d\n", eintr());
  } else {
    int hung = 0; act(SIGUSR2, quit); act(SIGUSR1, on);
    for (int i = 0; i < 15000; i++) { pthread_t t; in = 0; pthread_create(&t, 0, wt, 0); while (!in) sched_yield(); usleep(30); pthread_kill(t, SIGUSR2); pthread_join(t, 0); }
    for (int i = 0; i < 20; i++) {
      pthread_t t; in = done = 0; pthread_create(&t, 0, wt, 0); while (!in) usleep(100);
      usleep(20000); pthread_kill(t, SIGUSR1); for (int k = 0; k < 200 && !done; k++) usleep(1000);
      if (done) pthread_join(t, 0); else hung++;
    }
    printf("hung %d\n", hung); fflush(stdout); _exit(0);
  }
}
EOF
check hook-stack-spin gcc 'gcc -w -pthread -o hst hst.c && ./hst spin' '^bad 0'
check hook-stack-jump gcc 'gcc -w -pthread -o hst hst.c && timeout 5 ./hst jump' '^eintr 1'
check hook-stack-dead gcc 'gcc -w -pthread -o hst hst.c && timeout 60 ./hst dead' '^hung 0'
# How far below its sp a path call of a new thread writes before the hook has a stack of its own. A goroutine stack can have 600 bytes left at a
# syscall (a static program uses more here than this one). Without it: 464, and a Go program died with "unexpected return pc", about 1 run in 50.
cat > use.c <<'EOF'
#include <stdio.h>
#include <pthread.h>
#include <string.h>
// How far below its sp a raw path call of a new thread writes (the hook must leave a small stack before it works).
static long call(const char* p, char* mem, long n) {
  register long x8 __asm__("x8") = 48, x0 __asm__("x0") = -100, x1 __asm__("x1") = (long)p, x2 __asm__("x2") = 0, x3 __asm__("x3") = 0;
  char* top = mem + n; // the call runs on this stack
  __asm__ volatile("mov x20, sp\n mov sp, %5\n svc #0\n mov sp, x20" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(top) : "x20", "memory", "cc");
  return x0;
}
static long worst;
static void* run(void* a) {
  static __thread char m[32768] __attribute__((aligned(16)));
  memset(m, 0x5a, sizeof m); call("/etc/hostname", m, sizeof m);
  long i = 0; while (i < (long)sizeof m && m[i] == 0x5a) i++;
  if ((long)sizeof m - i > worst) worst = sizeof m - i;
  return a;
}
int main(void) {
  for (int i = 0; i < 3000; i++) { pthread_t t; if (pthread_create(&t, 0, run, 0)) return 1; pthread_join(t, 0); }
  printf("stack %ld\n", worst);
}
EOF
check hook-stack-use gcc 'gcc -w -O1 -pthread -o use use.c && ./use' '^stack (3[0-9][0-9]|400) '
# pthread_cancel wakes a thread that waits in read, recv or recvmsg. Without it: the kernel started the call again, and a join waited for ever.
check cancel-blocked gcc 'cat > cb.c <<EOF
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
static int sv[2], clean;
static void cl(void *a) { clean++; }
static void *th(void *a) {
  char b; struct iovec v = {&b, 1}; struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
  pthread_cleanup_push(cl, 0);
  if (a == 0) read(sv[0], &b, 1); else if (a == (void *)1) recv(sv[0], &b, 1, 0); else recvmsg(sv[0], &m, 0);
  pthread_cleanup_pop(0); return 0;
}
int main(void) {
  int ok = 0; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  for (long i = 0; i < 3; i++) {
    pthread_t t; void *r = 0; struct timespec e; pthread_create(&t, 0, th, (void *)i); usleep(50000); pthread_cancel(t);
    clock_gettime(CLOCK_REALTIME, &e); e.tv_sec += 2; ok += !pthread_timedjoin_np(t, &r, &e) && r == PTHREAD_CANCELED;
  }
  printf("%d %d\n", ok, clean); fflush(stdout); _exit(0);
}
EOF
gcc -w -pthread -o cb cb.c && ./cb' '^3 3'
# The SIGSYS of a seccomp filter of the program goes to the handler of the program (Chromium and Firefox sandboxes), with the
# arguments of the program (not the path that the hook rewrote). Without it: fastroot dropped that handler and answered ENOSYS.
check sigsys-chain gcc 'cat > sc.c <<EOF
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <ucontext.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
static void h(int s, siginfo_t *si, void *u) {
  unsigned long long *r = ((ucontext_t *)u)->uc_mcontext.regs;
  if (si->si_syscall == 173 && si->si_errno == 5) r[0] = 42;
  else if (si->si_syscall == 56 && si->si_errno == 6) r[0] = strcmp((char *)r[1], "/etc/os-release") ? 44 : 43;
  else r[0] = 99;
}
int main(void) {
  struct sigaction a = {0}, o; a.sa_sigaction = h; a.sa_flags = SA_SIGINFO; sigaction(SIGSYS, &a, 0); sigaction(SIGSYS, 0, &o);
  struct sock_filter f[] = { BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 173, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 5), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 56, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 6), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
  struct sock_fprog p = {6, f};
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) { puts("no-filter"); return 1; }
  long x = syscall(173), y = syscall(56, AT_FDCWD, "/etc/os-release", O_RDONLY);
  printf("chain %ld %ld %d\n", x, y, o.sa_sigaction == h);
  return 0;
}
EOF
cc -O1 sc.c -o sc && ./sc' 'chain 42 43 1'
# A path call in a signal handler on a sigaltstack of 16 KB: the hook runs on a stack of its own (fr_switch). Without it: SIGSEGV, the hook
# needs about 17 KB. Many live threads: a thread with no entry in the stack table runs the hook on its own stack. Without it: exit 127.
check altstack-hook gcc 'cat > alt.c <<EOF
#include <stdio.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
static volatile int ok;
static void h(int s) { int fd = open("/etc/hostname", O_RDONLY); char b[8]; ok = fd >= 0 && read(fd, b, 8) > 0; close(fd); }
int main(void) {
  char *m = mmap(0, 4096 + 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mprotect(m, 4096, PROT_NONE);
  stack_t ss = {.ss_sp = m + 4096, .ss_size = 16384}; sigaltstack(&ss, 0);
  struct sigaction a = {0}; a.sa_handler = h; a.sa_flags = SA_ONSTACK; sigaction(SIGUSR1, &a, 0);
  raise(SIGUSR1);
  puts(ok ? "altstack-ok" : "altstack-bad"); return 0;
}
EOF
cc -O1 alt.c -o alt && ./alt' 'altstack-ok'
check threads-2100 python3 'python3 -c "
import threading,os
threading.stack_size(262144); b=threading.Barrier(2101); n=[0]; l=threading.Lock()
def f():
    b.wait(); os.stat(\"/etc/hostname\"); b.wait()
    with l: n[0]+=1
ts=[threading.Thread(target=f) for _ in range(2100)]; [t.start() for t in ts]; b.wait(); b.wait(); [t.join() for t in ts]; print(\"threads\",n[0])"' 'threads 2100'
check posix-spawn python3 'python3 -c "import os; print(\"rc\", os.waitpid(os.posix_spawn(\"/bin/true\", [\"true\"], os.environ), 0)[1])"' 'rc 0'
# uutils takes the tool name from AT_EXECFN in /proc/self/auxv (01509fc)
check uutils-name - 'ls --version | head -1' '^ls \('
# sudo: setuid root at the start, its libraries by RUNPATH (67ce526)
check sudo sudo 'sudo -n id -u' '^0'
# A new pty pair: openpty, then the chown to root:tty and the chmod 0620 that sudo (use_pty) and sshd make. Android gives no user xattr
# on a device and refuses setattr on a pty (SELinux). Without it: EPERM at the chown, "sudo: unable to allocate pty" in every terminal.
check pty-pair python3 'python3 -c "import os,pty;m,s=pty.openpty();n=os.ttyname(s);os.chown(n,0,5);os.chmod(n,0o620);os.fchmod(s,0o620);print(n.startswith(\"/dev/pts/\"),os.isatty(s))"' '^True True'
check script-c script 'script -qc "tty" /dev/null | tr -d "\r"' '^/dev/pts/'
check sudo-pty script 'script -qc "sudo -n true && echo sudo-pty-ok" /dev/null | tr -d "\r"' 'sudo-pty-ok'
check chown-special - 'mkfifo cs.f && chown nobody:nogroup cs.f && python3 -c "import socket,os;u=socket.socket(socket.AF_UNIX);u.bind(\"cs.s\");os.chown(\"cs.s\",65534,65534);print(\"sock-ok\")" && echo fifo-ok; rm -f cs.f cs.s' 'sock-ok fifo-ok'
# A fake user runs a file with a hard link: the store /.l2s has mode 0700. Without it: EACCES (uutils id: su nobody -c id on a fresh install).
check fake-user-hardlink runuser 'printf "#!/bin/sh\necho hl-ok\n" > hl.sh; chmod 755 hl.sh; ln hl.sh hl2.sh; chmod 755 "$W"; runuser -u nobody -- sh -c "$W/hl2.sh; cat $W/hl.sh >/dev/null && echo cat-ok" | tr "\n" " "' 'hl-ok cat-ok'
# ssh -t to an sshd in the system: sshd chowns and chmods the new pty (fatal on an error), then sudo in it.
check sshd-pty sshd 'mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1; ssh-keygen -q -t ed25519 -N "" -f sk; mkdir -p ~/.ssh; cp ~/.ssh/authorized_keys ak.old 2>/dev/null; cat sk.pub >> ~/.ssh/authorized_keys; /usr/sbin/sshd -p 2299 -o ListenAddress=127.0.0.1 -o PidFile=$W/sshd.pid; sleep 1; script -qc "ssh -t -p 2299 -i sk -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 \"echo pts=\\\$(tty) id=\\\$(sudo -n id -u)\"" /dev/null 2>&1 | tr -d "\r"; kill $(cat sshd.pid); if [ -f ak.old ]; then cp ak.old ~/.ssh/authorized_keys; else rm -f ~/.ssh/authorized_keys; fi' 'pts=/dev/pts/[0-9]+ id=0'
check go go 'cat > m.go <<EOF
package main
import "fmt"
func main() { fmt.Println("go-ok") }
EOF
go run m.go' 'go-ok'
# Go asks the netlink socket several times (Tailscale, Syncthing): each request opens and closes one socket, and the fd number comes back.
check go-netlink go 'cat > n.go <<EOF
package main
import ("fmt"; "net")
func main() { for i := 0; i < 40; i++ { if _, e := net.Interfaces(); e != nil { fmt.Println("fail", i, e); return }; if _, e := net.InterfaceAddrs(); e != nil { fmt.Println("fail", i, e); return } }; fmt.Println("netlink-ok") }
EOF
go run n.go' 'netlink-ok'

# Node and npm
check node node 'node -e "console.log(1+1)"' '^2'
check node-fs node 'cat > t.js <<EOF
const f = require("fs"); f.writeFileSync("nf1", "x"); f.renameSync("nf1", "nf2"); console.log(f.readFileSync("nf2", "utf8"));
EOF
node t.js' '^x'
check node-spawn node 'node -e "console.log(require(\"child_process\").execSync(\"echo spawn-ok\").toString())"' 'spawn-ok'
check node-worker node 'node -e "const {Worker}=require(\"worker_threads\");new Worker(\"console.log(\\\"w-ok\\\")\",{eval:true})"' 'w-ok'
check node-pty node 'node -e "const p=require(\"/opt/mtty/mttyd/node_modules/node-pty\").spawn(\"echo\",[\"pty-ok\"],{});p.onData(d=>console.log(d.trim()))"' 'pty-ok'
check npm npm 'npm --version' '[0-9]'

# The agents
check claude claude 'claude --version' '[0-9]'
check opencode opencode 'opencode --version' '[0-9]'
check opencode-sessions opencode 'opencode session list --format json' '\[|ses_'
check omp omp 'omp --version' '[0-9]'
check codex codex 'codex --version' '[0-9]'
check mttyd - 'node -e "const W=require(\"/opt/mtty/mttyd/node_modules/ws\");console.log(typeof W)"' 'function'

# Firefox writes RTM_GETROUTE to the netlink socket with write() and waits for the answer (HTTPS hung before).
check netlink-route python3 'python3 -c "
import socket,os,struct
s=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,0)
m=struct.pack(\"=HHIBBBBBBBBI\",0,0,0,0,0,0,0,0,0,0,0,0)
a=struct.pack(\"=HH4s\",8,1,bytes([1,1,1,1]))
b=struct.pack(\"=BBBBBBBBI\",2,32,0,0,254,0,0,0,0)+a
h=struct.pack(\"=IHHII\",16+len(b),26,5,1,0)
os.write(s.fileno(),h+b)
d=s.recv(8192)
print(\"route-type\",struct.unpack(\"=IH\",d[:6])[1])
"' 'route-type 24'

# 8 threads that ask the netlink socket at once. Without it: a thread waited for ever (its request went to the entry of another socket).
check netlink-threads gcc 'cat > nlt.c <<EOF
#include <ifaddrs.h>
#include <pthread.h>
#include <stdio.h>
static volatile int bad;
static void *w(void *a) { for (int i = 0; i < 1000; i++) { struct ifaddrs *p = 0; if (getifaddrs(&p) || !p) bad++; else freeifaddrs(p); } return a; }
int main(void) { pthread_t t[8]; for (int i = 0; i < 8; i++) pthread_create(t + i, 0, w, 0); for (int i = 0; i < 8; i++) pthread_join(t[i], 0); printf("bad %d", bad); return 0; }
EOF
gcc -w -pthread -o nlt nlt.c && timeout -s KILL 40 ./nlt' '^bad 0'
# Pass-through folders and binds: ".." and links lead out of them to the virtual folders, not to the phone
check dotdot-passthru - 'cd /dev && ls .. | grep -c "^etc$"; ls /proc/../etc | grep -c "^passwd$"; ls //proc/self/fd | grep -c "^0$"' '^1 1 1'
check link-to-proc - 'ln -s /proc/self/mounts lp; ln -s /dev/null ld; cat lp | head -1 | grep -c "/"; cat ld | wc -c' '^1 0'
check getcwd-small python3 'python3 -c "import os;os.chdir(\"/etc\");print(len(os.getcwd()))"' '^4'
check link-of-folder - 'mkdir lf; ln lf lf2 2>&1; test ! -e lf2 && echo no-link' 'no-link'
check sendto-unix python3 'python3 -c "
import socket,os
p=\"/tmp/cd$$.sock\"
s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.bind(p); c=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
c.sendto(b\"ok\",p); s.settimeout(3); print(s.recv(4).decode()); os.unlink(p)"' '^ok'
# fchownat(fd, "", AT_EMPTY_PATH) on an O_PATH fd changes the owner, as on Linux. Without it: EBADF (fsetxattr of an O_PATH fd).
check chown-opath python3 'echo a > co; python3 -c "
import ctypes,os
l=ctypes.CDLL(None,use_errno=True); fd=os.open(\"co\",os.O_PATH)
r=l.syscall(54,fd,b\"\",1000,1000,0x1000); print(r,ctypes.get_errno(),os.stat(\"co\").st_uid)"' '^0 0 1000'
check shm-after-rmid python3 'python3 -c "
import ctypes
l=ctypes.CDLL(None,use_errno=True); l.shmat.restype=ctypes.c_void_p; l.shmat.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_int]
i=l.shmget(0,4096,0o1600); a=l.shmat(i,None,0); l.shmctl(i,0,None); b=l.shmat(i,None,0); print(\"attached\" if b not in (None,2**64-1) else \"failed\")"' 'attached'

# A process that is killed (no exit_group) leaves no attach and no lock: nattch drops its attaches, and a lock of a dead owner is taken
# after 1 s. Without it: nattch stayed 1 and the semaphore hung (PostgreSQL refused to start after a kill of the app).
check sysv-killed python3 'timeout -s KILL 20 python3 -c "
import ctypes,os,struct,time
l=ctypes.CDLL(None,use_errno=True); l.shmat.restype=ctypes.c_void_p; l.shmat.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_int]
i=l.shmget(0,4096,0o1600); p=os.fork()
if p==0:
    l.shmat(i,None,0); os.kill(os.getpid(),9)
os.waitpid(p,0); b=ctypes.create_string_buffer(112); l.shmctl(i,2,b); n=struct.unpack_from(\"Q\",b,88)[0]
s=l.semget(0,1,0o1600); f=os.open(\"/dev/shm/.fr-sysv/sem.%d\"%s,os.O_RDWR); os.pwrite(f,struct.pack(\"I\",p),4)
t=time.time(); r=l.semop(s,(ctypes.c_short*3)(0,1,0),1); d=time.time()-t
l.shmctl(i,0,None); l.semctl(s,0,0); print(\"nattch\",n,\"semop\",r,d<5)"' 'nattch 0 semop 0 True'
# nattch counts a fork child (it has the mappings of its parent) and drops the attach of a child at exec. Without it: 1 after the fork, 2 after exec.
check sysv-fork-exec python3 'timeout -s KILL 20 python3 -c "
import ctypes,os,struct,time
l=ctypes.CDLL(None,use_errno=True); l.shmat.restype=ctypes.c_void_p; l.shmat.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_int]
i=l.shmget(0,4096,0o1600); l.shmat(i,None,0); r,w=os.pipe(); r2,w2=os.pipe(); p=os.fork()
if p==0:
    os.write(w,b\"x\"); os.read(r2,1); os.execv(\"/bin/sleep\",[\"sleep\",\"30\"])
def n():
    b=ctypes.create_string_buffer(112); l.shmctl(i,2,b); return struct.unpack_from(\"Q\",b,88)[0]
os.read(r,1); a=n(); os.write(w2,b\"g\")
for k in range(30):
    c=n()
    if c==1: break
    time.sleep(0.1)
os.kill(p,9); os.waitpid(p,0); l.shmctl(i,0,None); print(\"fork\",a,\"exec\",c)"' 'fork 2 exec 1'
# every svc site of agy (text 164 MB, 103 MB of data above it) gets a stub. Without it: 123 sites out of reach on kexec (launch: "out of
# reach") and 90 on the old path (the shim: "out of branch range").
check agy-sites agy 'FR_DEBUG=1 timeout 60 agy --version 2>&1 | grep -cE "out of reach|out of branch range"' '^0'
# gdb: /proc/<pid>/auxv of another process is the auxv of its program, not that of the launcher (AT_ENTRY lies in the program file)
check proc-auxv-other python3 'python3 -c "import time; time.sleep(3)" & p=$!; sleep 0.5; python3 -c "
import struct, sys, os
p = sys.argv[1]; v = dict(struct.iter_unpack(\"QQ\", open(\"/proc/%s/auxv\" % p, \"rb\").read())); e = v[9]
m = [l.split()[-1] for l in open(\"/proc/%s/maps\" % p) if int(l.split(\"-\")[0], 16) <= e < int(l.split()[0].split(\"-\")[1], 16)]
print(\"entry-in-exe\" if m and m[0] == os.readlink(\"/proc/%s/exe\" % p) else \"entry-in \" + str(m))" $p; kill $p' '^entry-in-exe'
# The text of libc comes from a shared image (static.c img_load): maps shows the library, not the cache file.
check maps-libc - 'grep -c "r-xp.*/libc.so.6$" /proc/self/maps; grep -c cache/fastroot /proc/self/maps' '^[1-9][0-9]* 0'
# gdb: a breakpoint in the program hits (the SIGTRAP of the exec comes after the launcher maps the program). Without it: the program ran to the end.
check gdb-break gdb 'printf "int sq(int x) { return x * x; }\nint main(void) { int b = sq(3); return b - 9; }\n" > g.c && gcc -g -O0 -o g g.c && gdb -q -batch -ex "break sq" -ex run -ex bt -ex finish -ex next -ex continue ./g 2>&1 | awk "/^#1 .* main /{a=1} /Value returned is .* = 9/{b=1} /exited normally/{c=1} END{print a b c}"' '^111'
check gdb-crash gdb 'printf "int main(void) { int *p = 0; *p = 1; return 0; }\n" > gc.c && gcc -g -O0 -o gc gc.c && gdb -q -batch -ex run -ex bt ./gc 2>&1 | grep -c "^#0 .*main .*gc.c:1"' '^1'
# A path pointer that cannot be read gives EFAULT, as on Linux. Without it: SIGSEGV in the hook (LTP: 14 tests with tst_get_bad_addr).
printf "#include <stdio.h>\n#include <errno.h>\n#include <fcntl.h>\n#include <sys/mman.h>\n#include <sys/stat.h>\n#include <unistd.h>\nint main(void) { char *b = mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); struct stat st; int e[6];\nerrno = 0; open(b, O_RDONLY); e[0] = errno; errno = 0; stat(b, &st); e[1] = errno; errno = 0; mkdir(b, 0755); e[2] = errno;\nerrno = 0; rename(\"/nonexist\", b); e[3] = errno; errno = 0; symlink(\"x\", (char *)-1); e[4] = errno; errno = 0; access(b, F_OK); e[5] = errno;\nprintf(\"%%d %%d %%d %%d %%d %%d\", e[0], e[1], e[2], e[3], e[4], e[5]); return 0; }\n" > ef.c
check efault-path gcc 'gcc -o ef ef.c && ./ef' '^14 14 14 14 14 14'
# A struct that cannot be read, and a path in a page that munmap or mprotect took away after a good call. Without it: SIGSEGV in the hook.
check efault-struct gcc 'cat > eb.c <<EOF
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#define E(x) (errno = 0, (x), errno)
int main(void) {
  int v[2]; struct stat s; socketpair(AF_UNIX, SOCK_DGRAM, 0, v); char *p = mmap(0, 4096, 3, 0x22, -1, 0), *q = mmap(0, 4096, 3, 0x22, -1, 0);
  strcpy(p, "/etc"); strcpy(q, "/etc"); int a = stat(p, &s) | stat(q, &s); munmap(p, 4096); mprotect(q, 4096, PROT_NONE);
  printf("%d ", a); printf("%d ", E(sendmsg(v[0], 0, 0))); printf("%d ", E(sendmsg(-1, 0, 0))); printf("%d ", E(connect(v[0], (void *)q, 110)));
  printf("%d ", E(syscall(SYS_getresuid, q, q, q))); printf("%d ", E(stat(p, &s))); printf("%d", E(stat(q, &s))); return 0;
}
EOF
gcc -w -o eb eb.c && ./eb' '^0 14 9 14 14 14 14'
# Bad arguments give the error of the kernel before the path (LTP access04, faccessat202, fchownat03, rmdir02, readlink03, mknod06).
# Without it: EACCES or 0, ENOTEMPTY for rmdir of "d/.", EACCES for a file fd as the folder, SIGSEGV for a bad readlink buffer and for a
# path with no NUL before a guard page.
printf "#define _GNU_SOURCE\n#include <stdio.h>\n#include <errno.h>\n#include <fcntl.h>\n#include <string.h>\n#include <sys/mman.h>\n#include <sys/stat.h>\n#include <sys/syscall.h>\n#include <unistd.h>\n#define E(x) (errno = 0, (x), errno)\nint main(void) { mkdir(\"ad\", 0755); mkdir(\"ad/x\", 0); close(open(\"ad/f\", O_CREAT | O_WRONLY, 0644)); symlink(\"f\", \"ad/l\"); int fd = open(\"ad/f\", O_RDONLY);\nchar *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); mprotect(m + 4096, 4096, PROT_NONE); memset(m, 97, 4096);\nchar *g = mmap(0, 12288, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); memset(g, 97, 8192); mprotect(g + 8192, 4096, PROT_NONE);\nprintf(\"%%d %%d %%d %%d %%d %%d %%d %%d\", E(access(\"ad\", 0x10)), E(syscall(SYS_faccessat2, AT_FDCWD, \"ad\", 4, 0x8000)), E(fchownat(AT_FDCWD, \"ad/f\", -1, -1, 9999)),\nE(rmdir(\"ad/x/.\")), E(faccessat(fd, \"x/f\", 4, 0)), E(readlink(\"ad/l\", (char *)-1, 10)), E(mkdir(m + 100, 0755)), E(mkdir(g, 0755))); return 0; }\n" > ea.c
check errno-args gcc 'gcc -o ea ea.c && ./ea' '^22 22 22 22 20 14 14 36'
# The root line of /proc/self/mountinfo has the mount id and the device of the root, as statx gives them (findmnt -T, LTP statx01).
check mountinfo-root python3 'python3 -c "
import os
d = os.stat(\"/tmp\").st_dev; l = open(\"/proc/self/mountinfo\").readline().split()
print(l[4], l[2] == \"%d:%d\" % (os.major(d), os.minor(d)))"' '^/ True'
# A traced exec (PTRACE_O_TRACEEXEC) stops after the launcher mapped the program, as on Linux: a breakpoint in the new program hits
# (gdb follow-exec), and strace -f shows no call of the launcher (Linux maps ld.so in the kernel: no openat of it). Without it: the exec event
# came when only the launcher was mapped; kexec ran past the breakpoint, the old path stopped at SIGSYS.
printf "#include <unistd.h>\nint main(void) { execl(\"./fb\", \"fb\", (char *)0); return 1; }\n" > fa.c
printf "int sq(int x) { return x * x; }\nint main(void) { return sq(7) - 49; }\n" > fb.c
check gdb-follow-exec gdb 'gcc -g -O0 -o fa fa.c && gcc -g -O0 -o fb fb.c && gdb -q -batch -ex "set breakpoint pending on" -ex "break sq" -ex run -ex bt ./fa 2>&1 | grep -c "^#1 .* main () at fb.c"' '^1'
check strace-exec strace 'gcc -O0 -o fa fa.c && gcc -O0 -o fb fb.c && strace -f -e trace=execve,openat -o st ./fa; echo $(grep -c "execve(.*= 0" st) $(grep -c "ld-linux" st)' '^2 0'
# gdb: a thread that waits in a system call has its pc in the stub code of fastroot; gdb/fastroot-gdb.py (a missing auto-load script
# that the hook gives) unwinds it back to the program. Without it: the backtrace stopped after frame 0 (gdb -p of a program in sleep).
check gdb-attach gdb 'printf "#include <unistd.h>\nint main(void) { sleep(30); return 0; }\n" > ga.c && gcc -g -O0 -o ga ga.c && { ./ga & p=$!; sleep 1; gdb -q -batch -ex bt -p $p 2>&1 | grep -c " main () at ga.c"; kill -9 $p; }' '^1'
# a thread in the hook itself: the open of a FIFO waits for a writer
check gdb-attach-hook gdb 'mkfifo gf && printf "#include <fcntl.h>\nint main(void) { return open(\"gf\", O_RDONLY); }\n" > gh.c && gcc -g -O0 -o gh gh.c && { ./gh & p=$!; sleep 1; gdb -q -batch -ex bt -p $p 2>&1 | grep -c " main () at gh.c"; kill -9 $p; }' '^1'
# a syscall stop at the svc of a path call (fr_svc_hooked), pc after the svc
check gdb-catch-syscall gdb 'printf "#include <unistd.h>\nint main(void) { return chdir(\"/tmp\"); }\n" > gs.c && gcc -g -O0 -o gs gs.c && gdb -q -batch -ex "catch syscall chdir" -ex run -ex bt ./gs 2>&1 | grep -c " main () at gs.c"' '^1'
# The guard (FR_GUARD, bench/guard-test.py): a protected folder of the user gives EROFS and stays as it is, everything else works. $G is a test
# folder of its own: $G/ok is allowed, $G/no is protected.
GUARD=$D/bench/guard-test.py; [ -f "$GUARD" ] || GUARD=$D/guard-test.py; export GUARD
check guard-blocked python3 'python3 $GUARD blocked' '^ok [0-9]+ $'
check guard-allowed python3 'python3 $GUARD allowed' '^ok [0-9]+ $'
check guard-rm-rf python3 'python3 $GUARD "rm -rf \$G/no 2>&1 | grep -c Read-only; mv \$G/no \$G/ok/ 2>/dev/null || echo kept; (echo x >\$G/no/f) 2>/dev/null || echo kept"' '^[1-9][0-9]* kept kept $'
# A child cannot take the guard away: env -i, an unset, another value, a session of its own, chroot, sudo, a static program (not on the old
# path: the launcher of the app maps it).
check guard-env python3 'python3 $GUARD "for e in \"env -i\" \"env -u FR_GUARD -u FR_GUARD_ROOT\" \"env FR_GUARD=/root\" \"env FR_GUARD=\" \"setsid -w\" \"chroot /\"; do \$e /bin/rm \$G/no/f 2>/dev/null || echo kept; done"' '^kept kept kept kept kept kept $'
check guard-sudo sudo 'python3 $GUARD "sudo -n rm \$G/no/f 2>/dev/null || echo kept; sudo -n rm \$G/ok/f && echo gone"' '^kept gone $'
[ "${FR_KEXEC:-}" = 0 ] || check guard-static gcc 'printf "#include <stdio.h>\n#include <unistd.h>\n#include <errno.h>\nint main(int c, char **v) { int e = unlink(v[1]) ? errno : 0; printf(\"%%d \", e); fflush(stdout); if (v[2]) execl(\"/bin/rm\", \"rm\", v[1], (char *)0); return 0; }\n" > gst.c && gcc -static -o gst gst.c && export GST=$W/gst && python3 $GUARD "env -i \$GST \$G/no/f; \$GST \$G/no/f 1 2>/dev/null || echo kept; \$GST \$G/ok/f"' '^30 30 kept 0 $'
# A detached worktree writes into the .git of its repo.
check guard-git git 'python3 $GUARD "cd \$G/ok; export GIT_CONFIG_GLOBAL=/dev/null; g() { git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false \"\$@\"; }; g init -q r && cd r && echo a > a && g add a && g commit -qm one && g worktree add -q --detach ../w && cd ../w && echo b > b && g add b && g commit -qm two && g log --oneline | wc -l; g init -q \$G/no/r 2>/dev/null || echo kept"' '^2 kept $'
check guard-off - 'd=$HOME/fr-guard-test-$$; mkdir -p $d && echo a > $d/f && chmod 600 $d/f && rm -r $d && echo ok' '^ok'
# The patch cache: a start that makes a new file deletes the files with no use for 7 days, once a day. Not on the old path: its launcher is that of the app.
[ "${FR_KEXEC:-}" = 0 ] || check cache-sweep gcc 'echo "int main(void) { return 0; }" > cs.c; gcc -static -o cs cs.c; c=${FR_CACHE#$FR_ROOT}; mkdir -p $c; touch -d "9 days ago" $c/mold; touch -d "5 days ago" $c/mnew; rm -f $c/.swept; ./cs; test ! -e $c/mold && test -e $c/mnew && ls $c | grep -c "^m[0-9a-f]"' '^[1-9]'
# Static programs (the proot fallback)
check tailscaled tailscaled 'tailscaled --version | head -1' '[0-9]'
check busybox-like - 'ls /usr/local/bin/headscale >/dev/null && headscale version 2>&1 | head -1' '.'
check syncthing syncthing 'syncthing --version' 'syncthing'
check syncthing-gui syncthing 'syncthing --no-browser --home "$W/st" --gui-address 127.0.0.1:28998 >/dev/null 2>&1 & p=$!; for i in 1 2 3 4 5 6 7 8; do sleep 5; c=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:28998/); [ "$c" = 200 ] && break; done; echo "gui=$c"; kill $p' 'gui=200'

# No program of this run stays behind.
for e in /proc/[0-9]*/exe; do case $(readlink "$e" 2>/dev/null) in "$W"/*) p=${e#/proc/}; kill -9 "${p%/exe}" 2>/dev/null ;; esac; done
cd / && rm -rf "$W"
printf '%s passed, %s failed\n' "$pass" "$fail"
