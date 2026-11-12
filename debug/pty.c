#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
int main() {
  setvbuf(stdout, NULL, _IONBF, 0);
  { char cx[200]; int fc = open("/proc/self/attr/current", O_RDONLY); ssize_t cn = fc >= 0 ? read(fc, cx, sizeof cx - 1) : -1; cx[cn > 0 ? cn : 0] = 0; printf("context: %s\n", cx); }
  int pm = open("/dev/ptmx", O_RDWR | O_CLOEXEC | O_NOCTTY);
  printf("ptmx %d grant %d unlock %d\n", pm, grantpt(pm), unlockpt(pm));
  char n[64]; ptsname_r(pm, n, sizeof n); printf("slave %s\n", n);
  int sl = open(n, O_RDWR | O_NOCTTY); printf("open slave %d (%s)\n", sl, sl < 0 ? strerror(errno) : "ok");
  { struct termios t1; int g1 = tcgetattr(sl, &t1); printf("parent tcgetattr(sl) %d %s\n", g1, g1 ? strerror(errno) : "ok");
    char lk[200]; ssize_t ln = readlink("/proc/self/fd/4", lk, sizeof lk - 1); lk[ln > 0 ? ln : 0] = 0; printf("fd4 -> %s\n", lk);
    g1 = tcgetattr(pm, &t1); printf("parent tcgetattr(master) %d %s\n", g1, g1 ? strerror(errno) : "ok"); }
  { char kb[64]; int a = ioctl(sl, 0x5401, kb); int ea = errno; int b = ioctl(sl, 0x802c542a, kb); int eb = errno; int c2 = ioctl(sl, 0x5413, kb); int ec = errno;
    printf("raw TCGETS %d (%s)  TCGETS2 %d (%s)  TIOCGWINSZ %d (%s)\n", a, a ? strerror(ea) : "ok", b, b ? strerror(eb) : "ok", c2, c2 ? strerror(ec) : "ok"); }
  pid_t p = fork();
  if (p == 0) {
    char m0[120]; int k0;
    int sid = setsid(); k0 = snprintf(m0, sizeof m0, "setsid %d %s uid=%d\n", sid, sid < 0 ? strerror(errno) : "ok", getuid()); write(2, m0, k0);
    int r = ioctl(sl, TIOCSCTTY, NULL); k0 = snprintf(m0, sizeof m0, "TIOCSCTTY %d %s\n", r, r ? strerror(errno) : "ok"); write(2, m0, k0);
    struct termios t0; int g0 = tcgetattr(sl, &t0); k0 = snprintf(m0, sizeof m0, "tcgetattr(sl) %d %s\n", g0, g0 ? strerror(errno) : "ok"); write(2, m0, k0);
    dup2(sl, 0); dup2(sl, 1); dup2(sl, 2);
    struct termios t; int g = tcgetattr(0, &t); { char mm[60]; int kk = snprintf(mm, sizeof mm, "isatty0=%d\n", isatty(0)); write(2, mm, kk); }
    char m[100]; int k = snprintf(m, sizeof m, "tcgetattr %d %s\n", g, g ? strerror(errno) : "ok"); write(2, m, k);
    _exit(0);
  }
  char b[200]; usleep(300000); int n2 = read(pm, b, sizeof b - 1); if (n2 > 0) { b[n2] = 0; printf("master got: %s", b); }
  waitpid(p, 0, 0); return 0;
}
