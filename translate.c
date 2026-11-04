// fastroot translator: fr_hook rewrites the path arguments of the syscalls so that the program sees FR_ROOT as "/".
// The hook resolves symbolic links itself (an absolute link must stay inside the root). Licence: AGPL-3.0-or-later.
// Built with -fno-builtin: no libc call in this file (see sys.h).
#include <stddef.h>
#include <stdint.h>
#include "sys.h"

#define AT_FDCWD (-100)
#define PATHMAX 4096
#define E2BIG_ 7
#define ENAMETOOLONG_ 36
#define ELOOP_ 40
#define ENOMEM_ 12

char fr_root[256];
size_t fr_rootlen;
char fr_env_root[300], fr_env_shim[600], fr_env_lib[1200]; /* "NAME=value", added to the env of every exec */
char fr_shim[600], fr_libpath[1200];
char fr_proot[600], fr_env_proot[700]; /* FR_PROOT: a program that runs a static program under proot: <it> <path in the root> <args> */
char fr_trace; /* FR_TRACE=1: print the path calls to stderr */
char fr_exe[512]; /* the virtual path of the running program: /proc/self/exe shows the loader otherwise */

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void mcopy(char *d, const char *s, size_t n) { for (size_t i = 0; i < n; i++) d[i] = s[i]; }
static int pre(const char *s, const char *p) { while (*p) if (*s++ != *p++) return 0; return 1; }

static int passthru(const char *p) {
  static const char *const l[] = {"/proc", "/dev", "/sys", 0};
  for (int i = 0; l[i]; i++) { size_t n = slen(l[i]); if (pre(p, l[i]) && (!p[n] || p[n] == '/')) return 1; }
  return 0;
}
static int underroot(const char *p) { return pre(p, fr_root) && (!p[fr_rootlen] || p[fr_rootlen] == '/'); }

static void strip_root(char *b, long *n) { /* b holds *n bytes, not always with a NUL */
  if ((size_t)*n >= fr_rootlen && pre(b, fr_root) && ((size_t)*n == fr_rootlen || b[fr_rootlen] == '/')) {
    long rest = *n - fr_rootlen;
    if (!rest) { b[0] = '/'; *n = 1; return; }
    for (long i = 0; i < rest; i++) b[i] = b[fr_rootlen + i];
    *n = rest;
  }
}

static void tnum(const char *tag, long v) { /* FR_TRACE: print a tag and a number */
  if (!fr_trace) return;
  char m[64]; size_t k = 0; while (tag[k]) { m[k] = tag[k]; k++; }
  m[k++] = ' '; if (v < 0) { m[k++] = '-'; v = -v; }
  char d[24]; int dn = 0; do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
  while (dn) m[k++] = d[--dn];
  m[k++] = '\n'; sc(64, 2, (long)m, k, 0, 0, 0);
}
static int force_abs; /* set by link: no "leave it as it is" for a relative path */
static int keep_l2s; /* set by execve: stop at a --link2symlink link, so the program keeps its name (a multicall binary needs it) */

// 0: out holds the real path. 1: leave the path as it is. < 0: -errno.
static long resolve(long dfd, const char *p, int follow, char *out, char *rest, char *lnk) {
  size_t len;
  dfd = (int)dfd; /* a 32-bit value in a register can be zero-extended */
  if (!*p) return 1;
  if (!force_abs && p[0] != '/' && p[0] != '.') { /* fast path: one plain name. If it is no link, the kernel can resolve it as it is. */
    const char *q = p; while (*q && *q != '/') q++;
    if (!*q) {
      long n = sc(78, dfd, (long)p, (long)lnk, PATHMAX - 1, 0, 0);
      if (n < 0) return 1;
      if (!follow) {
        long b = n; while (b > 0 && lnk[b - 1] != '/') b--;
        if (!(n - b > 5 && pre(lnk + b, ".l2s."))) return 1;
      }
    }
  }
  if (p[0] == '/') {
    if (passthru(p) || underroot(p)) return 1;
    mcopy(out, fr_root, fr_rootlen); len = fr_rootlen;
  } else {
    long n;
    if (dfd == AT_FDCWD) n = sc(17, (long)out, PATHMAX, 0, 0, 0, 0) - 1; /* getcwd returns the size with the NUL */
    else {
      char fdp[32] = "/proc/self/fd/"; size_t k = 14; char d[12]; int dn = 0;
      long v = dfd; if (v < 0) return 1;
      do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
      while (dn) fdp[k++] = d[--dn];
      fdp[k] = 0;
      n = sc(78, AT_FDCWD, (long)fdp, (long)out, PATHMAX - 1, 0, 0);
    }
    if (n < 0) return 1;
    out[n] = 0;
    if (!underroot(out)) return 1;
    len = n;
  }
  size_t pl = slen(p);
  if (pl >= PATHMAX) return -ENAMETOOLONG_;
  mcopy(rest, p, pl + 1);
  char *rp = rest;
  int links = 0;
  for (;;) {
    while (*rp == '/') rp++;
    if (!*rp) break;
    char *c = rp; while (*rp && *rp != '/') rp++;
    size_t cl = rp - c;
    if (cl == 1 && c[0] == '.') continue;
    if (cl == 2 && c[0] == '.' && c[1] == '.') {
      size_t i = len;
      while (i > fr_rootlen && out[i - 1] != '/') i--;
      if (i > fr_rootlen) i--;
      len = i; continue;
    }
    const char *after = rp; while (*after == '/') after++;
    int last = !*after, slash = last && *rp == '/';
    size_t prev = len;
    if (len + 1 + cl >= PATHMAX) return -ENAMETOOLONG_;
    out[len++] = '/'; mcopy(out + len, c, cl); len += cl; out[len] = 0;
    {
      /* A link of --link2symlink stands for a hard link: it looks like a file (no readlink, lstat follows it). */
      long n = sc(78, AT_FDCWD, (long)out, (long)lnk, PATHMAX - 1, 0, 0);
      int l2s = 0;
      if (n > 0) {
        long b = n; while (b > 0 && lnk[b - 1] != '/') b--;
        l2s = n - b > 5 && pre(lnk + b, ".l2s.");
      }
      if (n > 0 && (!last || follow || slash || l2s) && !(keep_l2s && last && l2s)) {
        if (++links > 40) return -ELOOP_;
        lnk[n] = 0;
        long nn = n; /* a link of --link2symlink holds the real path: make it virtual */
        strip_root(lnk, &nn);
        if (nn != n) { lnk[nn] = 0; n = nn; }
        size_t rl = slen(rp);
        if ((size_t)n + 1 + rl >= PATHMAX) return -ENAMETOOLONG_;
        lnk[n] = '/'; mcopy(lnk + n + 1, rp, rl + 1);
        mcopy(rest, lnk, n + 1 + rl + 1); rp = rest;
        len = lnk[0] == '/' ? fr_rootlen : prev;
        out[len] = 0;
      }
    }
  }
  out[len] = 0;
  return 0;
}

// ---- execve: a program in the root runs through its own loader, because the kernel would look for the loader outside the root.
#define O_RDONLY_CLOEXEC 0x80000
static char *put(char **pool, char *end, const char *s, size_t n) {
  if (*pool + n + 1 > end) return 0;
  char *r = *pool; mcopy(r, s, n); r[n] = 0; *pool += n + 1; return r;
}

static long do_execve(long *r, char *out, char *out2, char *rest, char *lnk) {
  const char *cur = (const char *)r[0];
  char **argv = (char **)r[1], **envp = (char **)r[2];
  size_t argc = 0, envc = 0;
  while (argv && argv[argc]) argc++;
  while (envp && envp[envc]) envc++;
  size_t len = ((argc + envc + 64) * 8 + 24576 + 4095) & ~4095UL;
  long m = sc(222, 0, len, 3, 0x22, -1, 0); /* mmap: PROT_READ|WRITE, MAP_PRIVATE|MAP_ANONYMOUS */
  if (m < 0 && m > -4096) return m;
  char *area = (char *)m, *end = area + len;
  char **a = (char **)area;               /* the new argv is the window a[s .. s+na): room in front for 40 words */
  char **e = a + argc + 48;               /* the new env */
  char *pool = (char *)(e + envc + 8);
  size_t s = 40, na = argc;
  for (size_t i = 0; i < argc; i++) a[s + i] = argv[i];
  size_t ne = 0;
  for (size_t i = 0; i < envc; i++) if (!pre(envp[i], "FR_EXE=")) e[ne++] = envp[i];
  const char *want[4] = {fr_env_root, fr_env_shim, fr_env_lib, fr_env_proot};
  for (int k = 0; k < (fr_proot[0] ? 4 : 3); k++) { /* the env of the child keeps the FR_ variables */
    size_t nl = 0; while (want[k][nl] != '=') nl++;
    int have = 0;
    for (size_t i = 0; i < envc; i++) { size_t j = 0; while (j <= nl && envp[i][j] == want[k][j]) j++; if (j > nl) have = 1; }
    if (!have) e[ne++] = (char *)want[k];
  }
  e[ne] = 0;
  const char *path = 0;
  long ret = -ELOOP_;
  for (int it = 0; it < 6 && !path; it++) {
    keep_l2s = 1;
    long rc = resolve(AT_FDCWD, cur, 1, out, rest, lnk);
    keep_l2s = 0;
    if (rc < 0) { ret = rc; break; }
    const char *real = rc == 1 ? cur : out;
    long fd = sc(56, AT_FDCWD, (long)real, O_RDONLY_CLOEXEC, 0, 0, 0);
    if (fd < 0) { ret = fd; break; }
    long n = sc(63, fd, (long)lnk, PATHMAX, 0, 0, 0);
    sc(57, fd, 0, 0, 0, 0, 0);
    if (n >= 2 && lnk[0] == '#' && lnk[1] == '!') { /* a script: argv = interpreter, [its argument], script, argv[1..] */
      char *p = lnk + 2, *q = lnk + n;
      while (p < q && (*p == ' ' || *p == '\t')) p++;
      char *ib = p; while (p < q && *p != ' ' && *p != '\t' && *p != '\n') p++;
      char *ie = p;
      while (p < q && (*p == ' ' || *p == '\t')) p++;
      char *ab = p; while (p < q && *p != '\n') p++;
      char *ae = p; while (ae > ab && (ae[-1] == ' ' || ae[-1] == '\t' || ae[-1] == '\r')) ae--;
      char *iv = put(&pool, end, ib, ie - ib);
      char *av = ae > ab ? put(&pool, end, ab, ae - ab) : 0;
      if (!iv || s < 3) { ret = -E2BIG_; break; }
      a[s] = (char *)cur;
      if (av) { a[--s] = av; na++; }
      a[--s] = iv; na++;
      cur = iv;
      continue;
    }
    if (n >= 64 && lnk[0] == 0x7f && lnk[1] == 'E') { /* ELF with PT_INTERP: run its loader with the program as an argument */
      uint64_t phoff = *(uint64_t *)(lnk + 32);
      uint16_t phes = *(uint16_t *)(lnk + 54), phn = *(uint16_t *)(lnk + 56);
      const char *interp = 0;
      for (unsigned i = 0; i < phn && phoff + (uint64_t)(i + 1) * phes <= (uint64_t)n; i++) {
        char *ph = lnk + phoff + (uint64_t)i * phes;
        if (*(uint32_t *)ph == 3) { uint64_t off = *(uint64_t *)(ph + 8), fs = *(uint64_t *)(ph + 32); if (off + fs <= (uint64_t)n) interp = lnk + off; }
      }
      if (interp) {
        char *prog = put(&pool, end, real, slen(real));
        char *iv = put(&pool, end, interp, slen(interp));
        if (!prog || !iv || s < 7) { ret = -E2BIG_; break; }
        long r2 = resolve(AT_FDCWD, iv, 1, out2, rest, lnk);
        if (r2 < 0) { ret = r2; break; }
        const char *lv = r2 == 1 ? iv : out2;
        char *loader = put(&pool, end, lv, slen(lv));
        if (!loader) { ret = -E2BIG_; break; }
        { /* /proc/self/exe shows the path that the caller gave (a hard link of --link2symlink is a symlink; the name is the best answer) */
          const char *vp = (const char *)r[0];
          size_t pl = slen(vp);
          if (vp[0] == '/' && pl < PATHMAX && end - pool > (long)pl + 16) {
            char *ev = pool; mcopy(ev, "FR_EXE=", 7); mcopy(ev + 7, vp, pl + 1);
            long vl = pl; strip_root(ev + 7, &vl); ev[7 + vl] = 0;
            pool += 7 + vl + 1;
            e[ne++] = ev; e[ne] = 0;
          }
        }
        char *argv0 = a[s] ? a[s] : (char *)"";
        a[s] = prog;
        char *t[7] = {loader, (char *)"--library-path", fr_libpath, (char *)"--preload", fr_shim, (char *)"--argv0", argv0};
        s -= 7; na += 7;
        for (int k = 0; k < 7; k++) a[s + k] = t[k];
        path = loader;
        break;
      }
    }
    if (fr_proot[0] && n >= 64 && lnk[0] == 0x7f && lnk[1] == 'E' && s >= 1) { /* a static ELF makes raw syscalls: proot (ptrace) translates its paths */
      a[s] = (char *)cur; a[--s] = fr_proot; na++;
      path = fr_proot;
      break;
    }
    path = real; /* unknown: the kernel runs it */
  }
  if (path) {
    a[s + na] = 0;
    ret = sc(221, (long)path, (long)(a + s), (long)e, 0, 0, 0);
  }
  sc(215, (long)area, len, 0, 0, 0, 0); /* munmap: only reached when the exec failed */
  return ret;
}

// Android does not allow link(). Like proot --link2symlink: the file moves to ".l2s.NAME.dddd" and both names become symlinks to it.
static long emulate_link(const char *oldp, const char *newp, char *rest, char *lnk) {
  long n = sc(78, AT_FDCWD, (long)oldp, (long)lnk, PATHMAX - 1, 0, 0);
  if (n > 0) { /* old is a symlink: the new name gets the same link */
    lnk[n] = 0;
    return sc(36, (long)lnk, AT_FDCWD, (long)newp, 0, 0, 0);
  }
  size_t ol = slen(oldp), b = ol;
  while (b > 0 && oldp[b - 1] != '/') b--;
  if (ol + 16 >= PATHMAX) return -ENAMETOOLONG_;
  mcopy(rest, oldp, b); mcopy(rest + b, ".l2s.", 5); mcopy(rest + b + 5, oldp + b, ol - b);
  size_t k = b + 5 + (ol - b);
  rest[k] = '.';
  long r;
  int c;
  for (c = 1; c < 10000; c++) {
    rest[k + 1] = '0' + c / 1000; rest[k + 2] = '0' + c / 100 % 10; rest[k + 3] = '0' + c / 10 % 10; rest[k + 4] = '0' + c % 10; rest[k + 5] = 0;
    r = sc(276, AT_FDCWD, (long)oldp, AT_FDCWD, (long)rest, 1 /* RENAME_NOREPLACE */, 0);
    if (r != -17) break; /* EEXIST: try the next number */
  }
  if (r < 0) return r;
  tnum("rename", r);
  r = sc(36, (long)rest, AT_FDCWD, (long)newp, 0, 0, 0);
  tnum("symlink new", r);
  if (r < 0) { sc(276, AT_FDCWD, (long)rest, AT_FDCWD, (long)oldp, 0, 0); return r; }
  r = sc(36, (long)rest, AT_FDCWD, (long)oldp, 0, 0, 0);
  if (r < 0) { sc(35, AT_FDCWD, (long)newp, 0, 0, 0, 0); sc(276, AT_FDCWD, (long)rest, AT_FDCWD, (long)oldp, 0, 0); }
  return r;
}

// Called with x0..x15 of the site in r and 16 KiB of scratch. Returns 1 when the call is done (the result is in r[0]), 0 to run the svc.
int fr_hook(long *r, char *scr) {
  char *out = scr, *out2 = scr + PATHMAX, *rest = scr + 2 * PATHMAX, *lnk = scr + 3 * PATHMAX;
  long nr = r[8], e;
  force_abs = keep_l2s = 0;
  if (fr_trace) { /* nr, then the first string argument that looks like a path */
    char m[600]; size_t k = 0; long v = nr; char d[8]; int dn = 0;
    do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
    while (dn) m[k++] = d[--dn];
    m[k++] = ' ';
    int ai = nr == 36 ? 2 : (nr == 5 || nr == 8 || nr == 11 || nr == 14 || nr == 43 || nr == 45 || nr == 49 || nr == 17 || nr == 221) ? 0 : 1;
    const char *pp = nr == 17 ? 0 : (const char *)r[ai];
    for (int i = 0; pp && i < 500 && pp[i]; i++) m[k++] = pp[i];
    m[k++] = '\n';
    sc(64, 2, (long)m, k, 0, 0, 0);
  }
#define TR(pi, dfd, follow, buf) do { if (r[pi]) { e = resolve(dfd, (const char *)r[pi], follow, buf, rest, lnk); \
    if (e < 0) { r[0] = e; return 1; } if (e == 0) r[pi] = (long)buf; } } while (0)
  switch (nr) {
  case 56: TR(1, r[0], !(r[2] & 0x8000), out); break;           /* openat */
  case 437: TR(1, r[0], !(*(uint64_t *)r[2] & 0x8000), out); break; /* openat2 */
  case 79: TR(1, r[0], !(r[3] & 0x100), out); break;            /* newfstatat */
  case 291: TR(1, r[0], !(r[2] & 0x100), out); break;           /* statx */
  case 48: TR(1, r[0], 1, out); break;                          /* faccessat */
  case 439: TR(1, r[0], !(r[3] & 0x100), out); break;           /* faccessat2 */
  case 35: keep_l2s = 1; TR(1, r[0], 0, out); keep_l2s = 0; break; /* unlinkat: the link goes, not the file */
  case 34: case 33: TR(1, r[0], 0, out); break;                 /* mkdirat mknodat */
  case 53: TR(1, r[0], 1, out); break;                          /* fchmodat */
  case 54: TR(1, r[0], !(r[4] & 0x100), out); break;           /* fchownat */
  case 88: TR(1, r[0], !(r[3] & 0x100), out); break;           /* utimensat */
  case 36: TR(2, r[1], 0, out); break;                          /* symlinkat: the target text stays */
  case 37: {                                                    /* linkat */
    force_abs = 1; keep_l2s = 1;
    TR(1, r[0], !!(r[4] & 0x400), out); keep_l2s = 0;
    TR(3, r[2], 0, out2); force_abs = 0;
    long n = sc(37, r[0], r[1], r[2], r[3], r[4], 0);
    tnum("linkat", n);
    if (fr_trace) { sc(64, 2, r[1], slen((char *)r[1]), 0, 0, 0); sc(64, 2, (long)"\n", 1, 0, 0, 0); sc(64, 2, r[3], slen((char *)r[3]), 0, 0, 0); sc(64, 2, (long)"\n", 1, 0, 0, 0); }
    if ((n == -13 || n == -1) && r[1] && r[3] && ((const char *)r[1])[0] == '/' && ((const char *)r[3])[0] == '/')
      n = emulate_link((const char *)r[1], (const char *)r[3], rest, lnk);
    r[0] = n; return 1;
  }
  case 38: case 276: keep_l2s = 1; TR(1, r[0], 0, out); TR(3, r[2], 0, out2); keep_l2s = 0; break; /* renameat renameat2: the names move */
  case 43: case 45: case 49: case 5: case 8: case 11: case 14: TR(0, AT_FDCWD, 1, out); break; /* statfs truncate chdir xattr */
  case 27: TR(1, AT_FDCWD, 1, out); break;                      /* inotify_add_watch */
  case 78: {                                                    /* readlinkat: strip the root from the answer */
    if (fr_exe[0] && r[1] && pre((const char *)r[1], "/proc/self/exe") && !((const char *)r[1])[14]) {
      long n = slen(fr_exe); if (n > r[3]) n = r[3];
      mcopy((char *)r[2], fr_exe, n); r[0] = n; return 1;
    }
    TR(1, r[0], 0, out);
    long n = sc(78, r[0], r[1], r[2], r[3], 0, 0);
    if (n > 0) strip_root((char *)r[2], &n);
    r[0] = n; return 1;
  }
  case 17: {                                                    /* getcwd */
    long n = sc(17, r[0], r[1], 0, 0, 0, 0);
    if (n > 0) { long l = n - 1; strip_root((char *)r[0], &l); ((char *)r[0])[l] = 0; n = l + 1; }
    r[0] = n; return 1;
  }
  case 221: r[0] = do_execve(r, out, out2, rest, lnk); return 1;
  }
  return 0;
}
