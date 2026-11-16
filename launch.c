// fastroot launcher: runs a loader (ld.so, a static-PIE ELF) without execve of its file. Usage: launch <ld.so> <args...>.
// An app may not execve a file of its data folder (SELinux), but it may map it with PROT_EXEC. The launcher lives in the
// native library folder of the app, where execve is allowed. It maps the loader, builds the stack as the kernel does for
// "ld.so args" and jumps to the entry. No libc. Licence: Apache-2.0.
// "launch --static <program> <argv0> <args>": a static program (Go, busybox) has no loader. The launcher maps it, patches its
// syscall sites (static.c) and jumps to its entry.
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;

static long sc(long n, long a, long b, long c, long d, long e, long f) {
  register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e,
                x5 __asm__("x5") = f, x8 __asm__("x8") = n;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
  return x0;
}
static void die(const char *m) {
  u64 n = 0; while (m[n]) n++;
  sc(64, 2, (long)m, n, 0, 0, 0); sc(94, 127, 0, 0, 0, 0, 0);
}

extern void fr_static_setup(char **envp);
extern int fr_patch_text(u64 lo, u64 hi);

typedef struct { unsigned char ident[16]; u16 type, machine; u32 version; u64 entry, phoff, shoff; u32 flags; u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx; } Ehdr;
typedef struct { u32 type, flags; u64 offset, vaddr, paddr, filesz, memsz, align; } Phdr;

// The seccomp filter of an app kills a program with SIGSYS when it makes a call that is not allowed. proot answers ENOSYS. So do we,
// from the first instruction. The handler stays installed when the loader runs. launch prints the number when FR_DEBUG is set.
static int dbg_on, novdso;
static const char *execfn; /* FR_EXE: AT_EXECFN */
void fr_errlog(long nr, long res, long a0, const char *path); /* translate.c */
static void on_sys(int sig, char *si, char *uc) {
  (void)sig;
  if (dbg_on) {
    char m[40] = "launch: ENOSYS for syscall "; u64 k = 27; int v = *(int *)(si + 24); char d[12]; int dn = 0;
    do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
    while (dn) m[k++] = d[--dn];
    m[k++] = '\n';
    sc(64, 2, (long)m, k, 0, 0, 0);
  }
  fr_errlog(*(int *)(si + 24), -38, *(long *)(uc + 184), 0);
  *(long *)(uc + 184) = -38;
}

// FR_DEBUG: on SIGILL, SIGSEGV or SIGBUS print the signal, the pc and the line of /proc/self/maps that holds the pc.
static char altstack[65536];
static void on_crash(int sig, char *si, char *uc) {
  (void)si;
  u64 pc = *(u64 *)(uc + 184 + 31 * 8 + 8); /* regs[31] = sp, then pc */
  static char m[200]; const char *hd = "launch: signal "; u64 k = 0; while (hd[k]) { m[k] = hd[k]; k++; }
  m[k++] = '0' + sig / 10; m[k++] = '0' + sig % 10; m[k++] = ' '; m[k++] = 'p'; m[k++] = 'c'; m[k++] = '=';
  for (int sh = 60; sh >= 0; sh -= 4) m[k++] = "0123456789abcdef"[(pc >> sh) & 15];
  m[k++] = '\n';
  sc(64, 2, (long)m, k, 0, 0, 0);
  long fd = sc(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
  static char buf[65536];
  long n = fd >= 0 ? sc(63, fd, (long)buf, sizeof buf - 1, 0, 0, 0) : 0;
  for (long i = 0, ls = 0; i < n; i++) {
    if (buf[i] != '\n') continue;
    u64 lo = 0, hi = 0; long j = ls;
    for (; j < i && buf[j] != '-'; j++) lo = lo * 16 + (buf[j] <= '9' ? buf[j] - '0' : buf[j] - 'a' + 10);
    for (j++; j < i && buf[j] != ' '; j++) hi = hi * 16 + (buf[j] <= '9' ? buf[j] - '0' : buf[j] - 'a' + 10);
    if (pc >= lo && pc < hi) { sc(64, 2, (long)buf + ls, i - ls + 1, 0, 0, 0); break; }
    ls = i + 1;
  }
  sc(94, 128 + sig, 0, 0, 0, 0, 0);
}

extern unsigned long fr_pg; /* translate.c: the page size */
#define PAGE fr_pg
#define PROT_R 1
#define PROT_W 2
#define PROT_X 4

void start_c(u64 *sp) {
  long argc = (long)sp[0];
  char **argv = (char **)(sp + 1);
  char **envp = argv + argc + 1;
  char **ep = envp; while (*ep) ep++;
  u64 *aux = (u64 *)(ep + 1);
  for (u64 *a = aux; a[0]; a += 2) if (a[0] == 6 /* AT_PAGESZ */ && a[1] >= 4096) fr_pg = a[1];
  if (argc < 2) die("usage: launch <ld.so> <args>\n");
  for (char **e = envp; *e; e++) if (e[0][0] == 'F' && e[0][1] == 'R' && e[0][2] == '_' && e[0][3] == 'D' && e[0][4] == 'E') dbg_on = 1;
  for (char **e = envp; *e; e++) if (e[0][0] == 'F' && e[0][1] == 'R' && e[0][2] == '_' && e[0][3] == 'N' && e[0][4] == 'O' && e[0][5] == 'V') novdso = 1; /* FR_NOVDSO */
  { u64 act[4] = {(u64)on_sys, 4 | 0x40000000, 0, 0}; sc(134, 31, (long)act, 0, 8, 0, 0); } /* rt_sigaction(SIGSYS) */
  if (dbg_on) { u64 ss[3] = {(u64)altstack, 0, sizeof altstack}; sc(132, (long)ss, 0, 0, 0, 0, 0); /* sigaltstack: a stack overflow can still be reported */
    u64 act[4] = {(u64)on_crash, 4 | 0x40000000 | 0x08000000, 0, 0}; sc(134, 4, (long)act, 0, 8, 0, 0); sc(134, 11, (long)act, 0, 8, 0, 0); sc(134, 7, (long)act, 0, 8, 0, 0); }
  const char *st = argv[1];
  int is_static = argc >= 4 && st[0] == '-' && st[1] == '-' && st[2] == 's' && st[3] == 't' && st[4] == 'a' && st[5] == 't' && st[6] == 'i' && st[7] == 'c' && !st[8];
  if (is_static) fr_static_setup(envp);
  { /* the name of the process: FR_COMM (the file of execve, translate.c), else the last part of FR_EXE */
    const char *cm = 0, *ex = 0;
    for (char **e = envp; *e; e++) {
      const char *v = *e;
      if (v[0] == 'F' && v[1] == 'R' && v[2] == '_' && v[3] == 'C' && v[4] == 'O' && v[5] == 'M' && v[6] == 'M' && v[7] == '=') cm = v + 8;
      if (v[0] == 'F' && v[1] == 'R' && v[2] == '_' && v[3] == 'E' && v[4] == 'X' && v[5] == 'E' && v[6] == '=') ex = v + 7;
    }
    execfn = ex;
    if (!cm && ex) { cm = ex; for (const char *q = ex; *q; q++) if (*q == '/' && q[1]) cm = q + 1; }
    if (cm && *cm) { char nm[16]; int k = 0; while (cm[k] && cm[k] != '/' && k < 15) { nm[k] = cm[k]; k++; } nm[k] = 0; sc(167, 15, (long)nm, 0, 0, 0, 0); } /* PR_SET_NAME */
  }
  const char *prog = is_static ? argv[2] : argv[1];
  long pargc = is_static ? argc - 3 : argc - 1;
  char **pargv = is_static ? argv + 3 : argv + 1;
  long fd = sc(56, -100, (long)prog, 0x80000, 0, 0, 0); /* openat O_RDONLY|O_CLOEXEC */
  if (fd < 0) die("launch: cannot open the program\n");
  static char buf[16384];
  if (sc(67, fd, (long)buf, sizeof buf, 0, 0, 0) < (long)sizeof(Ehdr)) die("launch: short read\n"); /* pread64 */
  Ehdr *eh = (Ehdr *)buf;
  if (eh->ident[0] != 0x7f || eh->ident[1] != 'E' || eh->machine != 183 || (eh->type != 3 && !(is_static && eh->type == 2))) die("launch: not an aarch64 ELF that can run\n");
  Phdr *ph = (Phdr *)(buf + eh->phoff);
  u64 lo = ~0UL, hi = 0, al = PAGE;
  for (int i = 0; i < eh->phnum; i++) {
    if (ph[i].type != 1) continue;
    u64 a = ph[i].vaddr & ~(PAGE - 1), b = (ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1);
    if (a < lo) lo = a;
    if (b > hi) hi = b;
    if (ph[i].align > al) al = ph[i].align;
  }
  u64 base = 0;
  if (eh->type == 3) {
    long m = sc(222, 0, hi - lo + al, 0, 0x22, -1, 0); /* a span with room to align the base */
    if (m < 0 && m > -4096) die("launch: no address space\n");
    base = (((u64)m + al - 1) & ~(al - 1)) - lo;
  }
  u64 tx_lo[8], tx_hi[8]; int ntx = 0; /* the executable segments of a static program */
  for (int i = 0; i < eh->phnum; i++) {
    if (ph[i].type != 1) continue;
    int prot = (ph[i].flags & 4 ? PROT_R : 0) | (ph[i].flags & 2 ? PROT_W : 0) | (ph[i].flags & 1 ? PROT_X : 0);
    u64 a = base + (ph[i].vaddr & ~(PAGE - 1)), off = ph[i].offset & ~(PAGE - 1), len = ph[i].filesz + (ph[i].vaddr & (PAGE - 1));
    if (is_static && (ph[i].flags & 1) && !(ph[i].flags & 2) && ph[i].memsz == ph[i].filesz && ntx < 8) {
      /* The text of a static program: mapped from the file; fr_patch_text copies only the pages with a site (static.c). */
      if (sc(222, a, len, prot, 0x12 /* PRIVATE|FIXED */, fd, off) != (long)a) die("launch: mmap failed\n");
      tx_lo[ntx] = base + ph[i].vaddr; tx_hi[ntx] = base + ph[i].vaddr + ph[i].filesz; ntx++;
      continue;
    }
    if (len && (u64)sc(222, a, len, prot, 0x12 /* PRIVATE|FIXED */, fd, off) != a) die("launch: mmap failed\n");
    if (ph[i].memsz > ph[i].filesz) {
      u64 end = base + ph[i].vaddr + ph[i].filesz, pg = (end + PAGE - 1) & ~(PAGE - 1), top = (base + ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1);
      if ((ph[i].flags & 2) && pg > end) { char *z = (char *)end; for (u64 k = 0; k < pg - end; k++) z[k] = 0; }
      if (top > pg && (u64)sc(222, pg, top - pg, prot | PROT_W, 0x32 /* PRIVATE|FIXED|ANON */, -1, 0) != pg) die("launch: bss failed\n");
    }
  }
  sc(57, fd, 0, 0, 0, 0, 0);
  for (int i = 0; i < ntx; i++) { /* all segments are mapped: the stubs go next to the text, not over a segment */
    if (fr_patch_text(tx_lo[i], tx_hi[i]) < 0) die("launch: cannot patch the program\n");
  }
  /* The new stack goes below this one: argc, argv, env, auxv with the entries of the program (or its loader). */
  u64 na = 0; while (aux[2 * na]) na++;
  u64 words = 1 + pargc + 1 + (u64)(ep - envp) + 1 + 2 * (na + 7);
  u64 *nsp = (u64 *)(((u64)sp - 16384 - words * 8) & ~15UL);
  u64 *w = nsp;
  *w++ = pargc;
  for (long i = 0; i < pargc; i++) *w++ = (u64)pargv[i];
  *w++ = 0;
  for (char **e = envp; *e; e++) *w++ = (u64)*e;
  *w++ = 0;
  for (u64 i = 0; i < na; i++) {
    u64 t = aux[2 * i];
    if (t == 3 || t == 4 || t == 5 || t == 7 || t == 9 || t == 31) continue;
    if (t == 33 && novdso) continue; /* AT_SYSINFO_EHDR */
    *w++ = t; *w++ = aux[2 * i + 1];
  }
  *w++ = 3; *w++ = 0; /* AT_PHDR: set below */
  u64 phdr_va = 0;
  for (int i = 0; i < eh->phnum; i++) if (ph[i].type == 1) { phdr_va = base + ph[i].vaddr - ph[i].offset + eh->phoff; break; }
  w[-1] = phdr_va;
  *w++ = 4; *w++ = eh->phentsize;
  *w++ = 5; *w++ = eh->phnum;
  *w++ = 7; *w++ = 0;
  *w++ = 9; *w++ = base + eh->entry;
  *w++ = 31; *w++ = (u64)(execfn ? execfn : prog); /* AT_EXECFN: the path in the root (FR_EXE), not the loader on the phone. Was: the phone path */
  *w++ = 0; *w++ = 0;
  __asm__ volatile("mov sp, %0\n\tmov x0, xzr\n\tbr %1" : : "r"(nsp), "r"(base + eh->entry) : "memory");
  for (;;) { }
}

__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tbl start_c\n");
